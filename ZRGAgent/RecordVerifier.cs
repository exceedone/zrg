using System.Security.Cryptography;

namespace ZRGAgent;

public enum VerifyKind
{
    /// <summary>manifest に載っているファイルがない。</summary>
    Missing,
    /// <summary>ファイルの中身・大きさが manifest とちがう。</summary>
    Modified,
    /// <summary>manifest にないファイル、または manifest のあとに書き足された分。</summary>
    Added,
    /// <summary>鎖が切れている（行を消した・変えた・入れかえた・足した）。</summary>
    ChainBroken,
    /// <summary>manifest.tsv がない。</summary>
    NoManifest,
    /// <summary>外（Exment）にある鎖の先と合わない。</summary>
    DigestMismatch,
}

public sealed record VerifyFinding(VerifyKind Kind, string Path, string Detail)
{
    public string KindText => Kind switch
    {
        VerifyKind.Missing => "削除された",
        VerifyKind.Modified => "変わった",
        VerifyKind.Added => "追加された",
        VerifyKind.ChainBroken => "鎖が切れた",
        VerifyKind.NoManifest => "manifest がない",
        VerifyKind.DigestMismatch => "鎖の先が合わない",
        _ => Kind.ToString(),
    };

    public override string ToString() => $"{KindText}\t{Path}\t{Detail}";
}

/// <summary>
/// 記録の確かめ（<c>ZRGAgent.exe --verify &lt;フォルダー&gt;</c>。Z-10 の 2 段目）。
/// session_* は manifest.tsv の鎖をたどり、ファイルのハッシュと鎖のつながりを調べる。events_*.log は行の終わりの鎖を調べる。
/// 鎖ごと作り直されたら、ここでは分からない（Exment に送った鎖の先と比べる: <paramref name="expected"/>）。
/// </summary>
public static class RecordVerifier
{
    /// <summary>
    /// <paramref name="path"/> が session_* ならそのフォルダー、ほかのフォルダー（MonitorOutputDir）なら、その下の session_* と events_*.log を調べる。
    /// events_*.log のファイルを渡せば、そのファイルだけ。
    /// </summary>
    public static List<VerifyFinding> VerifyPath(string path, ManifestTip? expected = null)
    {
        if (File.Exists(path)) return EventChain.Verify(path);
        var name = Path.GetFileName(path.TrimEnd('\\', '/'));
        if (name.StartsWith(RecordRetention.FolderPrefix, StringComparison.OrdinalIgnoreCase)) return VerifyFolder(path, expected);

        var list = new List<VerifyFinding>();
        foreach (var dir in Directory.EnumerateDirectories(path, RecordRetention.FolderPrefix + "*").Order(StringComparer.OrdinalIgnoreCase))
            list.AddRange(VerifyFolder(dir));
        foreach (var file in Directory.EnumerateFiles(path, "events_*.log").Order(StringComparer.OrdinalIgnoreCase))
            list.AddRange(EventChain.Verify(file));
        return list;
    }

    /// <summary>1 つの session_* を調べる。<paramref name="expected"/> は Exment にある鎖の先（あれば比べる）。</summary>
    public static List<VerifyFinding> VerifyFolder(string folder, ManifestTip? expected = null)
    {
        var findings = new List<VerifyFinding>();
        var folderName = Path.GetFileName(folder.TrimEnd('\\', '/'));
        var manifestPath = Path.Combine(folder, RecordManifest.FileName);
        if (!File.Exists(manifestPath))
        {
            findings.Add(new(VerifyKind.NoManifest, folder, "manifest.tsv がない（消された、または Z-10 の 2 段目より前の記録）"));
            return findings;
        }

        // 1. 鎖のつながり（連番が 1 から順に並び、前の行のハッシュが合う）
        var prevHash = RecordManifest.Genesis(folderName);
        long prevSeq = 0;
        var latest = new Dictionary<string, ManifestEntry>(StringComparer.OrdinalIgnoreCase);
        var all = new Dictionary<long, ManifestEntry>();
        foreach (var (lineNo, text, entry) in RecordManifest.Read(manifestPath))
        {
            if (entry == null)
            {
                findings.Add(new(VerifyKind.ChainBroken, manifestPath, $"{lineNo} 行目が読めない（変更された）: {Shorten(text)}"));
                continue;
            }
            if (entry.Seq != prevSeq + 1)
                findings.Add(new(VerifyKind.ChainBroken, manifestPath,
                    $"{lineNo} 行目: 連番 {entry.Seq} の前は {prevSeq}（{(entry.Seq > prevSeq + 1 ? "行が消された" : "行を入れかえた・足した")}）"));
            if (entry.Prev != prevHash)
                findings.Add(new(VerifyKind.ChainBroken, manifestPath, $"{lineNo} 行目（連番 {entry.Seq}）: 前の行のハッシュが合わない（前の行が削除された・変更された・入れ替えられた）"));
            prevHash = entry.LineHash;
            prevSeq = entry.Seq;
            all.TryAdd(entry.Seq, entry);
            if (!IsSafeName(entry.Name))
            {
                findings.Add(new(VerifyKind.ChainBroken, manifestPath, $"{lineNo} 行目: ファイル名がおかしい: {entry.Name}"));
                continue;
            }
            latest[entry.Name] = entry;
        }

        // 2. ファイル（manifest のいちばん新しい行と比べる。ログは、その大きさまでのハッシュ）
        foreach (var (name, entry) in latest.OrderBy(e => e.Key, StringComparer.Ordinal))
        {
            var full = Path.Combine(folder, name.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(full))
            {
                findings.Add(new(VerifyKind.Missing, name, $"manifest の連番 {entry.Seq} にある（{entry.Size} バイト）"));
                continue;
            }
            using var fs = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < entry.Size)
            {
                findings.Add(new(VerifyKind.Modified, name, $"短くなった（manifest {entry.Size} バイト、いま {fs.Length} バイト）"));
                continue;
            }
            if (RecordManifest.Hex(HashPrefix(fs, entry.Size)) != entry.Sha256)
            {
                findings.Add(new(VerifyKind.Modified, name, $"中身がちがう（manifest の連番 {entry.Seq}）"));
                continue;
            }
            if (fs.Length > entry.Size)
                findings.Add(new(VerifyKind.Added, name, $"manifest のあとに {fs.Length - entry.Size} バイト追記されている（記録中なら次の区切りで載る）"));
        }

        // 3. manifest にないファイル
        foreach (var file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(folder, file).Replace(Path.DirectorySeparatorChar, '/');
            if (rel.Equals(RecordManifest.FileName, StringComparison.OrdinalIgnoreCase) || latest.ContainsKey(rel)) continue;
            findings.Add(new(VerifyKind.Added, rel, "manifest にない"));
        }

        // 4. 外にある鎖の先
        if (expected != null)
        {
            if (!all.TryGetValue(expected.Seq, out var at))
                findings.Add(new(VerifyKind.DigestMismatch, manifestPath, $"連番 {expected.Seq} の行がない（最新は {prevSeq}。終わりの行が削除された）"));
            else if (at.LineHash != expected.Hash)
                findings.Add(new(VerifyKind.DigestMismatch, manifestPath, $"連番 {expected.Seq} のハッシュがちがう（鎖ごと再作成された）"));
        }
        return findings;
    }

    private static bool IsSafeName(string name) =>
        name.Length > 0 && !name.Contains("..") && !name.Contains('\\') && !name.Contains(':') && !name.StartsWith('/');

    private static byte[] HashPrefix(Stream s, long length)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[81920];
        var left = length;
        while (left > 0)
        {
            var n = s.Read(buf, 0, (int)Math.Min(buf.Length, left));
            if (n == 0) break;
            hash.AppendData(buf, 0, n);
            left -= n;
        }
        return hash.GetHashAndReset();
    }

    private static string Shorten(string s) => s.Length > 80 ? s[..80] + "…" : s;

    /// <summary>「連番:ハッシュ」（Exment にある鎖の先）を読む。</summary>
    public static bool TryParseTip(string text, out ManifestTip tip)
    {
        tip = new ManifestTip(0, "");
        var i = text.IndexOf(':');
        if (i <= 0 || !long.TryParse(text[..i], out var seq) || seq <= 0) return false;
        var hash = text[(i + 1)..].Trim().ToLowerInvariant();
        if (hash.Length != 64 || !hash.All(Uri.IsHexDigit)) return false;
        tip = new ManifestTip(seq, hash);
        return true;
    }

    /// <summary><c>--verify</c> の本体。見つけたものを書き、何もなければ 0、あれば 2、調べられなければ 1。</summary>
    public static int RunCommand(string[] args, TextWriter output)
    {
        var i = Array.FindIndex(args, a => a.Equals("--verify", StringComparison.OrdinalIgnoreCase));
        if (i < 0 || i + 1 >= args.Length)
        {
            output.WriteLine("使い方: ZRGAgent.exe --verify <session_* のフォルダー | MonitorOutputDir | events_*.log> [--digest <連番>:<ハッシュ>]");
            return 1;
        }
        var path = args[i + 1];
        ManifestTip? expected = null;
        var d = Array.FindIndex(args, a => a.Equals("--digest", StringComparison.OrdinalIgnoreCase));
        if (d >= 0)
        {
            if (d + 1 >= args.Length || !TryParseTip(args[d + 1], out var tip))
            {
                output.WriteLine("--digest は <連番>:<SHA-256 の 16 進 64 字>");
                return 1;
            }
            expected = tip;
        }
        if (!File.Exists(path) && !Directory.Exists(path))
        {
            output.WriteLine($"見つかりません: {path}");
            return 1;
        }

        try
        {
            var findings = VerifyPath(path, expected);
            foreach (var f in findings) output.WriteLine(f);
            output.WriteLine(findings.Count == 0 ? $"問題なし: {path}" : $"見つかったもの {findings.Count} 件: {path}");
            return findings.Count == 0 ? 0 : 2;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"調査できませんでした（管理者として実行してください）: {ex.Message}");
            return 1;
        }
    }
}
