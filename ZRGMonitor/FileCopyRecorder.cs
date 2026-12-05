using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace ZRGMonitor;

/// <summary>いまの時刻。テストでは差しかえる。</summary>
internal interface IClock
{
    DateTime Now { get; }
}

internal sealed class SystemClock : IClock
{
    public static SystemClock Instance { get; } = new();
    public DateTime Now => DateTime.Now;
}

/// <summary>ファイルの大きさ・更新日時（読んだときのもの）。</summary>
internal sealed record FileMeta(long Size, DateTime Modified, bool IsFolder);

/// <summary>ファイル システム（読むだけ）。テストでは差しかえる。</summary>
internal interface IFileSystem
{
    /// <summary>ないときは null。</summary>
    FileMeta? Stat(string path);

    /// <summary>中身を読む（最終アクセス日時を変えない形で）。</summary>
    Stream OpenRead(string path);
}

/// <summary>本物: 読むときは QuietRead（最終アクセス日時を変えない）。</summary>
internal sealed class WindowsFileSystem : IFileSystem
{
    public static WindowsFileSystem Instance { get; } = new();

    public FileMeta? Stat(string path)
    {
        try
        {
            var dir = new DirectoryInfo(path);
            if (dir.Exists) return new FileMeta(0, dir.LastWriteTime, true);
            var file = new FileInfo(path);
            return file.Exists ? new FileMeta(file.Length, file.LastWriteTime, false) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public Stream OpenRead(string path) => QuietRead.OpenRead(path, 1024 * 1024, FileOptions.SequentialScan);
}

/// <summary>ファイル 1 つの大きさ・更新日時・SHA-256（上限を超えたら省く）。</summary>
internal static class FileFingerprint
{
    public sealed record Result(long? Size, DateTime? Modified, string? Sha256, string? Skipped, bool IsFolder);

    public static Result Describe(IFileSystem fs, string path, long hashMaxBytes)
    {
        var meta = fs.Stat(path);
        if (meta == null) return new Result(null, null, null, FileCopyLog.SkipUnreadable, false);
        if (meta.IsFolder) return new Result(null, meta.Modified, null, FileCopyLog.SkipFolder, true);
        if (hashMaxBytes <= 0) return new Result(meta.Size, meta.Modified, null, FileCopyLog.SkipDisabled, false);
        if (meta.Size > hashMaxBytes) return new Result(meta.Size, meta.Modified, null, FileCopyLog.SkipTooLarge, false);
        try
        {
            using var stream = fs.OpenRead(path);
            var hash = Convert.ToHexStringLower(SHA256.HashData(stream));
            return new Result(meta.Size, meta.Modified, hash, null, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new Result(meta.Size, meta.Modified, null, FileCopyLog.SkipUnreadable, false);
        }
    }
}

/// <summary>
/// 持ちこみの照らし合わせ（Z-09。設計メモ の 3 章）。手元の PC からクリップボードに入ったファイルの名前を覚え、
/// 見張るフォルダーにできたファイルの名前と、決めた時間（既定 30 分）のうちに合えば「持ちこみ」とする。
/// 同じ名前があって Windows が付けかえた名前（<c>a (2).txt</c>・<c>a - コピー.txt</c>・<c>a - Copy.txt</c>）も合わせる。
/// </summary>
internal sealed partial class PasteMatcher(TimeSpan window)
{
    public sealed record Pending(string Name, long? Size, DateTime CopiedAt);

    private readonly List<Pending> _pending = [];

    public TimeSpan Window => window;

    /// <summary>覚える（フォルダーは覚えない。中のファイルは「フォルダー\ファイル」の名前で来る）。同じ名前は新しいほうにする。</summary>
    public void Remember(IEnumerable<VirtualFile> files, DateTime now)
    {
        lock (_pending)
        {
            Expire(now);
            foreach (var f in files)
            {
                if (f.IsFolder) continue;
                var leaf = LeafOf(f.Name);
                if (leaf.Length == 0) continue;
                _pending.RemoveAll(p => string.Equals(LeafOf(p.Name), leaf, StringComparison.OrdinalIgnoreCase));
                _pending.Add(new Pending(f.Name, f.Size, now));
            }
        }
    }

    /// <summary>まだ時間のうちに覚えているものがあるか（なければ、できたファイルを見ない）。</summary>
    public bool HasPending(DateTime now)
    {
        lock (_pending)
        {
            Expire(now);
            return _pending.Count > 0;
        }
    }

    /// <summary>できたファイルのパスが、覚えた名前と合うか。合ったものは覚えたまま（ほかのフォルダーにも貼れるので）。</summary>
    public bool TryMatch(string createdPath, DateTime now, out Pending match)
    {
        match = null!;
        var leaf = LeafOf(createdPath);
        if (leaf.Length == 0) return false;
        var normalized = Normalize(leaf);
        lock (_pending)
        {
            Expire(now);
            for (var i = _pending.Count - 1; i >= 0; i--)
            {
                var p = _pending[i];
                var name = LeafOf(p.Name);
                if (string.Equals(name, leaf, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    match = p;
                    return true;
                }
            }
        }
        return false;
    }

    private void Expire(DateTime now) => _pending.RemoveAll(p => now - p.CopiedAt > window || now < p.CopiedAt - TimeSpan.FromMinutes(5));

    public static string LeafOf(string path)
    {
        var trimmed = path.TrimEnd('\\', '/');
        var i = trimmed.LastIndexOfAny(['\\', '/']);
        return i < 0 ? trimmed : trimmed[(i + 1)..];
    }

    /// <summary>Windows が同じ名前を避けて付けかえた名前を、もとの名前に戻す（<c>a (2).txt</c>・<c>a - コピー.txt</c>・<c>a - コピー (2).txt</c>・<c>a - Copy.txt</c> → <c>a.txt</c>）。</summary>
    public static string Normalize(string leaf)
    {
        var ext = Path.GetExtension(leaf);
        var stem = leaf[..^ext.Length];
        var m = ConflictSuffix().Match(stem);
        return m.Success && m.Groups[1].Value.Length > 0 ? m.Groups[1].Value + ext : leaf;
    }

    [GeneratedRegex(@"^(.*?)(?: - (?:コピー|Copy))?(?: \(\d{1,4}\))?$")]
    private static partial Regex ConflictSuffix();
}

/// <summary>持ちこみを見るフォルダー（Z-09）。その利用者のデスクトップ・ドキュメント・ダウンロードに、設定で足したもの。</summary>
internal static class PasteFolders
{
    /// <summary>
    /// ないもの・同じもの・ほかのフォルダーの下のもの（下も見るので要らない）を除いて返す。
    /// <paramref name="extra"/> の %USERPROFILE% などは <paramref name="expand"/> で読む（そのセッションの利用者のもの）。
    /// </summary>
    public static List<string> Resolve(IEnumerable<string?> defaults, IEnumerable<string> extra, Func<string, bool> exists, Func<string, string> expand)
    {
        var all = new List<string>();
        foreach (var raw in defaults.Concat(extra.Select(expand)))
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string full;
            try
            {
                full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw.Trim()));
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }
            if (!exists(full)) continue;
            if (all.Any(a => a.Equals(full, StringComparison.OrdinalIgnoreCase))) continue;
            all.Add(full);
        }
        return all.Where(a => !all.Any(b => !ReferenceEquals(a, b) && IsUnder(a, b))).ToList();
    }

    private static bool IsUnder(string path, string parent) =>
        path.Length > parent.Length && path.StartsWith(parent, StringComparison.OrdinalIgnoreCase)
        && (path[parent.Length] == '\\' || path[parent.Length] == '/' || parent.EndsWith('\\'));
}

/// <summary>
/// クリップボードのファイルと、持ちこみでできたファイルを filecopy.log に書く（Z-09）。中身は残さない（名前・大きさ・日時・SHA-256 まで）。
/// - CF_HDROP（サーバーのファイル）: 持ち出し（Out）。それぞれの大きさ・更新日時・SHA-256（クリップボードに入った時点）。
/// - FileGroupDescriptorW: 持ち主が rdpclip（手元の PC から）なら持ちこみ（In）。名前・大きさを書き、名前を覚えて見張るフォルダーと照らす。
///   ほかのプロセス（サーバーの zip の中など）なら持ち出し（Out。中身は読めないので名前・大きさだけ）。
/// 重い処理（SHA-256・できたファイルの書き終わりを待つ）は <paramref name="runBackground"/> で（クリップボードの窓の処理を止めない）。
/// </summary>
internal sealed class FileCopyRecorder(
    TextWriter log,
    FileCopySettings settings,
    IFileSystem fs,
    IClock clock,
    Action<Action> runBackground,
    Action<TimeSpan> sleep)
{
    public const string RdpClipProcess = "rdpclip";
    /// <summary>できたファイルが書き終わるのを待つ上限。</summary>
    public static readonly TimeSpan SettleTimeout = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan SettlePoll = TimeSpan.FromSeconds(1);

    private readonly PasteMatcher _matcher = new(settings.MatchWindow);
    private readonly Dictionary<string, DateTime> _reported = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>同時に読むのは 1 つ（ディスクを取り合わない）。</summary>
    private readonly SemaphoreSlim _hashGate = new(1, 1);

    public PasteMatcher Matcher => _matcher;

    public static FileCopyRecorder CreateDefault(TextWriter log, FileCopySettings settings) =>
        new(log, settings, WindowsFileSystem.Instance, SystemClock.Instance,
            work => Task.Run(() =>
            {
                try { work(); }
                catch (Exception ex) { log.WriteLine($"{DateTime.Now:o}\t# 記録できませんでした: {ex.GetType().Name}"); }
            }),
            Thread.Sleep);

    /// <summary>CF_HDROP（サーバーのファイルのパス）。持ち出し。</summary>
    public void OnDropFiles(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0) return;
        var now = clock.Now;
        var list = paths.Take(FileCopyLog.MaxFilesPerCopy).ToList();
        var more = paths.Count - list.Count;
        runBackground(() =>
        {
            foreach (var path in list)
            {
                var r = Fingerprint(path);
                Write(new FileCopyEntry(now, FileCopyDirection.Out, FileCopyLog.StageClipboard, PasteMatcher.LeafOf(path), path,
                    r.Size, r.Modified, r.Sha256, r.Skipped, r.IsFolder));
            }
            if (more > 0) WriteTooMany(now, FileCopyDirection.Out, more, null);
        });
    }

    /// <summary>FileGroupDescriptorW（仮想のファイル）。<paramref name="owner"/> はクリップボードの持ち主のプロセスの名前（分からなければ null）。</summary>
    public void OnVirtualFiles(IReadOnlyList<VirtualFile> files, string? owner)
    {
        if (files.Count == 0) return;
        var now = clock.Now;
        var direction = DirectionOf(owner);
        var source = owner ?? "unknown";
        foreach (var f in files.Take(FileCopyLog.MaxFilesPerCopy))
            Write(new FileCopyEntry(now, direction, FileCopyLog.StageClipboard, f.Name, null, f.Size, f.Modified, null,
                f.IsFolder ? FileCopyLog.SkipFolder : FileCopyLog.SkipVirtual, f.IsFolder, source));
        if (files.Count > FileCopyLog.MaxFilesPerCopy) WriteTooMany(now, direction, files.Count - FileCopyLog.MaxFilesPerCopy, source);
        if (direction == FileCopyDirection.In) _matcher.Remember(files, now);
    }

    /// <summary>持ち主が rdpclip（RDP のクリップボード）なら手元の PC から（In）。分からないときも In（RDP のセッションでは、ほとんどが rdpclip のため）。</summary>
    public static FileCopyDirection DirectionOf(string? owner) =>
        owner == null || owner.Equals(RdpClipProcess, StringComparison.OrdinalIgnoreCase) ? FileCopyDirection.In : FileCopyDirection.Out;

    /// <summary>見張るフォルダーにファイルができた（FileSystemWatcher の Created・Renamed）。覚えた名前と合えば、書き終わるのを待って記録する。</summary>
    public void OnFileCreated(string path)
    {
        var now = clock.Now;
        if (!_matcher.HasPending(now)) return;
        if (!_matcher.TryMatch(path, now, out var match)) return;
        lock (_reported)
        {
            foreach (var old in _reported.Where(r => now - r.Value > _matcher.Window).Select(r => r.Key).ToList()) _reported.Remove(old);
            if (!_reported.TryAdd(path, now)) return;
        }
        runBackground(() =>
        {
            var meta = WaitForComplete(path, match.Size);
            if (meta is { IsFolder: true }) return;
            var r = meta == null ? new FileFingerprint.Result(null, null, null, FileCopyLog.SkipUnreadable, false) : Fingerprint(path);
            Write(new FileCopyEntry(clock.Now, FileCopyDirection.In, FileCopyLog.StagePasted, match.Name, path,
                r.Size, r.Modified, r.Sha256, r.Skipped, false, $"clipboard@{match.CopiedAt:o}"));
        });
    }

    /// <summary>
    /// 書き終わるのを待つ（貼っている間は、中身が手元の PC から少しずつ来る）。大きさがクリップボードの大きさになったら、
    /// 大きさが分からなければ 2 回続けて同じ大きさなら、書き終わったとみなす。消えたら null。
    /// </summary>
    public FileMeta? WaitForComplete(string path, long? expectedSize)
    {
        var until = clock.Now + SettleTimeout;
        long? last = null;
        while (true)
        {
            var meta = fs.Stat(path);
            if (meta == null || meta.IsFolder) return meta;
            if (expectedSize is { } size ? meta.Size >= size : last == meta.Size) return meta;
            if (clock.Now >= until) return meta;
            last = meta.Size;
            sleep(SettlePoll);
        }
    }

    private FileFingerprint.Result Fingerprint(string path)
    {
        _hashGate.Wait();
        try
        {
            return FileFingerprint.Describe(fs, path, settings.HashMaxBytes);
        }
        finally
        {
            _hashGate.Release();
        }
    }

    private void WriteTooMany(DateTime now, FileCopyDirection direction, int more, string? source) =>
        Write(new FileCopyEntry(now, direction, FileCopyLog.StageClipboard, $"（ほか {more} 件）", null, null, null, null,
            FileCopyLog.SkipTooMany, false, source));

    private void Write(FileCopyEntry e) => log.WriteLine(FileCopyLog.Format(e));
}
