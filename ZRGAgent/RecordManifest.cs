using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace ZRGAgent;

/// <summary>鎖のいちばん新しい行（鎖の先）。Exment に送る（RecordDigest）。</summary>
public sealed record ManifestTip(long Seq, string Hash);

/// <summary>manifest.tsv の 1 行。</summary>
public sealed record ManifestEntry(long Seq, DateTime Time, string Name, long Size, string Sha256, string Prev, string LineHash);

/// <summary>
/// session_* ごとのハッシュの鎖（manifest.tsv。Z-10 の 2 段目）。書くのはサービスだけ。
/// 1 行は「連番・日時・ファイル名・大きさ・SHA-256・前の行のハッシュ」（タブ区切り）。行のハッシュは、その行の字（改行を除く）の SHA-256。
/// 1 行目の「前の行のハッシュ」は、フォルダーの名前から作る（ほかのフォルダーの manifest を持ってきても合わないように）。
/// ログ（keyboard.log など）は追記するので、区切りごとに「その時点のファイル全体」の大きさとハッシュを 1 行足す。
/// </summary>
public sealed class RecordManifest : IDisposable
{
    public const string FileName = "manifest.tsv";
    private readonly FileStream _stream;
    private readonly object _lock = new();

    public ManifestTip? Tip { get; private set; }

    private RecordManifest(FileStream stream, ManifestTip? tip)
    {
        _stream = stream;
        Tip = tip;
    }

    public static string Genesis(string folderName) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes("ZRG-manifest\t" + folderName)));

    public static string Hex(ReadOnlySpan<byte> hash) => Convert.ToHexStringLower(hash);

    public static string LineHash(string line) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes(line)));

    /// <summary>開く（あれば続きから）。</summary>
    public static RecordManifest Open(string folderPath)
    {
        var path = Path.Combine(folderPath, FileName);
        ManifestTip? tip = null;
        if (File.Exists(path))
        {
            var last = Read(path).LastOrDefault(e => e.Entry != null).Entry;
            if (last != null) tip = new ManifestTip(last.Seq, last.LineHash);
        }
        var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
        return new RecordManifest(fs, tip);
    }

    /// <summary>1 行足して、鎖の先を返す。</summary>
    public ManifestTip Append(string name, long size, string sha256, DateTime time)
    {
        lock (_lock)
        {
            var seq = (Tip?.Seq ?? 0) + 1;
            var prev = Tip?.Hash ?? Genesis(Path.GetFileName(Path.GetDirectoryName(_stream.Name)!));
            var line = string.Join('\t', seq.ToString(CultureInfo.InvariantCulture), time.ToString("yyyy-MM-ddTHH:mm:ss.fffzzz", CultureInfo.InvariantCulture),
                name, size.ToString(CultureInfo.InvariantCulture), sha256, prev);
            _stream.Write(Encoding.UTF8.GetBytes(line + "\n"));
            _stream.Flush(flushToDisk: true);
            Tip = new ManifestTip(seq, LineHash(line));
            return Tip;
        }
    }

    /// <summary>読む（行の番号と、読めた行。読めない行は Entry が null）。</summary>
    public static List<(int LineNo, string Text, ManifestEntry? Entry)> Read(string path)
    {
        var list = new List<(int, string, ManifestEntry?)>();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        var no = 0;
        while (reader.ReadLine() is { } line)
        {
            no++;
            if (line.Length == 0) continue;
            list.Add((no, line, Parse(line)));
        }
        return list;
    }

    private static ManifestEntry? Parse(string line)
    {
        var f = line.Split('\t');
        if (f.Length != 6) return null;
        if (!long.TryParse(f[0], NumberStyles.None, CultureInfo.InvariantCulture, out var seq)) return null;
        if (!DateTime.TryParse(f[1], CultureInfo.InvariantCulture, DateTimeStyles.None, out var time)) return null;
        if (!long.TryParse(f[3], NumberStyles.None, CultureInfo.InvariantCulture, out var size)) return null;
        if (f[4].Length != 64 || f[5].Length != 64) return null;
        return new ManifestEntry(seq, time, f[2], size, f[4], f[5], LineHash(line));
    }

    /// <summary>そのフォルダーの鎖の先（manifest がなければ null）。保存期間で消す前に、消したものの鎖の先を残すため。</summary>
    public static ManifestTip? ReadTip(string folderPath)
    {
        var path = Path.Combine(folderPath, FileName);
        if (!File.Exists(path)) return null;
        var last = Read(path).LastOrDefault(e => e.Entry != null).Entry;
        return last == null ? null : new ManifestTip(last.Seq, last.LineHash);
    }

    public void Dispose()
    {
        lock (_lock) _stream.Dispose();
    }
}
