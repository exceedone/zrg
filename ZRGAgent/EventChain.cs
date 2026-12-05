using System.Security.Cryptography;
using System.Text;

namespace ZRGAgent;

/// <summary>
/// events_*.log の行の鎖（Z-10 の 2 段目）。行の終わりに「タブ・#・鎖のハッシュ」を付ける。
/// 鎖のハッシュ = SHA-256（前の行の鎖のハッシュ + 改行 + この行の字）。1 行目の「前」はファイルの名前から作る。
/// 鎖を付ける前（Z-10 の 2 段目より前）の行がはじめにあれば、確かめられない行として数えるだけにする。
/// </summary>
public static class EventChain
{
    public const string Marker = "\t#";

    public static string Genesis(string fileName) => RecordManifest.Hex(SHA256.HashData(Encoding.UTF8.GetBytes("ZRG-events\t" + fileName)));

    public static string Next(string prev, string content) => RecordManifest.Hex(SHA256.HashData(Encoding.UTF8.GetBytes(prev + "\n" + content)));

    /// <summary>行を、字と鎖のハッシュに分ける（鎖がなければ false）。</summary>
    public static bool TrySplit(string line, out string content, out string hash)
    {
        var i = line.LastIndexOf(Marker, StringComparison.Ordinal);
        if (i < 0 || line.Length - i - Marker.Length != 64)
        {
            content = line;
            hash = "";
            return false;
        }
        content = line[..i];
        hash = line[(i + Marker.Length)..];
        return true;
    }

    /// <summary>ファイルのいちばん新しい鎖のハッシュ（続きを書くため）。鎖のある行がなければ、はじめの値。</summary>
    public static string LastHash(string path)
    {
        var last = Genesis(Path.GetFileName(path));
        if (!File.Exists(path)) return last;
        foreach (var line in ReadLines(path))
            if (TrySplit(line, out _, out var h)) last = h;
        return last;
    }

    private static IEnumerable<string> ReadLines(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        while (reader.ReadLine() is { } line)
            if (line.Length > 0) yield return line;
    }

    public static List<VerifyFinding> Verify(string path)
    {
        var findings = new List<VerifyFinding>();
        var name = Path.GetFileName(path);
        var prev = Genesis(name);
        var chained = false;
        var legacy = 0;
        var no = 0;
        foreach (var line in ReadLines(path))
        {
            no++;
            if (!TrySplit(line, out var content, out var hash))
            {
                if (!chained) { legacy++; continue; }
                findings.Add(new(VerifyKind.ChainBroken, name, $"{no} 行目に鎖がない（追加された・変更された）"));
                continue;
            }
            chained = true;
            if (Next(prev, content) != hash)
                findings.Add(new(VerifyKind.ChainBroken, name, $"{no} 行目: 鎖が合わない（この行か、前の行が削除された・変更された・入れ替えられた）"));
            prev = hash;
        }
        if (legacy > 0 && !chained)
            findings.Add(new(VerifyKind.NoManifest, name, $"鎖のない行だけ（{legacy} 行。Z-10 の 2 段目より前のもの）"));
        return findings;
    }
}
