using System.Buffers.Binary;
using System.Text;
using System.Text.RegularExpressions;

// 記録を ZRGMonitor（利用者のアカウント）からサービス（ZRGAgent、SYSTEM）に送る形（Z-10 の 2 段目）。
// このファイルは ZRGMonitor にもリンクして使う（同じ形を両方で使うため。名前空間はビルドの記号で分ける）。
//   つないだら、はじめに Magic（"ZRG1"）。そのあとは 1 件ずつ:
//   種類（1 バイト）・名前の長さ（2 バイト）・名前（UTF-8）・中身の長さ（4 バイト）・中身
//   種類 Append: ログ（keyboard.log など）に足す。File: ファイル（画面のキャプチャ）を 1 つ書く。
#if ZRG_MONITOR
namespace ZRGMonitor;
#else
namespace ZRGAgent;
#endif

internal enum RecordKind : byte
{
    Append = 1,
    File = 2,
}

internal sealed record RecordMessage(RecordKind Kind, string Name, byte[] Data);

internal static partial class RecordProtocol
{
    public const string PipePrefix = "ZRG-Record-";
    public static ReadOnlySpan<byte> Magic => "ZRG1"u8;
    public const int MaxNameBytes = 200;
    /// <summary>1 件の中身の上限（画面のキャプチャは 1 枚 100〜300 KB。大きい画面でも収まるように）。</summary>
    public const int MaxDataBytes = 32 * 1024 * 1024;

    /// <summary>送ってよいログの名前（Append）。</summary>
    public static readonly IReadOnlyList<string> LogNames = ["keyboard.log", "clipboard.log", "filecopy.log", "notice.log", "monitor_error.log"];

    public static string PipeName(int sessionId) => PipePrefix + sessionId;

    /// <summary>名前が送ってよいものか（フォルダーの外に書かせない。ログは決まった名前、ファイルは screenshots\日時.jpg だけ）。</summary>
    public static bool IsAllowedName(RecordKind kind, string name) => kind switch
    {
        RecordKind.Append => LogNames.Contains(name),
        RecordKind.File => ScreenshotName().IsMatch(name),
        _ => false,
    };

    [GeneratedRegex(@"^screenshots/\d{8}_\d{6}(_\d{1,3})?\.jpg$")]
    private static partial Regex ScreenshotName();

    /// <summary>1 件を 1 つのバッファーにして返す（パイプに 1 回で書くため）。</summary>
    public static byte[] Encode(RecordKind kind, string name, ReadOnlySpan<byte> data)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name);
        if (nameBytes.Length is 0 or > MaxNameBytes) throw new ArgumentException("名前の長さが範囲の外", nameof(name));
        if (data.Length > MaxDataBytes) throw new ArgumentException("中身が大きすぎる", nameof(data));
        var buf = new byte[1 + 2 + nameBytes.Length + 4 + data.Length];
        buf[0] = (byte)kind;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(1), (ushort)nameBytes.Length);
        nameBytes.CopyTo(buf, 3);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(3 + nameBytes.Length), data.Length);
        data.CopyTo(buf.AsSpan(7 + nameBytes.Length));
        return buf;
    }

    /// <summary>1 件読む。きれいに閉じられたら null。形がおかしければ <see cref="InvalidDataException"/>。</summary>
    public static async Task<RecordMessage?> ReadAsync(Stream stream, CancellationToken ct)
    {
        var head = new byte[3];
        var got = await stream.ReadAtLeastAsync(head, 3, throwOnEndOfStream: false, ct);
        if (got == 0) return null;
        if (got < 3) throw new InvalidDataException("途中で切れた");
        var kind = (RecordKind)head[0];
        if (kind is not (RecordKind.Append or RecordKind.File)) throw new InvalidDataException("種類が読めない");
        var nameLen = BinaryPrimitives.ReadUInt16LittleEndian(head.AsSpan(1));
        if (nameLen is 0 or > MaxNameBytes) throw new InvalidDataException("名前の長さが範囲の外");
        var nameBytes = new byte[nameLen];
        await stream.ReadExactlyAsync(nameBytes, ct);
        var lenBytes = new byte[4];
        await stream.ReadExactlyAsync(lenBytes, ct);
        var dataLen = BinaryPrimitives.ReadInt32LittleEndian(lenBytes);
        if (dataLen is < 0 or > MaxDataBytes) throw new InvalidDataException("中身の長さが範囲の外");
        var data = new byte[dataLen];
        await stream.ReadExactlyAsync(data, ct);
        return new RecordMessage(kind, Encoding.UTF8.GetString(nameBytes), data);
    }
}
