using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

// ログオンの直後の確かめ（Z-12 の (b)）で、ZRGMonitor（利用者のアカウント。窓を出して 6 桁を聞くだけ）とサービス（ZRGAgent。確かめる）が話す形。
// このファイルは ZRGMonitor にもリンクして使う（RecordProtocol と同じ。名前空間はビルドの記号で分ける）。
//   つないだら、はじめに Magic（"ZRV1"）。そのあとは「聞く → 答える」を 1 つずつ:
//   長さ（4 バイト）・中身（UTF-8 の JSON）。聞くのは LogonVerifyRequest、答えは LogonVerifyResponse。
//   判定はサービスだけがする（ZRGMonitor は利用者が殺せるので、答えがないのは「通っていない」）。
#if ZRG_MONITOR
namespace ZRGMonitor;
#else
namespace ZRGAgent;
#endif

/// <summary>ZRGMonitor が聞くこと。<see cref="Type"/> は <see cref="LogonVerifyProtocol.TypeStatus"/> か <see cref="LogonVerifyProtocol.TypeCode"/>。</summary>
internal sealed record LogonVerifyRequest(string Type, string? Code = null);

/// <summary>サービスの答え。<see cref="Status"/> は <see cref="LogonVerifyStatus"/> の字。残りの秒・残りの回数と、窓に出す文。</summary>
internal sealed record LogonVerifyResponse(string Status, int SecondsLeft, int AttemptsLeft, string Message);

/// <summary>答えの状態。</summary>
internal static class LogonVerifyStatus
{
    /// <summary>まだ確かめていない（6 桁を待っている）。</summary>
    public const string Pending = "pending";
    /// <summary>通った（または、決まりにより確かめずに通した）。窓を閉じてよい。</summary>
    public const string Passed = "passed";
    /// <summary>コードが違った（まだ試せる）。</summary>
    public const string Wrong = "wrong";
    /// <summary>Exment に届かず確かめられなかった（時間のうちならもう一度試せる）。</summary>
    public const string Unavailable = "unavailable";
    /// <summary>ひとつ前のコードを確かめている途中。</summary>
    public const string Busy = "busy";
    /// <summary>通らなかった（もう試せない）。</summary>
    public const string Failed = "failed";
    /// <summary>このセッションには、いま確かめることがない。</summary>
    public const string NotPending = "notPending";

    /// <summary>この答えで窓の役目が終わるか。</summary>
    public static bool IsFinal(string status) => status is Passed or Failed or NotPending;
}

internal static class LogonVerifyProtocol
{
    public const string PipePrefix = "ZRG-Verify-";
    public static ReadOnlySpan<byte> Magic => "ZRV1"u8;
    /// <summary>1 件の中身の上限（短い JSON だけ）。</summary>
    public const int MaxMessageBytes = 4096;
    /// <summary>コードの字の数の上限（これより長いものは、読むまでもなく違う）。</summary>
    public const int MaxCodeLength = 16;

    public const string TypeStatus = "status";
    public const string TypeCode = "code";

    private static readonly JsonSerializerOptions s_json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static string PipeName(int sessionId) => PipePrefix + sessionId;

    /// <summary>コードの形（数字 6 つ。ASCII の 0〜9 だけ）。</summary>
    public static bool IsCode(string? code) => code is { Length: 6 } && code.All(c => c is >= '0' and <= '9');

    /// <summary>1 件を「長さ・中身」の 1 つのバッファーにする。</summary>
    public static byte[] Encode<T>(T message)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(message, s_json);
        if (body.Length > MaxMessageBytes) throw new ArgumentException("中身が大きすぎる", nameof(message));
        var buf = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(buf, body.Length);
        body.CopyTo(buf, 4);
        return buf;
    }

    public static async Task WriteAsync<T>(Stream stream, T message, CancellationToken ct)
    {
        await stream.WriteAsync(Encode(message), ct);
        await stream.FlushAsync(ct);
    }

    /// <summary>1 件読む。きれいに閉じられたら null。形がおかしければ <see cref="InvalidDataException"/>。</summary>
    public static async Task<T?> ReadAsync<T>(Stream stream, CancellationToken ct) where T : class
    {
        var head = new byte[4];
        var got = await stream.ReadAtLeastAsync(head, 4, throwOnEndOfStream: false, ct);
        if (got == 0) return null;
        if (got < 4) throw new InvalidDataException("途中で切れた");
        var len = BinaryPrimitives.ReadInt32LittleEndian(head);
        if (len is <= 0 or > MaxMessageBytes) throw new InvalidDataException("中身の長さが範囲の外");
        var body = new byte[len];
        await stream.ReadExactlyAsync(body, ct);
        try
        {
            return JsonSerializer.Deserialize<T>(body, s_json) ?? throw new InvalidDataException("中身が空");
        }
        catch (JsonException)
        {
            throw new InvalidDataException("中身が読めない");
        }
    }
}
