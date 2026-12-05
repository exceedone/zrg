using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ZRGVault;

// Z-18 ZRG Vault: Exment に置く形（設計メモ の 5 章）。
// どれも JSON の文字列にして Exment の項目（テキスト）に入れる。バイト列は base64。
// 形を変えるときは v を上げ、前の v も読めるようにする。

/// <summary>パスワードなどの中身（暗号化する前）。ToString・例外に中身を出さない。</summary>
public sealed class VaultSecret
{
    /// <summary>種類。1 段目は "rdp" だけ（SSH・Web の管理画面は、同じ形に足せるようにしておく）。</summary>
    [JsonPropertyName("kind")] public string Kind { get; init; } = "rdp";

    /// <summary>つなぐ先。Exment の一覧にも平文で置くが、つなぐときはこちら（暗号の中）を使う（6.2）。</summary>
    [JsonPropertyName("host")] public string Host { get; init; } = "";

    [JsonPropertyName("port")] public int Port { get; init; } = 3389;

    [JsonPropertyName("user_name")] public string UserName { get; init; } = "";

    [JsonPropertyName("password")] public string Password { get; init; } = "";

    /// <summary>秘密のメモ（平文で置いてよいメモは Exment の側の項目に）。</summary>
    [JsonPropertyName("notes")] public string? Notes { get; init; }

    public override string ToString() => $"VaultSecret({Kind}, {Host}:{Port}, {UserName}, password=***)";
}

/// <summary>項目の暗号文（zrg_vault_entries の secret）。AES-256-GCM。</summary>
public sealed record SealedEntry
{
    public const int CurrentVersion = 1;
    public const string Algorithm = "A256GCM";

    [JsonPropertyName("v")] public int V { get; init; } = CurrentVersion;
    [JsonPropertyName("alg")] public string Alg { get; init; } = Algorithm;

    /// <summary>項目の ID（作った PC が決める GUID）。暗号の付加データに入るので、ほかの項目へ移すと戻せない。</summary>
    [JsonPropertyName("entry_id")] public string EntryId { get; init; } = "";

    /// <summary>項目の版。パスワードを変えるたびに上げる。付加データに入る。</summary>
    [JsonPropertyName("entry_version")] public int EntryVersion { get; init; }

    [JsonPropertyName("nonce")] public byte[] Nonce { get; init; } = [];
    [JsonPropertyName("ct")] public byte[] Ciphertext { get; init; } = [];
    [JsonPropertyName("tag")] public byte[] Tag { get; init; } = [];
}

/// <summary>PC（か回復用の鍵）の公開鍵で包んだ項目の鍵（zrg_entry_keys の 1 行）。RSA-OAEP（SHA-256）。</summary>
public sealed record WrappedKey
{
    public const int CurrentVersion = 1;
    public const string Algorithm = "RSA-OAEP-256";

    [JsonPropertyName("v")] public int V { get; init; } = CurrentVersion;
    [JsonPropertyName("alg")] public string Alg { get; init; } = Algorithm;
    [JsonPropertyName("entry_id")] public string EntryId { get; init; } = "";
    [JsonPropertyName("entry_version")] public int EntryVersion { get; init; }

    /// <summary>包んだ相手の公開鍵の指紋（<see cref="KeyFingerprint"/>）。</summary>
    [JsonPropertyName("kid")] public string KeyId { get; init; } = "";

    [JsonPropertyName("wk")] public byte[] Wrapped { get; init; } = [];

    /// <summary>Z-07 の承認で足した包みの期限（なければ無期限）。過ぎた包みは使わない（暗号では縛れない。7 章の 8）。</summary>
    [JsonPropertyName("expires_at")] public DateTimeOffset? ExpiresAt { get; init; }
}

/// <summary>PC の公開鍵の指紋: SubjectPublicKeyInfo（DER）の SHA-256 を小文字の 16 進で。画面では 4 文字ずつ区切って照らす。</summary>
public static class KeyFingerprint
{
    public static string Of(ReadOnlySpan<byte> subjectPublicKeyInfo) =>
        Convert.ToHexStringLower(SHA256.HashData(subjectPublicKeyInfo));

    /// <summary>画面に出す形（例: 1a2b 3c4d …）。</summary>
    public static string ForDisplay(string fingerprint)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < fingerprint.Length; i += 4)
        {
            if (i > 0) sb.Append(' ');
            sb.Append(fingerprint, i, Math.Min(4, fingerprint.Length - i));
        }
        return sb.ToString();
    }
}

/// <summary>JSON の読み書き。</summary>
public static class VaultJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);

    /// <summary>読めないとき <see cref="VaultFormatException"/>（中身は文に入れない）。</summary>
    public static T Deserialize<T>(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(json, Options) ?? throw new VaultFormatException($"{typeof(T).Name} が空です");
        }
        catch (JsonException e)
        {
            throw new VaultFormatException($"{typeof(T).Name} の形が読めません", e);
        }
    }
}

/// <summary>Vault の形・暗号の失敗。メッセージに秘密・鍵を入れない。</summary>
public class VaultException(string message, Exception? inner = null) : Exception(message, inner);

public sealed class VaultFormatException(string message, Exception? inner = null) : VaultException(message, inner);
