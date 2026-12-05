using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace ZRGVault;

// Z-18 ZRG Vault: PC の公開鍵の承認書（設計メモ の 4.3）。
// Exment の「有効」の印だけを信じると、Exment の管理者（DB を触れる人）が自分の鍵を「有効な PC」として足し、
// 次に包まれる項目の鍵を読めてしまう。なので、各 PC の設定に固定した Vault の管理者の鍵（指紋）で署名された
// 公開鍵にだけ包む。署名は RSA-PSS（SHA-256）。

public sealed record DeviceEndorsement
{
    public const int CurrentVersion = 1;

    [JsonPropertyName("v")] public int V { get; init; } = CurrentVersion;

    /// <summary>承認した PC の公開鍵の指紋。</summary>
    [JsonPropertyName("device_fingerprint")] public string DeviceFingerprint { get; init; } = "";

    /// <summary>Windows の利用者（DOMAIN\user・UPN）。</summary>
    [JsonPropertyName("user_name")] public string UserName { get; init; } = "";

    [JsonPropertyName("machine_name")] public string MachineName { get; init; } = "";

    /// <summary>tpm・software・recovery。</summary>
    [JsonPropertyName("key_kind")] public string KeyKind { get; init; } = "";

    [JsonPropertyName("issued_at")] public DateTimeOffset IssuedAt { get; init; }

    /// <summary>署名した管理者の公開鍵（SubjectPublicKeyInfo）。指紋が PC の設定に固定されたものと合うときだけ使う。</summary>
    [JsonPropertyName("admin_public_key")] public byte[] AdminPublicKey { get; init; } = [];

    [JsonPropertyName("signature")] public byte[] Signature { get; init; } = [];

    /// <summary>署名する中身（改行で区切った文字。値に改行は入れない）。</summary>
    internal static byte[] ToBeSigned(string deviceFingerprint, string userName, string machineName, string keyKind, DateTimeOffset issuedAt)
    {
        foreach (var s in new[] { deviceFingerprint, userName, machineName, keyKind })
            if (s.Contains('\n') || s.Contains('\r')) throw new VaultFormatException("承認書の値に改行は入れられません");
        return Encoding.UTF8.GetBytes(
            $"ZRG-Vault-Endorse-v1\n{deviceFingerprint}\n{userName}\n{machineName}\n{keyKind}\n{issuedAt.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}");
    }

    public static string KindName(DeviceKeyKind kind) => kind switch
    {
        DeviceKeyKind.Tpm => "tpm",
        DeviceKeyKind.Software => "software",
        _ => "recovery",
    };

    /// <summary>管理者が、指紋を照らした PC の公開鍵に署名する。</summary>
    public static DeviceEndorsement Sign(IVaultSigner admin, byte[] devicePublicKey, string userName, string machineName, DeviceKeyKind kind, DateTimeOffset issuedAt)
    {
        var fp = KeyFingerprint.Of(devicePublicKey);
        var issued = DateTimeOffset.FromUnixTimeSeconds(issuedAt.ToUnixTimeSeconds());
        var data = ToBeSigned(fp, userName, machineName, KindName(kind), issued);
        return new DeviceEndorsement
        {
            DeviceFingerprint = fp,
            UserName = userName,
            MachineName = machineName,
            KeyKind = KindName(kind),
            IssuedAt = issued,
            AdminPublicKey = admin.PublicKey,
            Signature = admin.Sign(data),
        };
    }

    /// <summary>
    /// 承認書を確かめる: 署名した鍵が固定の管理者の鍵か・署名が正しいか・承認書の指紋がこの公開鍵か。
    /// 通らないときは理由（秘密は入らない）を返す。
    /// </summary>
    public bool Verify(byte[] devicePublicKey, IReadOnlyCollection<string> trustedAdminFingerprints, out string reason)
    {
        if (V != CurrentVersion) { reason = $"知らない承認書の形です（v={V}）"; return false; }
        if (KeyFingerprint.Of(devicePublicKey) != DeviceFingerprint) { reason = "承認書の指紋が、この PC の公開鍵と違います"; return false; }
        var adminFp = KeyFingerprint.Of(AdminPublicKey);
        if (!trustedAdminFingerprints.Contains(adminFp, StringComparer.OrdinalIgnoreCase)) { reason = "承認書に署名した鍵が、この PC の設定の管理者の鍵ではありません"; return false; }
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo(AdminPublicKey, out _);
            var data = ToBeSigned(DeviceFingerprint, UserName, MachineName, KeyKind, IssuedAt);
            if (!rsa.VerifyData(data, Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)) { reason = "承認書の署名が正しくありません"; return false; }
        }
        catch (Exception e) when (e is CryptographicException or VaultFormatException)
        {
            reason = "承認書が読めません";
            return false;
        }
        reason = "";
        return true;
    }
}
