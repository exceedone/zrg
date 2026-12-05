using System.Security.Cryptography;

namespace ZRGVault;

// Z-18 ZRG Vault: 回復用の鍵（設計メモ の 4.4）。
// PC が全部使えなくなったときだけ使う。RSA 4096 をソフトウェアで作り、秘密鍵は
// PKCS#8 を PBKDF2（SHA-256）と AES-256-CBC で暗号化した PEM（.NET の標準）にして、紙（印刷）か USB にだけ置く。
// 合言葉は PEM と別の人が持つ（2 人がそろわないと使えない）。秘密鍵は Exment にもこの PC のディスクにも書かない。

public sealed record RecoveryKeyMaterial(byte[] PublicKey, string Fingerprint, string EncryptedPrivateKeyPem);

public static class RecoveryKey
{
    public const int RsaBits = 4096;

    /// <summary>PBKDF2 の回数。OWASP の PBKDF2-HMAC-SHA256 のすすめ（600,000 回）。</summary>
    public const int DefaultIterations = 600_000;

    public const int MinPassphraseLength = 20;

    /// <summary>回復用の鍵を作る。返した PEM は呼んだ側が紙・USB に出し、メモリーから捨てる。</summary>
    public static RecoveryKeyMaterial Generate(ReadOnlySpan<char> passphrase, int iterations = DefaultIterations)
    {
        CheckPassphrase(passphrase);
        if (iterations < 100_000 && iterations != TestIterations) throw new ArgumentOutOfRangeException(nameof(iterations));
        using var rsa = RSA.Create(RsaBits);
        var pub = rsa.ExportSubjectPublicKeyInfo();
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(passphrase,
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterations));
        return new RecoveryKeyMaterial(pub, KeyFingerprint.Of(pub), pem);
    }

    /// <summary>テストだけで使う少ない回数（遅くしないため）。</summary>
    internal const int TestIterations = 1_000;

    /// <summary>紙・USB の PEM と合言葉から、ほどくための鍵を作る。合言葉が違えば <see cref="VaultException"/>。</summary>
    public static IDeviceKey Load(string encryptedPem, ReadOnlySpan<char> passphrase, string? expectedFingerprint = null)
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromEncryptedPem(encryptedPem, passphrase);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            rsa.Dispose();
            throw new VaultException("回復用の鍵を読めません（合言葉が違うか、PEM が壊れています）", e);
        }
        var key = new RsaDeviceKey(rsa, DeviceKeyKind.Recovery);
        if (expectedFingerprint is not null && !string.Equals(key.Fingerprint, expectedFingerprint, StringComparison.OrdinalIgnoreCase))
        {
            key.Dispose();
            throw new VaultException("回復用の鍵の指紋が、登録したものと違います");
        }
        return key;
    }

    /// <summary>合言葉を作る（base32 の 32 文字 = 160 bit。4 文字ずつ区切って紙に書く）。</summary>
    public static string GeneratePassphrase()
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 読み違えやすい I・O・0・1 を除いた 32 文字
        var chars = new char[32];
        for (var i = 0; i < chars.Length; i++) chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        return string.Join('-', Enumerable.Range(0, 8).Select(i => new string(chars, i * 4, 4)));
    }

    private static void CheckPassphrase(ReadOnlySpan<char> passphrase)
    {
        if (passphrase.Length < MinPassphraseLength) throw new VaultException($"合言葉は {MinPassphraseLength} 文字以上にする");
    }
}
