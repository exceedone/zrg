using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ZRGVault;

// Z-18 ZRG Vault: 項目の暗号化（AES-256-GCM）と、項目の鍵を包む・ほどく（RSA-OAEP SHA-256）。
// 暗号はすべて .NET（Windows の CNG）の標準。自分で暗号の処理を作らない。

public static class EntryCipher
{
    public const int KeySize = 32;   // AES-256
    public const int NonceSize = 12; // 96 bit（AesGcm の決まり）
    public const int TagSize = 16;

    /// <summary>項目の鍵を作る（項目 1 件・版ごと）。</summary>
    public static byte[] NewItemKey() => RandomNumberGenerator.GetBytes(KeySize);

    /// <summary>付加データ: 項目の ID と版。ほかの項目・前の版の暗号文と入れかえると戻せない。</summary>
    internal static byte[] AssociatedData(string entryId, int entryVersion) =>
        Encoding.UTF8.GetBytes($"ZRG-Vault-Entry-v1\n{entryId}\n{entryVersion}");

    public static SealedEntry Seal(VaultSecret secret, byte[] itemKey, string entryId, int entryVersion)
    {
        ValidateIds(entryId, entryVersion);
        if (itemKey.Length != KeySize) throw new VaultException("項目の鍵の長さが違います");
        var plain = JsonSerializer.SerializeToUtf8Bytes(secret);
        try
        {
            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            var ct = new byte[plain.Length];
            var tag = new byte[TagSize];
            using (var aes = new AesGcm(itemKey, TagSize))
                aes.Encrypt(nonce, plain, ct, tag, AssociatedData(entryId, entryVersion));
            return new SealedEntry { EntryId = entryId, EntryVersion = entryVersion, Nonce = nonce, Ciphertext = ct, Tag = tag };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>暗号文を戻す。鍵・付加データ・中身のどれかが違えば <see cref="VaultException"/>。</summary>
    public static VaultSecret Open(SealedEntry entry, byte[] itemKey)
    {
        if (entry.V != SealedEntry.CurrentVersion || entry.Alg != SealedEntry.Algorithm)
            throw new VaultFormatException($"知らない暗号文の形です（v={entry.V}, alg={entry.Alg}）");
        ValidateIds(entry.EntryId, entry.EntryVersion);
        if (itemKey.Length != KeySize || entry.Nonce.Length != NonceSize || entry.Tag.Length != TagSize)
            throw new VaultFormatException("暗号文の長さが違います");
        var plain = new byte[entry.Ciphertext.Length];
        try
        {
            using (var aes = new AesGcm(itemKey, TagSize))
                aes.Decrypt(entry.Nonce, entry.Ciphertext, entry.Tag, plain, AssociatedData(entry.EntryId, entry.EntryVersion));
            return JsonSerializer.Deserialize<VaultSecret>(plain) ?? throw new VaultFormatException("中身が空です");
        }
        catch (AuthenticationTagMismatchException e)
        {
            throw new VaultException("暗号文を戻せません（鍵が違うか、書きかえられています）", e);
        }
        catch (JsonException e)
        {
            throw new VaultFormatException("中身の形が読めません", e);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>項目の鍵を相手の公開鍵（SubjectPublicKeyInfo）で包む。</summary>
    public static WrappedKey Wrap(byte[] itemKey, byte[] recipientPublicKey, string entryId, int entryVersion, DateTimeOffset? expiresAt = null)
    {
        ValidateIds(entryId, entryVersion);
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(recipientPublicKey, out _);
        if (rsa.KeySize < DeviceKeyStore.TpmRsaBits) throw new VaultException($"公開鍵が短すぎます（{rsa.KeySize} bit）");
        return new WrappedKey
        {
            EntryId = entryId,
            EntryVersion = entryVersion,
            KeyId = KeyFingerprint.Of(recipientPublicKey),
            Wrapped = rsa.Encrypt(itemKey, RSAEncryptionPadding.OaepSHA256),
            ExpiresAt = expiresAt,
        };
    }

    /// <summary>自分の鍵で包みをほどく。項目・版・指紋・期限を確かめる。</summary>
    public static byte[] Unwrap(WrappedKey wrapped, IDeviceKey key, string entryId, int entryVersion, DateTimeOffset now)
    {
        if (wrapped.V != WrappedKey.CurrentVersion || wrapped.Alg != WrappedKey.Algorithm)
            throw new VaultFormatException($"知らない包みの形です（v={wrapped.V}, alg={wrapped.Alg}）");
        if (wrapped.EntryId != entryId || wrapped.EntryVersion != entryVersion)
            throw new VaultException("ほかの項目・版の包みです");
        if (wrapped.KeyId != key.Fingerprint)
            throw new VaultException("この PC の鍵の包みではありません");
        if (wrapped.ExpiresAt is { } exp && exp <= now)
            throw new VaultException("包みの期限が過ぎています");
        byte[] itemKey;
        try
        {
            itemKey = key.Unwrap(wrapped.Wrapped);
        }
        catch (CryptographicException e)
        {
            throw new VaultException("包みをほどけません（鍵が違うか、書きかえられています）", e);
        }
        if (itemKey.Length != KeySize)
        {
            CryptographicOperations.ZeroMemory(itemKey);
            throw new VaultException("項目の鍵の長さが違います");
        }
        return itemKey;
    }

    private static void ValidateIds(string entryId, int entryVersion)
    {
        if (!Guid.TryParseExact(entryId, "D", out _)) throw new VaultFormatException("項目の ID は GUID（xxxxxxxx-xxxx-…）にする");
        if (entryVersion < 1) throw new VaultFormatException("項目の版は 1 から");
    }
}
