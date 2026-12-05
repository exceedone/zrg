using System.Security.Cryptography;

namespace ZRGVault;

// Z-18 ZRG Vault: PC の鍵（設計メモ の 4 章）。
// 利用者ごと・PC ごとに 1 組。Windows の CNG で作り、外に出せない（ExportPolicy なし）。
// TPM があれば Microsoft Platform Crypto Provider（RSA 2048）、なければ Microsoft Software Key Storage Provider（RSA 3072）。
// 公開鍵（SubjectPublicKeyInfo）と指紋だけを Exment に出す。

/// <summary>鍵の置き場所。Exment に登録するとき kind として送り、管理者が承認の画面で見る。</summary>
public enum DeviceKeyKind
{
    /// <summary>TPM の中（Microsoft Platform Crypto Provider）。</summary>
    Tpm,

    /// <summary>ソフトウェア（Microsoft Software Key Storage Provider。DPAPI で守ったファイル）。</summary>
    Software,

    /// <summary>回復用の鍵（紙・USB の PEM から読んだもの）。</summary>
    Recovery,
}

/// <summary>設定 VaultKeyStorage: PC の鍵をどこに作るか。</summary>
public enum VaultKeyStorage
{
    /// <summary>既定。TPM に作れなければソフトウェアに作る（作った種類は Exment に出し、管理者が承認のときに見る）。</summary>
    Auto,

    /// <summary>TPM だけ。作れなければ失敗にする。</summary>
    TpmOnly,

    /// <summary>ソフトウェアだけ（TPM のない試しの VM など）。</summary>
    Software,
}

/// <summary>鍵の使い道。1 つの鍵を包みと署名の両方には使わない。</summary>
public enum DeviceKeyPurpose
{
    /// <summary>項目の鍵を包む・ほどく（PC の鍵）。</summary>
    Wrap,

    /// <summary>PC の公開鍵の承認書に署名する（Vault の管理者の鍵。4.3）。</summary>
    Sign,
}

/// <summary>秘密鍵を持つ側。秘密鍵そのものは外に出さない。</summary>
public interface IDeviceKey : IDisposable
{
    DeviceKeyKind Kind { get; }

    /// <summary>SubjectPublicKeyInfo（DER）。</summary>
    byte[] PublicKey { get; }

    /// <summary><see cref="KeyFingerprint.Of"/> の値。</summary>
    string Fingerprint { get; }

    /// <summary>包んだ項目の鍵をほどく（RSA-OAEP SHA-256）。</summary>
    byte[] Unwrap(byte[] wrapped);
}

/// <summary>署名する側（Vault の管理者の鍵）。</summary>
public interface IVaultSigner : IDisposable
{
    byte[] PublicKey { get; }
    string Fingerprint { get; }

    /// <summary>RSA-PSS（SHA-256）で署名する。</summary>
    byte[] Sign(byte[] data);
}

/// <summary>RSA（RSACng・回復用の鍵・テスト）の鍵を <see cref="IDeviceKey"/>・<see cref="IVaultSigner"/> にする。</summary>
public sealed class RsaDeviceKey : IDeviceKey, IVaultSigner
{
    private readonly RSA _rsa;

    public RsaDeviceKey(RSA rsa, DeviceKeyKind kind)
    {
        _rsa = rsa;
        Kind = kind;
        PublicKey = rsa.ExportSubjectPublicKeyInfo();
        Fingerprint = KeyFingerprint.Of(PublicKey);
    }

    public DeviceKeyKind Kind { get; }
    public byte[] PublicKey { get; }
    public string Fingerprint { get; }

    public byte[] Unwrap(byte[] wrapped) => _rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256);

    public byte[] Sign(byte[] data) => _rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public void Dispose() => _rsa.Dispose();
}

/// <summary>作った PC の鍵と、どう作ったか（Auto で TPM に作れなかった理由など）。</summary>
public sealed record DeviceKeyCreation(IDeviceKey Key, string? TpmFailure);

/// <summary>
/// CNG の永続の鍵（利用者ごと。%APPDATA%\Microsoft\Crypto\Keys か TPM）を作る・開く・消す。
/// テストでは <see cref="CngKeyFactory"/> を差しかえ、実物の TPM・永続の鍵を作らない。
/// </summary>
public sealed class DeviceKeyStore
{
    /// <summary>PC の鍵の名前（利用者ごと）。版を変えるときは v を上げ、前の鍵は登録を外してから消す。</summary>
    public const string DefaultWrapKeyName = "ExceedOne.ZRG.Vault.Device.v1";

    /// <summary>Vault の管理者の署名の鍵の名前。</summary>
    public const string DefaultSignKeyName = "ExceedOne.ZRG.Vault.Admin.v1";

    public const int TpmRsaBits = 2048;
    public const int SoftwareRsaBits = 3072;

    internal const int NteExists = unchecked((int)0x8009000F);

    /// <summary>(provider, 名前, 作りの値) から CngKey を作る。既定は <see cref="CngKey.Create(CngAlgorithm, string?, CngKeyCreationParameters?)"/>。</summary>
    public delegate CngKey CngKeyFactory(string keyName, CngKeyCreationParameters parameters);

    private readonly CngKeyFactory _create;

    public DeviceKeyStore() : this((name, p) => CngKey.Create(CngAlgorithm.Rsa, name, p))
    {
    }

    internal DeviceKeyStore(CngKeyFactory create) => _create = create;

    /// <summary>
    /// 鍵の作りの値。外に出せない（ExportPolicy なし）・使い道を 1 つに絞る・利用者の鍵（MachineKey にしない）・
    /// 同じ名前があれば上書きしない（OverwriteExistingKey を付けない）。
    /// </summary>
    internal static CngKeyCreationParameters BuildParameters(DeviceKeyKind kind, DeviceKeyPurpose purpose)
    {
        if (kind == DeviceKeyKind.Recovery) throw new ArgumentOutOfRangeException(nameof(kind), "回復用の鍵は RecoveryKey で作る");
        var tpm = kind == DeviceKeyKind.Tpm;
        var p = new CngKeyCreationParameters
        {
            Provider = tpm ? CngProvider.MicrosoftPlatformCryptoProvider : CngProvider.MicrosoftSoftwareKeyStorageProvider,
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = purpose == DeviceKeyPurpose.Wrap ? CngKeyUsages.Decryption : CngKeyUsages.Signing,
            KeyCreationOptions = CngKeyCreationOptions.None,
        };
        p.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(tpm ? TpmRsaBits : SoftwareRsaBits), CngPropertyOptions.None));
        return p;
    }

    /// <summary>鍵を作る。Auto は TPM → ソフトウェアの順。TPM で失敗した理由は返す（画面・Exment に出す）。</summary>
    public DeviceKeyCreation Create(VaultKeyStorage storage, DeviceKeyPurpose purpose = DeviceKeyPurpose.Wrap, string? keyName = null)
    {
        keyName ??= purpose == DeviceKeyPurpose.Wrap ? DefaultWrapKeyName : DefaultSignKeyName;
        string? tpmFailure = null;
        if (storage != VaultKeyStorage.Software)
        {
            try
            {
                return new DeviceKeyCreation(Wrap(_create(keyName, BuildParameters(DeviceKeyKind.Tpm, purpose)), DeviceKeyKind.Tpm), null);
            }
            catch (CryptographicException e)
            {
                // 同じ名前の鍵がもうある（NTE_EXISTS）ときは、ソフトウェアにもう 1 つ作らない
                if (e.HResult == NteExists) throw new VaultException("同じ名前の鍵がもう TPM にあります（作り直すときは先に消す）", e);
                if (storage == VaultKeyStorage.TpmOnly) throw new VaultException("TPM に鍵を作れませんでした（VaultKeyStorage=TpmOnly）", e);
                tpmFailure = e.Message;
            }
        }
        return new DeviceKeyCreation(Wrap(_create(keyName, BuildParameters(DeviceKeyKind.Software, purpose)), DeviceKeyKind.Software), tpmFailure);
    }

    /// <summary>作ってある鍵を開く（TPM → ソフトウェアの順に探す）。なければ null。</summary>
    public static IDeviceKey? Open(string keyName = DefaultWrapKeyName)
    {
        foreach (var (provider, kind) in new[] { (CngProvider.MicrosoftPlatformCryptoProvider, DeviceKeyKind.Tpm), (CngProvider.MicrosoftSoftwareKeyStorageProvider, DeviceKeyKind.Software) })
        {
            bool exists;
            try { exists = CngKey.Exists(keyName, provider); }
            catch (CryptographicException) { continue; } // TPM がない PC では provider が開けないことがある
            if (exists) return Wrap(CngKey.Open(keyName, provider), kind);
        }
        return null;
    }

    /// <summary>鍵を消す（PC を外すとき・作り直すとき）。消した鍵で包んだものはもう戻せない。</summary>
    public static bool Delete(string keyName = DefaultWrapKeyName)
    {
        var deleted = false;
        foreach (var provider in new[] { CngProvider.MicrosoftPlatformCryptoProvider, CngProvider.MicrosoftSoftwareKeyStorageProvider })
        {
            try
            {
                if (!CngKey.Exists(keyName, provider)) continue;
                using var key = CngKey.Open(keyName, provider);
                key.Delete();
                deleted = true;
            }
            catch (CryptographicException) { }
        }
        return deleted;
    }

    internal static RsaDeviceKey Wrap(CngKey key, DeviceKeyKind kind)
    {
        try
        {
            return new RsaDeviceKey(new RSACng(key), kind);
        }
        finally
        {
            key.Dispose(); // RSACng は自分の写し（ハンドルの複製）を持つ
        }
    }
}
