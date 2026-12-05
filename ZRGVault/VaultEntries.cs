using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace ZRGVault;

// Z-18 ZRG Vault: 項目を作る・戻す・共有する・パスワードを変える（設計メモ の 6 章）。
// 包む相手は、固定の管理者の鍵で承認された PC の鍵と、固定の回復用の鍵だけ（4.3）。

/// <summary>包む相手（Exment の zrg_devices の 1 行から作る）。</summary>
public sealed record VaultRecipient
{
    [JsonPropertyName("public_key")] public byte[] PublicKey { get; init; } = [];

    /// <summary>PC の鍵なら必須。回復用の鍵は要らない（指紋を設定に固定する）。</summary>
    [JsonPropertyName("endorsement")] public DeviceEndorsement? Endorsement { get; init; }

    [JsonIgnore] public string Fingerprint => KeyFingerprint.Of(PublicKey);
}

/// <summary>この PC の設定に固定する信頼の元（Exment からは受け取らない）。</summary>
public sealed record VaultTrust(IReadOnlyCollection<string> AdminFingerprints, string RecoveryFingerprint)
{
    /// <summary>包んでよい相手か。理由は画面に出せる文（秘密なし）。</summary>
    public bool Accepts(VaultRecipient r, out string reason)
    {
        if (string.Equals(r.Fingerprint, RecoveryFingerprint, StringComparison.OrdinalIgnoreCase)) { reason = ""; return true; }
        if (r.Endorsement is null) { reason = $"承認書のない鍵です（{r.Fingerprint[..16]}…）"; return false; }
        return r.Endorsement.Verify(r.PublicKey, AdminFingerprints, out reason);
    }
}

/// <summary>Exment に送るもの: 暗号文と包み。</summary>
public sealed record SealedEntryWithKeys(SealedEntry Entry, IReadOnlyList<WrappedKey> Keys);

public static class VaultEntries
{
    /// <summary>
    /// 新しい項目（か、パスワードを変えた新しい版）を作る。項目の鍵は毎回新しく作る。
    /// 相手のうち 1 つでも承認されていなければ、何も作らない。回復用の鍵は必ず入れる。
    /// </summary>
    public static SealedEntryWithKeys Create(VaultSecret secret, string entryId, int entryVersion, IEnumerable<VaultRecipient> recipients, VaultTrust trust)
    {
        var list = Distinct(recipients);
        CheckRecipients(list, trust);
        var itemKey = EntryCipher.NewItemKey();
        try
        {
            var entry = EntryCipher.Seal(secret, itemKey, entryId, entryVersion);
            var keys = list.Select(r => EntryCipher.Wrap(itemKey, r.PublicKey, entryId, entryVersion)).ToList();
            return new SealedEntryWithKeys(entry, keys);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
        }
    }

    /// <summary>自分の PC の鍵（か回復用の鍵）で項目を戻す。</summary>
    public static VaultSecret Open(SealedEntry entry, IEnumerable<WrappedKey> keys, IDeviceKey me, DateTimeOffset now)
    {
        var mine = FindMine(entry, keys, me);
        var itemKey = EntryCipher.Unwrap(mine, me, entry.EntryId, entry.EntryVersion, now);
        try
        {
            return EntryCipher.Open(entry, itemKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
        }
    }

    /// <summary>
    /// 共有: 自分の包みをほどき、相手の公開鍵で包み直す（中身は Exment を通らない）。
    /// Z-07 の承認で足すときは期限を付ける。暗号文が本物か（自分の鍵で戻せるか）も確かめてから包む。
    /// </summary>
    public static WrappedKey AddRecipient(SealedEntry entry, IEnumerable<WrappedKey> keys, IDeviceKey me, VaultRecipient recipient, VaultTrust trust, DateTimeOffset now, DateTimeOffset? expiresAt = null)
    {
        CheckRecipients([recipient], trust, requireRecovery: false);
        var mine = FindMine(entry, keys, me);
        var itemKey = EntryCipher.Unwrap(mine, me, entry.EntryId, entry.EntryVersion, now);
        try
        {
            EntryCipher.Open(entry, itemKey); // この鍵で戻せない暗号文には包みを足さない
            return EntryCipher.Wrap(itemKey, recipient.PublicKey, entry.EntryId, entry.EntryVersion, expiresAt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(itemKey);
        }
    }

    /// <summary>パスワードを変える（PC を外したあと・承認の期限のあと）。新しい版・新しい項目の鍵で作り直す。</summary>
    public static SealedEntryWithKeys Rotate(SealedEntry current, VaultSecret newSecret, IEnumerable<VaultRecipient> recipients, VaultTrust trust) =>
        Create(newSecret, current.EntryId, current.EntryVersion + 1, recipients, trust);

    private static WrappedKey FindMine(SealedEntry entry, IEnumerable<WrappedKey> keys, IDeviceKey me) =>
        keys.FirstOrDefault(k => k.KeyId == me.Fingerprint && k.EntryId == entry.EntryId && k.EntryVersion == entry.EntryVersion)
        ?? throw new VaultException("この PC の鍵の包みがありません（共有されていないか、外されています）");

    private static List<VaultRecipient> Distinct(IEnumerable<VaultRecipient> recipients) =>
        recipients.GroupBy(r => r.Fingerprint).Select(g => g.First()).ToList();

    private static void CheckRecipients(IReadOnlyList<VaultRecipient> list, VaultTrust trust, bool requireRecovery = true)
    {
        foreach (var r in list)
            if (!trust.Accepts(r, out var reason)) throw new VaultException($"包めない相手があります: {reason}");
        if (requireRecovery && !list.Any(r => string.Equals(r.Fingerprint, trust.RecoveryFingerprint, StringComparison.OrdinalIgnoreCase)))
            throw new VaultException("回復用の鍵が包む相手に入っていません");
    }
}
