using System.Text.Json.Serialization;

namespace ZRGVault;

// Z-18 ZRG Vault: Exment なしで試すための、ファイルに置く形（設計メモ の 8 章の 1 段目）。
// 中身は Exment に置くものと同じ（暗号文・包み・公開鍵と承認書）なので、平文の秘密は入らない。

public sealed class VaultFile
{
    [JsonPropertyName("v")] public int V { get; init; } = 1;
    [JsonPropertyName("recipients")] public List<VaultRecipient> Recipients { get; init; } = [];
    [JsonPropertyName("entries")] public List<SealedEntry> Entries { get; init; } = [];
    [JsonPropertyName("keys")] public List<WrappedKey> Keys { get; init; } = [];

    /// <summary>項目を足すか、同じ ID の前の版と、その包みを置きかえる。</summary>
    public void Put(SealedEntryWithKeys sealedEntry)
    {
        var id = sealedEntry.Entry.EntryId;
        Entries.RemoveAll(e => e.EntryId == id);
        Keys.RemoveAll(k => k.EntryId == id);
        Entries.Add(sealedEntry.Entry);
        Keys.AddRange(sealedEntry.Keys);
    }

    /// <summary>PC を外す: その PC の包みを全部消す（消したあとは、念のためパスワードを変える）。</summary>
    public int RemoveRecipient(string fingerprint)
    {
        Recipients.RemoveAll(r => r.Fingerprint == fingerprint);
        return Keys.RemoveAll(k => k.KeyId == fingerprint);
    }
}

public static class VaultFileStore
{
    public static VaultFile Load(string path) =>
        File.Exists(path) ? VaultJson.Deserialize<VaultFile>(File.ReadAllText(path)) : new VaultFile();

    /// <summary>一時ファイルに書いてから置きかえる（途中で止まっても前のファイルが残る）。</summary>
    public static void Save(string path, VaultFile file)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, VaultJson.Serialize(file));
        File.Move(tmp, path, overwrite: true);
    }
}
