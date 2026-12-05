using System.Security.Cryptography;
using System.Text;
using ZRGVault;

namespace ZRG.Tests;

/// <summary>
/// Z-18 ZRG Vault の 1 段目（暗号の部品）。実物の TPM・永続の鍵は作らない（RSA の一時の鍵と、CNG の一時の鍵で差しかえる）。
/// テストの中のパスワードは意味のない固定の字（本物ではない）。
/// </summary>
public class VaultTests : IClassFixture<VaultTests.Keys>
{
    private const string DummyPassword = "dummy-pass-0000";
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    /// <summary>テストの間で使い回す鍵（RSA 4096 を作るのは遅いため）。</summary>
    public sealed class Keys : IDisposable
    {
        public const string RecoveryPassphrase = "test-recovery-passphrase-0000";
        public readonly RsaDeviceKey Admin = new(RSA.Create(2048), DeviceKeyKind.Software);
        public readonly RsaDeviceKey OtherAdmin = new(RSA.Create(2048), DeviceKeyKind.Software);
        public readonly RsaDeviceKey Pc1 = new(RSA.Create(2048), DeviceKeyKind.Tpm);
        public readonly RsaDeviceKey Pc2 = new(RSA.Create(2048), DeviceKeyKind.Tpm);
        public readonly RsaDeviceKey Stranger = new(RSA.Create(2048), DeviceKeyKind.Software);
        public readonly RecoveryKeyMaterial Recovery = RecoveryKey.Generate(RecoveryPassphrase, RecoveryKey.TestIterations);

        public VaultTrust Trust => new([Admin.Fingerprint], Recovery.Fingerprint);

        public VaultRecipient Endorsed(IDeviceKey pc, IVaultSigner? by = null) => new()
        {
            PublicKey = pc.PublicKey,
            Endorsement = DeviceEndorsement.Sign(by ?? Admin, pc.PublicKey, @"CORP\user1", "PC-01", pc.Kind, Now),
        };

        public VaultRecipient RecoveryRecipient => new() { PublicKey = Recovery.PublicKey };

        public void Dispose()
        {
            foreach (var k in new[] { Admin, OtherAdmin, Pc1, Pc2, Stranger }) k.Dispose();
        }
    }

    private readonly Keys _k;

    public VaultTests(Keys keys) => _k = keys;

    private static VaultSecret Secret(string host = "rdp01.corp.example") =>
        new() { Host = host, Port = 3389, UserName = @"CORP\admin", Password = DummyPassword };

    private static string NewId() => Guid.NewGuid().ToString("D");

    private SealedEntryWithKeys CreateFor(params IDeviceKey[] pcs) =>
        VaultEntries.Create(Secret(), NewId(), 1, pcs.Select(p => _k.Endorsed(p)).Append(_k.RecoveryRecipient), _k.Trust);

    // ---- 項目の暗号（AES-256-GCM） ----

    [Fact]
    public void 項目を暗号化して戻すと同じ_暗号文にパスワードはない()
    {
        var key = EntryCipher.NewItemKey();
        var id = NewId();
        var sealedEntry = EntryCipher.Seal(Secret(), key, id, 1);
        var json = VaultJson.Serialize(sealedEntry);

        Assert.DoesNotContain(DummyPassword, json);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(DummyPassword)), json);
        var back = EntryCipher.Open(VaultJson.Deserialize<SealedEntry>(json), key);
        Assert.Equal(DummyPassword, back.Password);
        Assert.Equal("rdp01.corp.example", back.Host);
        Assert.Equal(12, sealedEntry.Nonce.Length);
        Assert.Equal(16, sealedEntry.Tag.Length);
    }

    [Fact]
    public void 同じ中身でも毎回ちがう暗号文になる()
    {
        var key = EntryCipher.NewItemKey();
        var id = NewId();
        var a = EntryCipher.Seal(Secret(), key, id, 1);
        var b = EntryCipher.Seal(Secret(), key, id, 1);
        Assert.NotEqual(a.Nonce, b.Nonce);
        Assert.NotEqual(a.Ciphertext, b.Ciphertext);
    }

    [Fact]
    public void ちがう鍵では戻せない()
    {
        var sealedEntry = EntryCipher.Seal(Secret(), EntryCipher.NewItemKey(), NewId(), 1);
        var e = Assert.Throws<VaultException>(() => EntryCipher.Open(sealedEntry, EntryCipher.NewItemKey()));
        Assert.DoesNotContain(DummyPassword, e.ToString());
    }

    [Fact]
    public void 暗号文を1ビット変えると戻せない()
    {
        var key = EntryCipher.NewItemKey();
        var s = EntryCipher.Seal(Secret(), key, NewId(), 1);
        var ct = (byte[])s.Ciphertext.Clone();
        ct[0] ^= 1;
        Assert.Throws<VaultException>(() => EntryCipher.Open(s with { Ciphertext = ct }, key));
        var tag = (byte[])s.Tag.Clone();
        tag[^1] ^= 0x80;
        Assert.Throws<VaultException>(() => EntryCipher.Open(s with { Tag = tag }, key));
    }

    [Fact]
    public void ほかの項目のIDや版に付けかえると戻せない()
    {
        var key = EntryCipher.NewItemKey();
        var s = EntryCipher.Seal(Secret(), key, NewId(), 2);
        Assert.Throws<VaultException>(() => EntryCipher.Open(s with { EntryId = NewId() }, key));
        Assert.Throws<VaultException>(() => EntryCipher.Open(s with { EntryVersion = 1 }, key));
        Assert.Throws<VaultException>(() => EntryCipher.Open(s with { EntryVersion = 3 }, key));
    }

    [Fact]
    public void 知らない形の版と方式は読まない()
    {
        var key = EntryCipher.NewItemKey();
        var s = EntryCipher.Seal(Secret(), key, NewId(), 1);
        Assert.Throws<VaultFormatException>(() => EntryCipher.Open(s with { V = 2 }, key));
        Assert.Throws<VaultFormatException>(() => EntryCipher.Open(s with { Alg = "A128CBC" }, key));
    }

    [Theory]
    [InlineData("1")]
    [InlineData("")]
    [InlineData("not-a-guid")]
    public void 項目のIDはGUIDだけ(string id)
    {
        Assert.Throws<VaultFormatException>(() => EntryCipher.Seal(Secret(), EntryCipher.NewItemKey(), id, 1));
    }

    [Fact]
    public void 項目の版は1から()
    {
        Assert.Throws<VaultFormatException>(() => EntryCipher.Seal(Secret(), EntryCipher.NewItemKey(), NewId(), 0));
    }

    [Fact]
    public void 秘密の中身はToStringに出ない()
    {
        var text = Secret().ToString();
        Assert.DoesNotContain(DummyPassword, text);
        Assert.Contains("***", text);
    }

    [Fact]
    public void 読めないJSONは中身を出さずに断る()
    {
        var e = Assert.Throws<VaultFormatException>(() => VaultJson.Deserialize<SealedEntry>("{\"v\":1,\"nonce\":\"" + DummyPassword + "\"}"));
        Assert.DoesNotContain(DummyPassword, e.Message);
    }

    // ---- 包み（RSA-OAEP SHA-256） ----

    [Fact]
    public void 包んでほどくと同じ鍵()
    {
        var itemKey = EntryCipher.NewItemKey();
        var id = NewId();
        var w = EntryCipher.Wrap(itemKey, _k.Pc1.PublicKey, id, 1);
        Assert.Equal(_k.Pc1.Fingerprint, w.KeyId);
        Assert.Equal(itemKey, EntryCipher.Unwrap(w, _k.Pc1, id, 1, Now));
    }

    [Fact]
    public void ほかのPCの包みはほどけない()
    {
        var id = NewId();
        var w = EntryCipher.Wrap(EntryCipher.NewItemKey(), _k.Pc1.PublicKey, id, 1);
        Assert.Throws<VaultException>(() => EntryCipher.Unwrap(w, _k.Pc2, id, 1, Now));
        // 指紋を書きかえても、鍵が違うのでほどけない
        Assert.Throws<VaultException>(() => EntryCipher.Unwrap(w with { KeyId = _k.Pc2.Fingerprint }, _k.Pc2, id, 1, Now));
    }

    [Fact]
    public void 期限の過ぎた包みは使わない()
    {
        var id = NewId();
        var w = EntryCipher.Wrap(EntryCipher.NewItemKey(), _k.Pc1.PublicKey, id, 1, Now.AddHours(2));
        Assert.Equal(32, EntryCipher.Unwrap(w, _k.Pc1, id, 1, Now.AddHours(1)).Length);
        Assert.Throws<VaultException>(() => EntryCipher.Unwrap(w, _k.Pc1, id, 1, Now.AddHours(2)));
    }

    [Fact]
    public void ほかの項目の包みは使わない()
    {
        var id = NewId();
        var w = EntryCipher.Wrap(EntryCipher.NewItemKey(), _k.Pc1.PublicKey, id, 1);
        Assert.Throws<VaultException>(() => EntryCipher.Unwrap(w, _k.Pc1, NewId(), 1, Now));
        Assert.Throws<VaultException>(() => EntryCipher.Unwrap(w, _k.Pc1, id, 2, Now));
    }

    [Fact]
    public void 短い公開鍵には包まない()
    {
        using var small = RSA.Create(1024);
        Assert.Throws<VaultException>(() => EntryCipher.Wrap(EntryCipher.NewItemKey(), small.ExportSubjectPublicKeyInfo(), NewId(), 1));
    }

    // ---- 承認書（4.3）と包む相手 ----

    [Fact]
    public void 承認された鍵には包める_ほかのPCは戻せない()
    {
        var created = CreateFor(_k.Pc1);
        Assert.Equal(2, created.Keys.Count); // PC1 と回復用の鍵
        Assert.Equal(DummyPassword, VaultEntries.Open(created.Entry, created.Keys, _k.Pc1, Now).Password);
        Assert.Throws<VaultException>(() => VaultEntries.Open(created.Entry, created.Keys, _k.Pc2, Now));
    }

    [Fact]
    public void 承認書のない鍵には包まない()
    {
        var e = Assert.Throws<VaultException>(() => VaultEntries.Create(Secret(), NewId(), 1,
            [new VaultRecipient { PublicKey = _k.Stranger.PublicKey }, _k.RecoveryRecipient], _k.Trust));
        Assert.Contains("承認書のない鍵", e.Message);
    }

    [Fact]
    public void 固定の管理者でない鍵の承認書は使わない()
    {
        // Exment の管理者が自分の鍵で署名して、なりすましの PC を足した場合
        var e = Assert.Throws<VaultException>(() => VaultEntries.Create(Secret(), NewId(), 1,
            [_k.Endorsed(_k.Stranger, by: _k.OtherAdmin), _k.RecoveryRecipient], _k.Trust));
        Assert.Contains("管理者の鍵ではありません", e.Message);
    }

    [Fact]
    public void ほかのPCの承認書を付けかえても使えない()
    {
        var forged = new VaultRecipient { PublicKey = _k.Stranger.PublicKey, Endorsement = _k.Endorsed(_k.Pc1).Endorsement };
        var e = Assert.Throws<VaultException>(() => VaultEntries.Create(Secret(), NewId(), 1, [forged, _k.RecoveryRecipient], _k.Trust));
        Assert.Contains("指紋", e.Message);
    }

    [Fact]
    public void 承認書の中身を書きかえると署名が通らない()
    {
        var r = _k.Endorsed(_k.Pc1);
        var changed = r with { Endorsement = r.Endorsement! with { UserName = @"CORP\other" } };
        Assert.False(_k.Trust.Accepts(changed, out var reason));
        Assert.Contains("署名", reason);
        var kind = r with { Endorsement = r.Endorsement! with { KeyKind = "tpm" == r.Endorsement.KeyKind ? "software" : "tpm" } };
        Assert.False(_k.Trust.Accepts(kind, out _));
    }

    [Fact]
    public void 承認書はJSONで行き来できる()
    {
        var r = _k.Endorsed(_k.Pc1);
        var back = VaultJson.Deserialize<VaultRecipient>(VaultJson.Serialize(r));
        Assert.True(_k.Trust.Accepts(back, out var reason), reason);
        Assert.Equal("tpm", back.Endorsement!.KeyKind);
    }

    [Fact]
    public void 承認書の値に改行は入れられない()
    {
        Assert.Throws<VaultFormatException>(() => DeviceEndorsement.Sign(_k.Admin, _k.Pc1.PublicKey, "a\nb", "PC", DeviceKeyKind.Tpm, Now));
    }

    [Fact]
    public void 回復用の鍵がないと作らない()
    {
        var e = Assert.Throws<VaultException>(() => VaultEntries.Create(Secret(), NewId(), 1, [_k.Endorsed(_k.Pc1)], _k.Trust));
        Assert.Contains("回復用の鍵", e.Message);
    }

    [Fact]
    public void 同じ相手は1回だけ包む()
    {
        var created = VaultEntries.Create(Secret(), NewId(), 1, [_k.Endorsed(_k.Pc1), _k.Endorsed(_k.Pc1), _k.RecoveryRecipient], _k.Trust);
        Assert.Equal(2, created.Keys.Count);
    }

    // ---- 共有・期限・パスワードを変える ----

    [Fact]
    public void 共有するとその相手も戻せる()
    {
        var c = CreateFor(_k.Pc1);
        var added = VaultEntries.AddRecipient(c.Entry, c.Keys, _k.Pc1, _k.Endorsed(_k.Pc2), _k.Trust, Now);
        Assert.Equal(DummyPassword, VaultEntries.Open(c.Entry, c.Keys.Append(added), _k.Pc2, Now).Password);
    }

    [Fact]
    public void 承認の期限つきの共有は期限のあと使わない()
    {
        var c = CreateFor(_k.Pc1);
        var added = VaultEntries.AddRecipient(c.Entry, c.Keys, _k.Pc1, _k.Endorsed(_k.Pc2), _k.Trust, Now, expiresAt: Now.AddHours(2));
        var keys = c.Keys.Append(added).ToList();
        Assert.Equal(DummyPassword, VaultEntries.Open(c.Entry, keys, _k.Pc2, Now.AddHours(1)).Password);
        Assert.Throws<VaultException>(() => VaultEntries.Open(c.Entry, keys, _k.Pc2, Now.AddHours(3)));
    }

    [Fact]
    public void 承認されていない相手には共有しない()
    {
        var c = CreateFor(_k.Pc1);
        Assert.Throws<VaultException>(() => VaultEntries.AddRecipient(c.Entry, c.Keys, _k.Pc1,
            new VaultRecipient { PublicKey = _k.Stranger.PublicKey }, _k.Trust, Now));
    }

    [Fact]
    public void 包みのないPCは共有できない()
    {
        var c = CreateFor(_k.Pc1);
        Assert.Throws<VaultException>(() => VaultEntries.AddRecipient(c.Entry, c.Keys, _k.Pc2, _k.Endorsed(_k.Stranger), _k.Trust, Now));
    }

    [Fact]
    public void 書きかえられた暗号文には共有の包みを足さない()
    {
        var c = CreateFor(_k.Pc1);
        var ct = (byte[])c.Entry.Ciphertext.Clone();
        ct[0] ^= 1;
        Assert.Throws<VaultException>(() => VaultEntries.AddRecipient(c.Entry with { Ciphertext = ct }, c.Keys, _k.Pc1, _k.Endorsed(_k.Pc2), _k.Trust, Now));
    }

    [Fact]
    public void パスワードを変えると外したPCは新しい版を戻せない()
    {
        var c = VaultEntries.Create(Secret(), NewId(), 1, [_k.Endorsed(_k.Pc1), _k.Endorsed(_k.Pc2), _k.RecoveryRecipient], _k.Trust);
        var newSecret = new VaultSecret { Host = "rdp01.corp.example", UserName = @"CORP\admin", Password = "dummy-pass-1111" };
        var rotated = VaultEntries.Rotate(c.Entry, newSecret, [_k.Endorsed(_k.Pc1), _k.RecoveryRecipient], _k.Trust);

        Assert.Equal(2, rotated.Entry.EntryVersion);
        Assert.Equal(c.Entry.EntryId, rotated.Entry.EntryId);
        Assert.Equal("dummy-pass-1111", VaultEntries.Open(rotated.Entry, rotated.Keys, _k.Pc1, Now).Password);
        Assert.Throws<VaultException>(() => VaultEntries.Open(rotated.Entry, rotated.Keys, _k.Pc2, Now));
        // 前の版の包みを新しい版に使っても戻せない
        Assert.Throws<VaultException>(() => VaultEntries.Open(rotated.Entry, c.Keys, _k.Pc2, Now));
    }

    // ---- 回復用の鍵 ----

    [Fact]
    public void 回復用の鍵で戻せる()
    {
        var c = CreateFor(_k.Pc1);
        using var recovery = RecoveryKey.Load(_k.Recovery.EncryptedPrivateKeyPem, Keys.RecoveryPassphrase, _k.Recovery.Fingerprint);
        Assert.Equal(DeviceKeyKind.Recovery, recovery.Kind);
        Assert.Equal(DummyPassword, VaultEntries.Open(c.Entry, c.Keys, recovery, Now).Password);
    }

    [Fact]
    public void 回復用の鍵のPEMは暗号化されていて合言葉が違えば読めない()
    {
        Assert.Contains("BEGIN ENCRYPTED PRIVATE KEY", _k.Recovery.EncryptedPrivateKeyPem);
        Assert.DoesNotContain(Keys.RecoveryPassphrase, _k.Recovery.EncryptedPrivateKeyPem);
        var e = Assert.Throws<VaultException>(() => RecoveryKey.Load(_k.Recovery.EncryptedPrivateKeyPem, "wrong-passphrase-00000000"));
        Assert.DoesNotContain(Keys.RecoveryPassphrase, e.Message);
    }

    [Fact]
    public void 回復用の鍵は4096ビット()
    {
        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo(_k.Recovery.PublicKey, out _);
        Assert.Equal(4096, rsa.KeySize);
    }

    [Fact]
    public void 回復用の鍵の指紋が違えば使わない()
    {
        Assert.Throws<VaultException>(() => RecoveryKey.Load(_k.Recovery.EncryptedPrivateKeyPem, Keys.RecoveryPassphrase, _k.Pc1.Fingerprint));
    }

    [Fact]
    public void 回復用の鍵の合言葉は短いと断る()
    {
        Assert.Throws<VaultException>(() => RecoveryKey.Generate("short", RecoveryKey.TestIterations));
    }

    [Fact]
    public void 回復用の鍵の回数は少なすぎると断る()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => RecoveryKey.Generate(Keys.RecoveryPassphrase, 10_000));
    }

    [Fact]
    public void 作った合言葉は32文字を4文字ずつ区切る()
    {
        var p = RecoveryKey.GeneratePassphrase();
        Assert.Matches("^([A-HJ-NP-Z2-9]{4}-){7}[A-HJ-NP-Z2-9]{4}$", p);
        Assert.NotEqual(p, RecoveryKey.GeneratePassphrase());
    }

    // ---- PC の鍵（CNG）。実物の TPM・永続の鍵は作らない ----

    /// <summary>TPM には作れないことにし、ソフトウェアは名前なし（一時の鍵。ディスクに残らない）で作る。</summary>
    private sealed class FakeCng
    {
        public readonly List<(string Name, CngKeyCreationParameters Parameters)> Calls = [];
        public int TpmHResult = unchecked((int)0x80090030); // NTE_DEVICE_NOT_READY のつもり

        public CngKey Create(string name, CngKeyCreationParameters p)
        {
            Calls.Add((name, p));
            if (p.Provider == CngProvider.MicrosoftPlatformCryptoProvider)
                throw new CryptographicException("TPM がない（テスト）") { HResult = TpmHResult };
            return CngKey.Create(CngAlgorithm.Rsa, null, p);
        }
    }

    [Fact]
    public void 鍵の作りの値は外に出せない_使い道は1つ_利用者の鍵()
    {
        var tpm = DeviceKeyStore.BuildParameters(DeviceKeyKind.Tpm, DeviceKeyPurpose.Wrap);
        Assert.Equal(CngProvider.MicrosoftPlatformCryptoProvider, tpm.Provider);
        Assert.Equal(CngExportPolicies.None, tpm.ExportPolicy);
        Assert.Equal(CngKeyUsages.Decryption, tpm.KeyUsage);
        Assert.Equal(CngKeyCreationOptions.None, tpm.KeyCreationOptions); // MachineKey・OverwriteExistingKey を付けない
        Assert.Equal(2048, BitConverter.ToInt32(tpm.Parameters.Single(p => p.Name == "Length").GetValue()));

        var sw = DeviceKeyStore.BuildParameters(DeviceKeyKind.Software, DeviceKeyPurpose.Sign);
        Assert.Equal(CngProvider.MicrosoftSoftwareKeyStorageProvider, sw.Provider);
        Assert.Equal(CngKeyUsages.Signing, sw.KeyUsage);
        Assert.Equal(3072, BitConverter.ToInt32(sw.Parameters.Single(p => p.Name == "Length").GetValue()));

        Assert.Throws<ArgumentOutOfRangeException>(() => DeviceKeyStore.BuildParameters(DeviceKeyKind.Recovery, DeviceKeyPurpose.Wrap));
    }

    [Fact]
    public void Autoは_TPMに作れなければソフトウェアに作り_理由を返す()
    {
        var fake = new FakeCng();
        var created = new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.Auto);
        using var key = created.Key;

        Assert.Equal(DeviceKeyKind.Software, key.Kind);
        Assert.NotNull(created.TpmFailure);
        Assert.Equal(2, fake.Calls.Count);
        Assert.Equal(CngProvider.MicrosoftPlatformCryptoProvider, fake.Calls[0].Parameters.Provider);
        Assert.Equal(CngProvider.MicrosoftSoftwareKeyStorageProvider, fake.Calls[1].Parameters.Provider);
        Assert.All(fake.Calls, c => Assert.Equal(DeviceKeyStore.DefaultWrapKeyName, c.Name));
    }

    [Fact]
    public void TpmOnlyは_TPMに作れなければ失敗にする()
    {
        var fake = new FakeCng();
        Assert.Throws<VaultException>(() => new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.TpmOnly));
        Assert.Single(fake.Calls);
    }

    [Fact]
    public void 同じ名前の鍵がTPMにあればソフトウェアに作らない()
    {
        var fake = new FakeCng { TpmHResult = DeviceKeyStore.NteExists };
        Assert.Throws<VaultException>(() => new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.Auto));
        Assert.Single(fake.Calls);
    }

    [Fact]
    public void Softwareは_TPMを試さない_署名の鍵は名前が別()
    {
        var fake = new FakeCng();
        using var key = new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.Software, DeviceKeyPurpose.Sign).Key;
        Assert.Single(fake.Calls);
        Assert.Equal(DeviceKeyStore.DefaultSignKeyName, fake.Calls[0].Name);
    }

    [Fact]
    public void CNGの外に出せない鍵で_包んでほどける()
    {
        var fake = new FakeCng();
        using var key = new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.Software).Key;

        var c = VaultEntries.Create(Secret(), NewId(), 1,
            [new VaultRecipient { PublicKey = key.PublicKey, Endorsement = DeviceEndorsement.Sign(_k.Admin, key.PublicKey, @"CORP\user1", "PC-01", key.Kind, Now) }, _k.RecoveryRecipient],
            _k.Trust);
        Assert.Equal(DummyPassword, VaultEntries.Open(c.Entry, c.Keys, key, Now).Password);
    }

    [Fact]
    public void CNGの署名の鍵で承認書を作れる()
    {
        var fake = new FakeCng();
        using var admin = (RsaDeviceKey)new DeviceKeyStore(fake.Create).Create(VaultKeyStorage.Software, DeviceKeyPurpose.Sign).Key;
        var trust = new VaultTrust([admin.Fingerprint], _k.Recovery.Fingerprint);
        var r = new VaultRecipient { PublicKey = _k.Pc1.PublicKey, Endorsement = DeviceEndorsement.Sign(admin, _k.Pc1.PublicKey, @"CORP\user1", "PC-01", DeviceKeyKind.Tpm, Now) };
        Assert.True(trust.Accepts(r, out var reason), reason);
    }

    [Fact]
    public void 指紋はSPKIのSHA256で_画面では4文字ずつ()
    {
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(_k.Pc1.PublicKey)), _k.Pc1.Fingerprint);
        Assert.Equal(64, _k.Pc1.Fingerprint.Length);
        Assert.Equal("0123 4567 89ab", KeyFingerprint.ForDisplay("0123456789ab"));
    }

    // ---- ファイルに置く形（Exment なしで試す） ----

    [Fact]
    public void ファイルに置いて読み戻せる_ファイルに平文はない()
    {
        var path = Path.Combine(Path.GetTempPath(), $"zrg-vault-test-{Guid.NewGuid():N}.json");
        try
        {
            var file = new VaultFile();
            file.Recipients.Add(_k.Endorsed(_k.Pc1));
            file.Recipients.Add(_k.RecoveryRecipient);
            var c = VaultEntries.Create(Secret(), NewId(), 1, file.Recipients, _k.Trust);
            file.Put(c);
            VaultFileStore.Save(path, file);

            Assert.DoesNotContain(DummyPassword, File.ReadAllText(path));
            var back = VaultFileStore.Load(path);
            Assert.Equal(DummyPassword, VaultEntries.Open(back.Entries.Single(), back.Keys, _k.Pc1, Now).Password);
            Assert.True(_k.Trust.Accepts(back.Recipients[0], out _));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void 新しい版を置くと前の版と包みは消える_PCを外すと包みが消える()
    {
        var file = new VaultFile();
        var c = VaultEntries.Create(Secret(), NewId(), 1, [_k.Endorsed(_k.Pc1), _k.Endorsed(_k.Pc2), _k.RecoveryRecipient], _k.Trust);
        file.Put(c);
        Assert.Equal(3, file.Keys.Count);

        Assert.Equal(1, file.RemoveRecipient(_k.Pc2.Fingerprint));
        Assert.Throws<VaultException>(() => VaultEntries.Open(file.Entries[0], file.Keys, _k.Pc2, Now));

        file.Put(VaultEntries.Rotate(c.Entry, Secret(), [_k.Endorsed(_k.Pc1), _k.RecoveryRecipient], _k.Trust));
        Assert.Single(file.Entries);
        Assert.Equal(2, file.Entries[0].EntryVersion);
        Assert.All(file.Keys, k => Assert.Equal(2, k.EntryVersion));
    }

    [Fact]
    public void ないファイルは空として読む()
    {
        var file = VaultFileStore.Load(Path.Combine(Path.GetTempPath(), $"zrg-vault-none-{Guid.NewGuid():N}.json"));
        Assert.Empty(file.Entries);
    }
}
