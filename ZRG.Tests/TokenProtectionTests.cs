using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>テストの中の値は意味のない固定の字（本物のトークンではない）。</summary>
public class TokenProtectionTests
{
    private const string Dummy = "dummy-token-0000";

    /// <summary>DPAPI の代わり。1 バイトずつ反転するだけ。</summary>
    private sealed class FakeProtector : ISecretProtector
    {
        public byte[] Protect(byte[] plain) => plain.Select(b => (byte)~b).ToArray();

        public byte[] Unprotect(byte[] protectedData) =>
            protectedData.Length == 0 ? throw new CryptographicException("壊れている") : protectedData.Select(b => (byte)~b).ToArray();
    }

    [Fact]
    public void DPAPIで守って戻すと同じ()
    {
        var protector = new DpapiMachineProtector();
        var b64 = TokenProtection.ProtectToBase64(Dummy, protector);

        Assert.DoesNotContain(Dummy, b64);
        Assert.Equal(Dummy, TokenProtection.UnprotectFromBase64(b64, protector));
    }

    [Fact]
    public void 前の守り方_ProtectedData_で守った値を戻せる()
    {
        // tools/set-token.ps1 と前の版の ZRGAgent は ProtectedData（LocalMachine・同じエントロピー）で守っていた
        var old = Convert.ToBase64String(ProtectedData.Protect(System.Text.Encoding.UTF8.GetBytes(Dummy), DpapiMachineProtector.Entropy, DataProtectionScope.LocalMachine));
        Assert.Equal(Dummy, TokenProtection.UnprotectFromBase64(old, new DpapiMachineProtector()));
    }

    [Fact]
    public void 新しい守り方の値を_ProtectedData_で戻せる()
    {
        var b64 = TokenProtection.ProtectToBase64(Dummy, new DpapiMachineProtector());
        var plain = ProtectedData.Unprotect(Convert.FromBase64String(b64), DpapiMachineProtector.Entropy, DataProtectionScope.LocalMachine);
        Assert.Equal(Dummy, System.Text.Encoding.UTF8.GetString(plain));
    }

    [Fact]
    public void DPAPIで守った値は毎回ちがう()
    {
        var protector = new DpapiMachineProtector();
        Assert.NotEqual(TokenProtection.ProtectToBase64(Dummy, protector), TokenProtection.ProtectToBase64(Dummy, protector));
    }

    [Fact]
    public void 日本語も戻る()
    {
        var protector = new DpapiMachineProtector();
        Assert.Equal("テスト用の字", TokenProtection.UnprotectFromBase64(TokenProtection.ProtectToBase64("テスト用の字", protector), protector));
    }

    [Fact]
    public void base64でない値は分かるエラー_値は出さない()
    {
        const string broken = "not base64 !!";
        var ex = Assert.Throws<SecretProtectionException>(() => TokenProtection.UnprotectFromBase64(broken, new DpapiMachineProtector()));

        Assert.Contains("ZRG:ExmentApiTokenProtected", ex.Message);
        Assert.Contains("base64", ex.Message);
        Assert.DoesNotContain(broken, ex.Message);
    }

    [Fact]
    public void 壊れた値は分かるエラー_値は出さない()
    {
        var good = TokenProtection.ProtectToBase64(Dummy, new DpapiMachineProtector());
        var bytes = Convert.FromBase64String(good);
        bytes[^1] ^= 0xFF;
        var broken = Convert.ToBase64String(bytes);

        var ex = Assert.Throws<SecretProtectionException>(() => TokenProtection.UnprotectFromBase64(broken, new DpapiMachineProtector()));

        Assert.Contains("復号できません", ex.Message);
        Assert.Contains("set-token.ps1", ex.Message);
        Assert.DoesNotContain(broken, ex.Message);
        Assert.DoesNotContain(Dummy, ex.Message);
    }

    [Fact]
    public void 使うトークン_守った値を優先して戻す()
    {
        var p = new FakeProtector();
        var o = new ZrgOptions { ExmentApiToken = "ignored", ExmentApiTokenProtected = TokenProtection.ProtectToBase64(Dummy, p) };

        Assert.Equal(Dummy, TokenProtection.Resolve(o, p));
    }

    [Fact]
    public void 使うトークン_守った値がなければ平文_どちらもなければ空()
    {
        var p = new FakeProtector();
        Assert.Equal(Dummy, TokenProtection.Resolve(new ZrgOptions { ExmentApiToken = Dummy }, p));
        Assert.Equal("", TokenProtection.Resolve(new ZrgOptions(), p));
    }

    [Fact]
    public void 使うトークン_壊れていればエラー()
    {
        Assert.Throws<SecretProtectionException>(() =>
            TokenProtection.Resolve(new ZrgOptions { ExmentApiTokenProtected = "AAAA" }, new DpapiMachineProtector()));
    }

    private const string PlainJson = $$"""
        {
          // コメント
          "Logging": { "LogLevel": { "Default": "Information" } },
          "ZRG": {
            "ExmentApiUrl": "https://example.invalid/api",
            "ExmentApiToken": "{{Dummy}}",
            "PollIntervalSeconds": 5,
            "MonitorOutputDir": "C:\\ZRG\\logs",
          }
        }
        """;

    [Fact]
    public void 平文の移しかえ_守って入れ平文を消す()
    {
        var p = new FakeProtector();
        var json = TokenProtection.MigratePlainToken(PlainJson, p);

        Assert.NotNull(json);
        Assert.DoesNotContain(Dummy, json);
        var zrg = JsonNode.Parse(json)!["ZRG"]!.AsObject();
        Assert.False(zrg.ContainsKey("ExmentApiToken"));
        Assert.Equal(Dummy, TokenProtection.UnprotectFromBase64(zrg["ExmentApiTokenProtected"]!.GetValue<string>(), p));
        // ほかの設定は残る
        Assert.Equal("https://example.invalid/api", zrg["ExmentApiUrl"]!.GetValue<string>());
        Assert.Equal(5, zrg["PollIntervalSeconds"]!.GetValue<int>());
        Assert.Equal(@"C:\ZRG\logs", zrg["MonitorOutputDir"]!.GetValue<string>());
        Assert.Equal("Information", JsonNode.Parse(json)!["Logging"]!["LogLevel"]!["Default"]!.GetValue<string>());
    }

    [Fact]
    public void 平文の移しかえ_守った値が古くあっても置きかえる()
    {
        var p = new FakeProtector();
        var src = PlainJson.Replace("\"PollIntervalSeconds\"", "\"ExmentApiTokenProtected\": \"AAAA\",\n    \"PollIntervalSeconds\"");
        var json = TokenProtection.MigratePlainToken(src, p);

        Assert.NotNull(json);
        var zrg = JsonNode.Parse(json)!["ZRG"]!;
        Assert.Equal(Dummy, TokenProtection.UnprotectFromBase64(zrg["ExmentApiTokenProtected"]!.GetValue<string>(), p));
    }

    [Theory]
    [InlineData("""{ "ZRG": { "ExmentApiToken": "" } }""")]
    [InlineData("""{ "ZRG": { "ExmentApiTokenProtected": "AAAA" } }""")]
    [InlineData("""{ "ZRG": { "ExmentApiToken": null } }""")]
    [InlineData("""{ "Logging": {} }""")]
    [InlineData("""[]""")]
    public void 平文がなければ書きかえない(string json)
    {
        Assert.Null(TokenProtection.MigratePlainToken(json, new FakeProtector()));
    }

    [Fact]
    public void ファイルの移しかえ_書きかえて平文が残らない()
    {
        var dir = Directory.CreateTempSubdirectory("zrg-test-");
        try
        {
            var path = Path.Combine(dir.FullName, "appsettings.json");
            File.WriteAllText(path, PlainJson);
            var p = new FakeProtector();

            Assert.True(TokenProtection.MigrateFile(path, p));
            Assert.DoesNotContain(Dummy, File.ReadAllText(path));
            Assert.False(File.Exists(path + ".tmp"));
            // 2 回目は書きかえない
            Assert.False(TokenProtection.MigrateFile(path, p));
            // ないファイルは何もしない
            Assert.False(TokenProtection.MigrateFile(Path.Combine(dir.FullName, "none.json"), p));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void リポジトリのappsettingsに平文のトークンの欄がない()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        var zrg = JsonNode.Parse(File.ReadAllText(path))!["ZRG"]!.AsObject();

        Assert.False(zrg.ContainsKey("ExmentApiToken"));
        Assert.Equal("", zrg["ExmentApiTokenProtected"]!.GetValue<string>());
    }
}
