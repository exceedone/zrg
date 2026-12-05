using ZRGAgent;

namespace ZRG.Tests;

public class FirewallRulesTests
{
    [Fact]
    public void 前の版の全部を閉じる規則の名前()
    {
        Assert.Equal("ZRG-RDP-Block", FirewallRules.LegacyBlockRuleName);
    }

    [Fact]
    public void 開ける規則の名前はIPを含む()
    {
        Assert.Equal("ZRG-RDP-Allow-192.0.2.10", FirewallRules.AllowRuleName("192.0.2.10"));
    }

    [Theory]
    [InlineData("192.0.2.10", 3389)]
    [InlineData("2001:db8::1", 3389)]
    [InlineData("192.0.2.0/24", 13389)]
    [InlineData("2001:db8::/32", 3390)]
    public void 開ける規則はIPの範囲とポートをそのまま入れる(string address, int port)
    {
        Assert.Equal(
            $"advfirewall firewall add rule name=\"ZRG-RDP-Allow-{address}\" dir=in action=allow protocol=TCP localport={port} remoteip={address}",
            FirewallRules.AddAllowRule(address, port));
    }

    [Fact]
    public void 規則を見る_消す()
    {
        Assert.Equal("advfirewall firewall show rule name=\"ZRG-RDP-Block\"", FirewallRules.ShowRule("ZRG-RDP-Block"));
        Assert.Equal("advfirewall firewall delete rule name=\"ZRG-RDP-Allow-192.0.2.10\"",
            FirewallRules.DeleteRule(FirewallRules.AllowRuleName("192.0.2.10")));
    }
}

public class FirewallServiceTests
{
    [Fact]
    public void 前の版の全部の規則_あれば消す()
    {
        var netsh = new FakeNetsh { LegacyBlockRuleExists = true };
        Assert.True(FakeNetsh.CreateService(netsh).RemoveLegacyBlockRule());

        Assert.Equal(
            [
                FirewallRules.ShowRule(FirewallRules.LegacyBlockRuleName),
                FirewallRules.DeleteRule(FirewallRules.LegacyBlockRuleName),
            ],
            netsh.Calls);
        Assert.False(netsh.LegacyBlockRuleExists);
    }

    [Fact]
    public void 前の版の全部の規則_なければ何もしない()
    {
        var netsh = new FakeNetsh { LegacyBlockRuleExists = false };
        Assert.False(FakeNetsh.CreateService(netsh).RemoveLegacyBlockRule());

        Assert.Equal([FirewallRules.ShowRule(FirewallRules.LegacyBlockRuleName)], netsh.Calls);
    }

    [Fact]
    public void 前の版の全部の規則_終了コードが0でも名前がなければない()
    {
        var fw = new FirewallService(
            Microsoft.Extensions.Logging.Abstractions.NullLogger<FirewallService>.Instance,
            Microsoft.Extensions.Options.Options.Create(new ZrgOptions()), new NameMissingNetsh());

        Assert.False(fw.LegacyBlockRuleExists());
        Assert.False(FakeNetsh.CreateService(new FakeNetsh { LegacyBlockRuleExists = false }).LegacyBlockRuleExists());
        Assert.True(FakeNetsh.CreateService(new FakeNetsh { LegacyBlockRuleExists = true }).LegacyBlockRuleExists());
    }

    [Fact]
    public void IPごとに開ける_閉じる()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh, port: 3389);
        Assert.True(fw.AllowRdpForAddress("192.0.2.10"));
        Assert.True(fw.RevokeRdpForAddress("192.0.2.10"));

        Assert.Equal(
            [
                FirewallRules.ShowRule("ZRG-RDP-Allow-192.0.2.10"),
                FirewallRules.AddAllowRule("192.0.2.10", 3389),
                FirewallRules.DeleteRule("ZRG-RDP-Allow-192.0.2.10"),
            ],
            netsh.Calls);
    }

    [Fact]
    public void IPごとに開ける_同じIPを3回受けても規則は1回だけ()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        for (var i = 0; i < 3; i++) Assert.True(fw.AllowRdpForAddress("192.0.2.10"));

        Assert.Equal(1, netsh.AddCount);
        // 2 回目からは覚えているので netsh で見ることもしない
        Assert.Single(netsh.Calls, c => c.Contains("show rule"));
    }

    [Fact]
    public void IPごとに開ける_書き方が違っても同じIPなら1回だけ()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        fw.AllowRdpForAddress("2001:DB8:0:0::1");
        fw.AllowRdpForAddress("2001:db8::1");
        fw.AllowRdpForAddress("2001:db8::1/128");

        Assert.Equal([FirewallRules.ShowRule("ZRG-RDP-Allow-2001:db8::1"), FirewallRules.AddAllowRule("2001:db8::1", 3389)], netsh.Calls);
    }

    [Fact]
    public void IPごとに開ける_規則がもうあれば足さない_起動しなおしたとき()
    {
        var netsh = new FakeNetsh();
        netsh.ExistingRules.Add("ZRG-RDP-Allow-192.0.2.10");
        var fw = FakeNetsh.CreateService(netsh);

        Assert.True(fw.AllowRdpForAddress("192.0.2.10"));
        Assert.True(fw.AllowRdpForAddress("192.0.2.10"));
        Assert.Equal(0, netsh.AddCount);
    }

    [Fact]
    public void IPごとに開ける_閉じたら忘れてまた開けられる()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        fw.AllowRdpForAddress("192.0.2.10");
        fw.RevokeRdpForAddress("192.0.2.10");
        fw.AllowRdpForAddress("192.0.2.10");

        Assert.Equal(2, netsh.AddCount);
    }

    [Fact]
    public void IPごとに開ける_追加に失敗したら覚えない()
    {
        var netsh = new FakeNetsh { ExitCode = 1 };
        var fw = FakeNetsh.CreateService(netsh);
        Assert.False(fw.AllowRdpForAddress("192.0.2.10"));

        netsh.ExitCode = 0;
        Assert.True(fw.AllowRdpForAddress("192.0.2.10"));
        Assert.Equal(2, netsh.AddCount);
    }

    [Theory]
    [InlineData("any")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("192.0.2.10 ")]
    [InlineData("1.2.3.4 remoteip=any")]
    [InlineData("1.2.3.4,5.6.7.8")]
    [InlineData("1.2.3.4\" dir=out")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("192.0.2.0/33")]
    [InlineData("localsubnet")]
    public void IPごとに開ける_不正な値はnetshに渡さない(string address)
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);

        Assert.False(fw.AllowRdpForAddress(address));
        Assert.False(fw.RevokeRdpForAddress(address));
        Assert.Empty(netsh.Calls);
    }

    [Fact]
    public void IPごとに開ける_正規化した字を渡す()
    {
        var netsh = new FakeNetsh();
        FakeNetsh.CreateService(netsh, port: 3389).AllowRdpForAddress("192.0.2.77/24");

        Assert.Contains(FirewallRules.AddAllowRule("192.0.2.0/24", 3389), netsh.Calls);
    }

    private sealed class NameMissingNetsh : INetshRunner
    {
        public (int ExitCode, string Output) Run(string arguments) => (0, "OK.\r\n");
    }
}
