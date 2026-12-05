using ZRGAgent;

namespace ZRG.Tests;

public class WhitelistTests
{
    [Fact]
    public void 空行とコメントを飛ばし前後の空白を除く()
    {
        var set = WhitelistWatcher.Parse(
        [
            "# 許可する IP を 1 行に 1 つ書く（# はコメント）",
            "",
            "   ",
            "  192.0.2.10  ",
            "\t# 字下げしたコメント",
            "192.0.2.11",
        ]);

        Assert.Equal(["192.0.2.10", "192.0.2.11"], set.Order());
    }

    [Fact]
    public void IPv4_IPv6_CIDR()
    {
        var set = WhitelistWatcher.Parse(["192.0.2.10", "2001:db8::1", "192.0.2.0/24", "2001:db8::/32"]);

        Assert.Equal(4, set.Count);
        Assert.Contains("2001:db8::1", set);
        Assert.Contains("192.0.2.0/24", set);
        Assert.Contains("2001:db8::/32", set);
    }

    [Fact]
    public void 正規化して入れる()
    {
        var set = WhitelistWatcher.Parse(["2001:DB8:0::1", "192.0.2.77/24", "192.0.2.10/32"]);

        Assert.Equal(["192.0.2.0/24", "192.0.2.10", "2001:db8::1"], set.Order(StringComparer.Ordinal));
    }

    [Fact]
    public void 同じ行は1つにまとまる()
    {
        Assert.Single(WhitelistWatcher.Parse(["192.0.2.10", " 192.0.2.10", "192.0.2.10/32"]));
    }

    [Fact]
    public void 不正な行は飛ばして理由を渡す()
    {
        var rejected = new List<(string Line, string Reason)>();
        var set = WhitelistWatcher.Parse(
            ["not-an-ip", "999.1.1.1", "192.0.2.10 # 事務所", "any", "1.2.3.4 remoteip=any", "0.0.0.0/0", "::/0", "192.0.2.11"],
            (line, reason) => rejected.Add((line, reason)));

        Assert.Equal(["192.0.2.11"], set);
        Assert.Equal(7, rejected.Count);
        Assert.Contains(rejected, r => r.Line == "0.0.0.0/0" && r.Reason.Contains("/0"));
        Assert.Contains(rejected, r => r.Line == "192.0.2.10 # 事務所" && r.Reason.Contains("空白"));
    }

    [Fact]
    public void 差_足すものと消すもの()
    {
        var (added, removed) = WhitelistWatcher.Diff(
            new HashSet<string> { "192.0.2.10", "192.0.2.11" },
            new HashSet<string> { "192.0.2.11", "2001:db8::1" });

        Assert.Equal(["2001:db8::1"], added);
        Assert.Equal(["192.0.2.10"], removed);
    }

    [Fact]
    public void 差_変わらなければ何もしない()
    {
        var set = new HashSet<string> { "192.0.2.10" };
        var (added, removed) = WhitelistWatcher.Diff(set, new HashSet<string> { "192.0.2.10" });

        Assert.Empty(added);
        Assert.Empty(removed);
    }
}
