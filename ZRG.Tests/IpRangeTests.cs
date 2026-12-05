using ZRGAgent;

namespace ZRG.Tests;

public class IpRangeTests
{
    [Theory]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("0.0.0.0", "0.0.0.0")]
    [InlineData("192.0.2.0/24", "192.0.2.0/24")]
    [InlineData("192.0.2.77/24", "192.0.2.0/24")]   // ネットワークのアドレスにそろえる
    [InlineData("192.0.2.10/32", "192.0.2.10")]     // /32 は IP だけ
    [InlineData("10.0.0.0/8", "10.0.0.0/8")]
    [InlineData("128.0.0.0/1", "128.0.0.0/1")]
    [InlineData("2001:db8::1", "2001:db8::1")]
    [InlineData("2001:DB8:0:0:0:0:0:1", "2001:db8::1")] // 小文字・短い形
    [InlineData("2001:db8::1/128", "2001:db8::1")]
    [InlineData("2001:db8:1234::5/32", "2001:db8::/32")]
    [InlineData("::1", "::1")]
    [InlineData("::ffff:192.0.2.10", "::ffff:192.0.2.10")]
    public void 正しい値は正規化する(string input, string expected)
    {
        Assert.True(IpRange.TryNormalize(input, out var normalized, out var reason));
        Assert.Equal(expected, normalized);
        Assert.Equal("", reason);
    }

    [Theory]
    [InlineData(null, "空")]
    [InlineData("", "空")]
    [InlineData(" ", "空白")]
    [InlineData(" 192.0.2.10", "空白")]
    [InlineData("1.2.3.4 remoteip=any", "空白")]
    [InlineData("192.0.2.10\t# 事務所", "空白")]
    [InlineData("1.2.3.4\nremoteip=any", "空白")]
    [InlineData("1.2.3.4,5.6.7.8", "使えない字")]
    [InlineData("1.2.3.4\"", "使えない字")]
    [InlineData("'1.2.3.4'", "使えない字")]
    [InlineData("remoteip=any", "使えない字")]
    [InlineData("fe80::1%3", "使えない字")]
    [InlineData("0.0.0.0/0", "/0")]
    [InlineData("::/0", "/0")]
    [InlineData("2001:db8::/0", "/0")]
    [InlineData("192.0.2.0/33", "1〜32")]
    [InlineData("2001:db8::/129", "1〜128")]
    [InlineData("192.0.2.0/", "数ではありません")]
    [InlineData("192.0.2.0/-1", "数ではありません")]
    [InlineData("192.0.2.0/24/8", "数ではありません")]
    [InlineData("192.0.2.0/0x10", "数ではありません")]
    [InlineData("any", "IP アドレスの形ではありません")]
    [InlineData("localsubnet", "IP アドレスの形ではありません")]
    [InlineData("not-an-ip", "IP アドレスの形ではありません")]
    [InlineData("999.1.1.1", "IP アドレスの形ではありません")]
    [InlineData("1", "IP アドレスの形ではありません")]
    [InlineData("1.2.3", "IP アドレスの形ではありません")]
    [InlineData("010.0.0.1", "IP アドレスの形ではありません")]
    [InlineData("192.0.2.1-192.0.2.9", "IP アドレスの形ではありません")]
    [InlineData("2001:db8::g", "IP アドレスの形ではありません")]
    [InlineData("::ffff:1.2.3.4.5", "IP アドレスの形ではありません")]
    public void 不正な値は断って理由を返す(string? input, string reasonPart)
    {
        Assert.False(IpRange.TryNormalize(input, out var normalized, out var reason));
        Assert.Equal("", normalized);
        Assert.Contains(reasonPart, reason);
    }
}
