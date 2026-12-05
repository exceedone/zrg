using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Z-05: 検知モードと遮断モード（判定と、Block のときに呼ぶ処理）。</summary>
public class ConnectionGuardTests
{
    private sealed class FakeBlocker : IConnectionBlocker
    {
        public List<string> Blocked { get; } = [];
        public List<int> Disconnected { get; } = [];
        public bool Result { get; set; } = true;

        public bool BlockAddress(string sourceAddress)
        {
            Blocked.Add(sourceAddress);
            return Result;
        }

        public bool DisconnectSession(int sessionId)
        {
            Disconnected.Add(sessionId);
            return Result;
        }
    }

    private static RdpSessionEvent Ev(string type, string address, int session = 0, string user = "user1") =>
        new() { EventType = type, SourceAddress = address, SessionId = session, UserName = user, Timestamp = new DateTime(2026, 11, 30, 10, 0, 0) };

    private static readonly Func<string, bool> AllowOnly10 = a => a == "192.0.2.10";

    // ---- Mode の読み方 ----

    [Theory]
    [InlineData("Detect", ProtectionMode.Detect, true)]
    [InlineData("detect", ProtectionMode.Detect, true)]
    [InlineData("Block", ProtectionMode.Block, true)]
    [InlineData(" BLOCK ", ProtectionMode.Block, true)]
    [InlineData("", ProtectionMode.Detect, true)]
    [InlineData(null, ProtectionMode.Detect, true)]
    [InlineData("Blok", ProtectionMode.Detect, false)]
    [InlineData("1", ProtectionMode.Detect, false)]
    public void Mode_Parse(string? text, ProtectionMode expected, bool valid)
    {
        Assert.Equal(expected, ProtectionModes.Parse(text, out var v));
        Assert.Equal(valid, v);
    }

    [Fact]
    public void Mode_DefaultIsDetect()
    {
        Assert.Equal(ProtectionMode.Detect, ProtectionModes.Parse(new ZrgOptions().Mode, out _));
    }

    // ---- 判定 ----

    [Theory]
    [InlineData("LogonSuccess_RDP", "198.51.100.7", UnauthorizedKind.Connected)]
    [InlineData("SessionLogon", "198.51.100.7", UnauthorizedKind.Connected)]
    [InlineData("SessionReconnect", "198.51.100.7", UnauthorizedKind.Connected)]
    [InlineData("LogonFailed_RDP", "198.51.100.7", UnauthorizedKind.Attempted)]
    [InlineData("LogonSuccess_RDP", "2001:db8::7", UnauthorizedKind.Connected)]
    public void Judge_NotAllowed(string type, string address, UnauthorizedKind expected)
    {
        Assert.Equal(expected, ConnectionGuard.Judge(Ev(type, address), AllowOnly10));
    }

    [Theory]
    [InlineData("LogonSuccess_RDP", "192.0.2.10")]   // 許可している
    [InlineData("LogonFailed_RDP", "192.0.2.10")]
    [InlineData("LogonSuccess_Local", "198.51.100.7")] // RDP でない
    [InlineData("LogonFailed_Local", "-")]
    [InlineData("SessionLogoff", "198.51.100.7")]
    [InlineData("SessionDisconnect", "198.51.100.7")]
    [InlineData("SessionLogon", "LOCAL")]             // コンソール
    [InlineData("SessionLogon", "")]
    [InlineData("LogonSuccess_RDP", "-")]
    public void Judge_Ignored(string type, string address)
    {
        Assert.Null(ConnectionGuard.Judge(Ev(type, address), AllowOnly10));
    }

    // ---- Detect: 知らせるだけ ----

    [Fact]
    public void Detect_LogsButDoesNotBlock()
    {
        var blocker = new FakeBlocker();
        var log = new List<string>();
        var guard = new ConnectionGuard(ProtectionMode.Detect, AllowOnly10, blocker, log.Add, NullLogger.Instance);

        var findings = guard.Check([Ev("SessionLogon", "198.51.100.7", 3), Ev("SessionLogon", "192.0.2.10", 4)]);

        var f = Assert.Single(findings);
        Assert.Equal(UnauthorizedKind.Connected, f.Kind);
        Assert.False(f.AddressBlocked);
        Assert.False(f.SessionDisconnected);
        Assert.Equal("知らせただけ（Detect）", f.ActionText);
        Assert.Empty(blocker.Blocked);
        Assert.Empty(blocker.Disconnected);
        Assert.Contains(log, l => l.Contains("198.51.100.7") && l.Contains("Detect"));
    }

    // ---- Block: 止める ----

    [Fact]
    public void Block_Connected_BlocksAndDisconnects()
    {
        var blocker = new FakeBlocker();
        var guard = new ConnectionGuard(ProtectionMode.Block, AllowOnly10, blocker, null, NullLogger.Instance);

        var f = Assert.Single(guard.Check([Ev("SessionLogon", "198.51.100.7", 3)]));

        Assert.Equal(["198.51.100.7"], blocker.Blocked);
        Assert.Equal([3], blocker.Disconnected);
        Assert.True(f.AddressBlocked);
        Assert.True(f.SessionDisconnected);
        Assert.Equal("Firewall で閉じた・セッションを切った", f.ActionText);
    }

    [Fact]
    public void Block_LogonWithoutSession_BlocksOnly()
    {
        // 4624 にはセッションの番号がない。セッションは LocalSessionManager の 21 で切る
        var blocker = new FakeBlocker();
        var guard = new ConnectionGuard(ProtectionMode.Block, AllowOnly10, blocker, null, NullLogger.Instance);

        var f = Assert.Single(guard.Check([Ev("LogonSuccess_RDP", "198.51.100.7")]));
        Assert.Equal(["198.51.100.7"], blocker.Blocked);
        Assert.Empty(blocker.Disconnected);
        Assert.Equal("Firewall で閉じた", f.ActionText);
    }

    [Fact]
    public void Block_Attempt_BlocksOnly()
    {
        var blocker = new FakeBlocker();
        var guard = new ConnectionGuard(ProtectionMode.Block, AllowOnly10, blocker, null, NullLogger.Instance);

        var f = Assert.Single(guard.Check([Ev("LogonFailed_RDP", "198.51.100.7", 5)]));
        Assert.Equal(UnauthorizedKind.Attempted, f.Kind);
        Assert.Equal(["198.51.100.7"], blocker.Blocked);
        Assert.Empty(blocker.Disconnected);
    }

    [Fact]
    public void Block_AllowedAndLocal_Untouched()
    {
        var blocker = new FakeBlocker();
        var guard = new ConnectionGuard(ProtectionMode.Block, AllowOnly10, blocker, null, NullLogger.Instance);

        Assert.Empty(guard.Check([
            Ev("SessionLogon", "192.0.2.10", 3),
            Ev("SessionLogon", "LOCAL", 1),
            Ev("LogonSuccess_Local", "127.0.0.1", 1),
            Ev("SessionLogoff", "198.51.100.7", 3),
        ]));
        Assert.Empty(blocker.Blocked);
        Assert.Empty(blocker.Disconnected);
    }

    [Fact]
    public void Block_Failure_Reported()
    {
        var blocker = new FakeBlocker { Result = false };
        var guard = new ConnectionGuard(ProtectionMode.Block, AllowOnly10, blocker, null, NullLogger.Instance);

        var f = Assert.Single(guard.Check([Ev("SessionReconnect", "198.51.100.7", 3)]));
        Assert.False(f.AddressBlocked);
        Assert.False(f.SessionDisconnected);
        Assert.Equal("Firewall で閉じられなかった・セッションを切れなかった", f.ActionText);
    }

    // ---- 許可しているか（FirewallService.IsAllowed）と IP の範囲 ----

    [Theory]
    [InlineData("192.0.2.0/24", "192.0.2.55", true)]
    [InlineData("192.0.2.0/24", "192.0.3.1", false)]
    [InlineData("192.0.2.10", "192.0.2.10", true)]
    [InlineData("192.0.2.10", "192.0.2.11", false)]
    [InlineData("192.0.2.0/24", "::ffff:192.0.2.9", true)]
    [InlineData("2001:db8::/32", "2001:db8:1::5", true)]
    [InlineData("2001:db8::/32", "2001:db9::5", false)]
    [InlineData("192.0.2.0/24", "2001:db8::1", false)]
    public void Range_Contains(string range, string address, bool expected)
    {
        Assert.True(IpRange.TryParseSource(address, out var ip));
        Assert.Equal(expected, IpRange.Contains(range, ip));
    }

    [Theory]
    [InlineData("fe80::1%12", "fe80::1")]
    [InlineData(" 192.0.2.1 ", "192.0.2.1")]
    [InlineData("::ffff:192.0.2.9", "192.0.2.9")]
    public void ParseSource_Normalizes(string text, string expected)
    {
        Assert.True(IpRange.TryParseSource(text, out var ip));
        Assert.Equal(IPAddress.Parse(expected), ip);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("-")]
    [InlineData("LOCAL")]
    public void ParseSource_NotIp(string? text)
    {
        Assert.False(IpRange.TryParseSource(text, out _));
    }

    [Fact]
    public void Firewall_IsAllowed_UsesWhitelistAndCidr()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        Assert.False(fw.IsAllowed("192.0.2.10"));

        fw.AllowRdpForAddress("192.0.2.0/24");
        Assert.True(fw.IsAllowed("192.0.2.10"));
        Assert.True(fw.IsAllowed("::ffff:192.0.2.10"));
        Assert.False(fw.IsAllowed("198.51.100.7"));
        Assert.False(fw.IsAllowed("LOCAL"));
        Assert.Equal(1, fw.AllowedCount);

        fw.RevokeRdpForAddress("192.0.2.0/24");
        Assert.False(fw.IsAllowed("192.0.2.10"));
    }

    // ---- 本物の遮断の netsh の引数（FakeNetsh で） ----

    [Fact]
    public void Firewall_BlockAddress_AddsRuleOnce()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh, port: 13389);

        Assert.True(fw.BlockRdpForAddress("198.51.100.7"));
        Assert.True(fw.BlockRdpForAddress("198.51.100.7"));

        Assert.Equal([
            FirewallRules.ShowRule("ZRG-RDP-Block-198.51.100.7"),
            "advfirewall firewall add rule name=\"ZRG-RDP-Block-198.51.100.7\" dir=in action=block protocol=TCP localport=13389 remoteip=198.51.100.7",
        ], netsh.Calls);
    }

    [Fact]
    public void Firewall_BlockAddress_MappedIpv4_Normalized()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        Assert.True(fw.BlockRdpForAddress("::ffff:198.51.100.7"));
        Assert.Contains(FirewallRules.AddBlockRuleForAddress("198.51.100.7", 3389), netsh.Calls);
    }

    [Theory]
    [InlineData("LOCAL")]
    [InlineData("-")]
    [InlineData("any")]
    [InlineData("198.51.100.7 remoteip=any")]
    public void Firewall_BlockAddress_RejectsNonIp(string address)
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        Assert.False(fw.BlockRdpForAddress(address));
        Assert.Empty(netsh.Calls);
    }

    [Fact]
    public void Firewall_AllowAfterBlock_RemovesBlockRule()
    {
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        fw.BlockRdpForAddress("198.51.100.7");
        Assert.Contains("ZRG-RDP-Block-198.51.100.7", netsh.ExistingRules);

        fw.AllowRdpForAddress("198.51.100.7");
        Assert.DoesNotContain("ZRG-RDP-Block-198.51.100.7", netsh.ExistingRules);
        Assert.Contains("ZRG-RDP-Allow-198.51.100.7", netsh.ExistingRules);
    }

    [Fact]
    public void Guard_WithRealFirewall_BlockMode()
    {
        // whitelist にある IP は通し、ない IP は閉じる（セッションを切るところは差しかえる）
        var netsh = new FakeNetsh();
        var fw = FakeNetsh.CreateService(netsh);
        fw.AllowRdpForAddress("192.0.2.0/24");
        var disconnected = new List<int>();
        var blocker = new DelegatingBlocker(fw.BlockRdpForAddress, id => { disconnected.Add(id); return true; });
        var guard = new ConnectionGuard(ProtectionMode.Block, fw.IsAllowed, blocker, null, NullLogger.Instance);

        var findings = guard.Check([Ev("SessionLogon", "192.0.2.20", 2), Ev("SessionLogon", "198.51.100.7", 3)]);

        Assert.Single(findings);
        Assert.Equal([3], disconnected);
        Assert.Contains("ZRG-RDP-Block-198.51.100.7", netsh.ExistingRules);
        Assert.DoesNotContain(netsh.ExistingRules, r => r.StartsWith("ZRG-RDP-Block-192.0.2."));
    }

    private sealed class DelegatingBlocker(Func<string, bool> block, Func<int, bool> disconnect) : IConnectionBlocker
    {
        public bool BlockAddress(string sourceAddress) => block(sourceAddress);
        public bool DisconnectSession(int sessionId) => disconnect(sessionId);
    }
}
