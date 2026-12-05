using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-11 の 5.1: 接続先の PC で「ゲートウェイから来た接続」を利用者で判定する（GatewayAddresses）。
/// Firewall は FakeNetsh、イベントは手で作ったもの（本物の Firewall・イベントに触らない）。
/// </summary>
public class GatewayTests
{
    private sealed class FakeBlocker : IConnectionBlocker
    {
        public List<string> Blocked { get; } = [];
        public List<int> Disconnected { get; } = [];

        public bool BlockAddress(string sourceAddress)
        {
            Blocked.Add(sourceAddress);
            return true;
        }

        public bool DisconnectSession(int sessionId)
        {
            Disconnected.Add(sessionId);
            return true;
        }
    }

    private const string Gw = "192.0.2.50";
    private static readonly GatewayList Gateway = GatewayList.Parse(Gw, out _);

    private static RdpSessionEvent Ev(string type, string address, int session = 0, string user = @"CONTOSO\user1", string domain = "") =>
        new() { EventType = type, SourceAddress = address, SessionId = session, UserName = user, UserDomain = domain, Timestamp = new DateTime(2026, 12, 1, 10, 0, 0) };

    // ---- GatewayAddresses の読み方 ----

    [Fact]
    public void Parse_空なら空()
    {
        Assert.True(GatewayList.Parse("", out var r1).IsEmpty);
        Assert.Empty(r1);
        Assert.True(GatewayList.Parse(null, out _).IsEmpty);
        Assert.True(GatewayList.Parse(" ; , ", out _).IsEmpty);
        Assert.True(GatewayList.Parse(new ZrgOptions().GatewayAddresses, out _).IsEmpty); // 既定は空
    }

    [Fact]
    public void Parse_IPとCIDRを正規化し_読めないものは飛ばす()
    {
        var g = GatewayList.Parse("192.0.2.50, 10.1.2.3/24;2001:db8::1/128 192.0.2.50 any 0.0.0.0/0 010.0.0.1", out var rejected);
        Assert.Equal(["192.0.2.50", "10.1.2.0/24", "2001:db8::1"], g.Ranges);
        Assert.Equal(3, rejected.Count);
        Assert.StartsWith("any", rejected[0]);
        Assert.StartsWith("0.0.0.0/0", rejected[1]);
    }

    [Theory]
    [InlineData("192.0.2.50", true)]
    [InlineData("::ffff:192.0.2.50", true)]
    [InlineData("10.1.2.200", true)]
    [InlineData("192.0.2.51", false)]
    [InlineData("LOCAL", false)]
    [InlineData("-", false)]
    [InlineData("", false)]
    public void Contains_接続元がゲートウェイか(string address, bool expected)
    {
        var g = GatewayList.Parse("192.0.2.50, 10.1.2.0/24", out _);
        Assert.Equal(expected, g.Contains(address));
        Assert.False(GatewayList.Empty.Contains(address));
    }

    // ---- 空なら今の判定とまったく同じ ----

    public static TheoryData<string, string> AllEvents()
    {
        var data = new TheoryData<string, string>();
        foreach (var type in new[] { "LogonSuccess_RDP", "LogonFailed_RDP", "SessionLogon", "SessionReconnect", "SessionLogoff", "SessionDisconnect", "LogonSuccess_Local", "LogonFailed_Local" })
            foreach (var address in new[] { "192.0.2.10", Gw, "198.51.100.7", "2001:db8::7", "::ffff:192.0.2.10", "LOCAL", "-", "" })
                data.Add(type, address);
        return data;
    }

    [Theory]
    [MemberData(nameof(AllEvents))]
    public void 空なら_Judgeは今と同じ(string type, string address)
    {
        Func<string, bool>[] allows = [a => a == "192.0.2.10", a => a == Gw, _ => true, _ => false];
        foreach (var isAllowed in allows)
        {
            var ev = Ev(type, address);
            var before = ConnectionGuard.Judge(ev, isAllowed);
            Assert.Equal(before, ConnectionGuard.Judge(ev, isAllowed, GatewayList.Empty, _ => true));
            Assert.Equal(before, ConnectionGuard.Judge(ev, isAllowed, GatewayList.Empty, _ => false));
            Assert.Equal(before, ConnectionGuard.Judge(ev, isAllowed, GatewayList.Parse("", out _), null));
            Assert.Equal(before, ConnectionGuard.Judge(ev, isAllowed, null, null));
        }
    }

    [Fact]
    public void 空なら_Checkは今と同じ動き()
    {
        RdpSessionEvent[] events =
        [
            Ev("SessionLogon", Gw, session: 3),
            Ev("LogonFailed_RDP", Gw),
            Ev("SessionLogon", "192.0.2.10", session: 4),
            Ev("LogonSuccess_RDP", "198.51.100.7"),
        ];
        foreach (var mode in new[] { ProtectionMode.Detect, ProtectionMode.Block })
        {
            var b1 = new FakeBlocker();
            var l1 = new List<string>();
            var f1 = new ConnectionGuard(mode, a => a == "192.0.2.10", b1, l1.Add, NullLogger.Instance).Check(events);
            var b2 = new FakeBlocker();
            var l2 = new List<string>();
            var f2 = new ConnectionGuard(mode, a => a == "192.0.2.10", b2, l2.Add, NullLogger.Instance, GatewayList.Empty, _ => true).Check(events);
            Assert.Equal(f1, f2);
            Assert.Equal(b1.Blocked, b2.Blocked);
            Assert.Equal(b1.Disconnected, b2.Disconnected);
            Assert.Equal(l1, l2);
            Assert.All(f2, f => Assert.False(f.ViaGateway));
        }
    }

    // ---- ゲートウェイから来た接続は利用者で判定 ----

    [Fact]
    public void ゲートウェイのIPがwhitelistにあっても全員は許さない()
    {
        Func<string, bool> allowAll = _ => true; // ゲートウェイの IP を whitelist に書いた・承認で開けた
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("SessionLogon", Gw, 2), allowAll, Gateway, _ => false));
        Assert.Equal(UnauthorizedKind.Attempted, ConnectionGuard.Judge(Ev("LogonFailed_RDP", Gw), allowAll, Gateway, _ => false));
        // スタンドアロン（承認がない）: ゲートウェイから来た接続はすべて許可していない
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("SessionLogon", Gw, 2), allowAll, Gateway, null));
    }

    [Fact]
    public void ゲートウェイから来た接続は_承認のある利用者だけ許す()
    {
        var approved = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"CONTOSO\user1" };
        Func<string, bool> isUserApproved = approved.Contains;
        Assert.Null(ConnectionGuard.Judge(Ev("SessionLogon", Gw, 2, @"CONTOSO\user1"), _ => false, Gateway, isUserApproved));
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("SessionLogon", Gw, 2, @"CONTOSO\user2"), _ => false, Gateway, isUserApproved));
        // 4624 はドメインが別の項目
        Assert.Null(ConnectionGuard.Judge(Ev("LogonSuccess_RDP", Gw, user: "user1", domain: "CONTOSO"), _ => false, Gateway, isUserApproved));
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("LogonSuccess_RDP", Gw, user: "user1", domain: "OTHER"), _ => false, Gateway, isUserApproved));
        // 利用者がない
        Assert.Equal(UnauthorizedKind.Attempted, ConnectionGuard.Judge(Ev("LogonFailed_RDP", Gw, user: "-"), _ => false, Gateway, _ => true));
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("SessionLogon", Gw, 2, ""), _ => false, Gateway, _ => true));
    }

    [Fact]
    public void ゲートウェイ以外の接続元は今のままIPで判定する()
    {
        Assert.Null(ConnectionGuard.Judge(Ev("SessionLogon", "192.0.2.10", 2), a => a == "192.0.2.10", Gateway, _ => false));
        // 承認のある利用者でも、ゲートウェイ以外の許可していない IP からは許可していない
        Assert.Equal(UnauthorizedKind.Connected, ConnectionGuard.Judge(Ev("SessionLogon", "198.51.100.7", 2), a => a == "192.0.2.10", Gateway, _ => true));
        Assert.Null(ConnectionGuard.Judge(Ev("SessionLogon", "LOCAL", 1), _ => false, Gateway, _ => false)); // コンソール
    }

    [Theory]
    [InlineData("user1", "CONTOSO", @"CONTOSO\user1")]
    [InlineData(@"CONTOSO\user1", "", @"CONTOSO\user1")]
    [InlineData("user1", "", "user1")]
    [InlineData("user1", "-", "user1")]
    [InlineData("-", "CONTOSO", "")]
    [InlineData(" ", "CONTOSO", "")]
    public void UserOf(string user, string domain, string expected) =>
        Assert.Equal(expected, ConnectionGuard.UserOf(Ev("LogonSuccess_RDP", Gw, user: user, domain: domain)));

    [Fact]
    public void Block_ゲートウェイのIPは閉じず_セッションだけ切る()
    {
        var blocker = new FakeBlocker();
        var log = new List<string>();
        var guard = new ConnectionGuard(ProtectionMode.Block, _ => true, blocker, log.Add, NullLogger.Instance, Gateway, u => u == @"CONTOSO\ok");
        var findings = guard.Check(
        [
            Ev("SessionLogon", Gw, 3, @"CONTOSO\ng"),
            Ev("LogonFailed_RDP", Gw, user: "ng", domain: "CONTOSO"),
            Ev("SessionLogon", Gw, 4, @"CONTOSO\ok"),
        ]);

        Assert.Equal(2, findings.Count);
        Assert.Empty(blocker.Blocked);
        Assert.Equal([3], blocker.Disconnected);
        Assert.All(findings, f => Assert.True(f.ViaGateway));
        Assert.Equal("ゲートウェイ経由なので IP は閉じない・セッションを切った", findings[0].ActionText);
        Assert.Equal("ゲートウェイ経由なので IP は閉じない", findings[1].ActionText);
        Assert.Contains("（ゲートウェイ経由）", log[0]);
    }

    [Fact]
    public void Detect_ゲートウェイ経由は知らせるだけ()
    {
        var blocker = new FakeBlocker();
        var guard = new ConnectionGuard(ProtectionMode.Detect, _ => true, blocker, null, NullLogger.Instance, Gateway, _ => false);
        var f = Assert.Single(guard.Check([Ev("SessionLogon", Gw, 3)]));
        Assert.Empty(blocker.Blocked);
        Assert.Empty(blocker.Disconnected);
        Assert.Contains("ゲートウェイ経由", f.ActionText);
    }

    // ---- 承認（Z-07）: user_name で合わせる。ゲートウェイの規則は承認で開け閉めしない ----

    private DateTime _now = new(2026, 12, 1, 10, 0, 0);
    private readonly FakeNetsh _netsh = new();
    private readonly List<string> _log = [];

    private ApprovalHandler Handler(GatewayList? gateway, out FirewallService fw)
    {
        fw = FakeNetsh.CreateService(_netsh);
        return new ApprovalHandler(fw, () => _now, null, _log.Add, NullLogger.Instance, gateway);
    }

    private static ApprovalRecord Allow(string address, string user, string? expires = null) =>
        new() { Action = "allow", UserName = user, RemoteAddress = address, ExpiresAt = expires };

    [Fact]
    public void 承認_利用者で合わせ_期限で外れる()
    {
        var h = Handler(Gateway, out _);
        Assert.False(h.IsUserApproved(@"CONTOSO\user1")); // まだ一覧を読んでいない
        h.Apply([Allow("203.0.113.5", "user1", "2026-12-01T10:30:00")]);
        Assert.True(h.IsUserApproved(@"CONTOSO\user1"));
        Assert.True(h.IsUserApproved("USER1"));
        Assert.False(h.IsUserApproved(@"CONTOSO\user2"));
        Assert.False(h.IsUserApproved(""));

        _now = _now.AddMinutes(30);
        Assert.False(h.IsUserApproved(@"CONTOSO\user1")); // 期限が来た

        _now = new(2026, 12, 1, 10, 0, 0);
        h.Apply([]);
        Assert.False(h.IsUserApproved(@"CONTOSO\user1")); // 一覧から消えた
    }

    [Fact]
    public void 承認_使えない承認は利用者の判定にも使わない()
    {
        var h = Handler(Gateway, out _);
        h.Apply(
        [
            Allow("203.0.113.5", "user1", "tomorrow"),          // 期限が読めない
            Allow("203.0.113.6", "user2", "2026-12-01T09:00:00"), // もう期限が来ている
            Allow("", "user3"),                                   // remote_address がない
            new ApprovalRecord { Action = "revoke", UserName = "user4", RemoteAddress = "203.0.113.7" },
        ]);
        Assert.False(h.IsUserApproved("user1"));
        Assert.False(h.IsUserApproved("user2"));
        Assert.False(h.IsUserApproved("user3"));
        Assert.False(h.IsUserApproved("user4"));
    }

    [Fact]
    public void 承認_ゲートウェイのIPの承認はFirewallに触らず_利用者の判定に使う()
    {
        _netsh.ExistingRules.Add(FirewallRules.AllowRuleName(Gw));
        var h = Handler(Gateway, out _);
        h.Apply([Allow(Gw, "user1", "2026-12-01T10:30:00")]);
        Assert.Empty(_netsh.Calls);
        Assert.Empty(h.OpenedAddresses);
        Assert.True(h.IsUserApproved("user1"));

        _now = _now.AddMinutes(31);
        h.RemoveExpired();
        h.Apply([new ApprovalRecord { Action = "revoke", UserName = "user1", RemoteAddress = Gw }]);
        h.Apply([]);
        Assert.Empty(_netsh.Calls); // ゲートウェイの規則は外さない
        Assert.Contains(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
    }

    [Fact]
    public void 承認_空なら同じIPの承認は今のまま開け閉めする()
    {
        var h = Handler(GatewayList.Empty, out _);
        h.Apply([Allow(Gw, "user1", "2026-12-01T10:30:00")]);
        Assert.Contains(Gw, h.OpenedAddresses);
        Assert.Contains(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
        _now = _now.AddMinutes(31);
        h.RemoveExpired();
        Assert.DoesNotContain(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
    }

    [Fact]
    public void 承認_起動のときゲートウェイの規則は承認として読まない()
    {
        var fw0 = FakeNetsh.CreateService(_netsh);
        Gateway.OpenRules(fw0);
        _netsh.ExistingRules.Add(FirewallRules.AllowRuleName("192.0.2.99"));
        _netsh.Descriptions[FirewallRules.AllowRuleName("192.0.2.99")] = GatewayList.RuleMark; // 前のゲートウェイ
        _log.Clear();

        var h = Handler(Gateway, out _);
        Assert.Equal(0, h.LoadRules(_netsh.ToRuleInfos()));
        Assert.Empty(_log); // 「印のない規則」の警告も出さない
        h.Apply([]);
        Assert.Contains(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
    }

    // ---- Firewall: ゲートウェイの IP にだけ開ける ----

    [Fact]
    public void ゲートウェイの規則を印つきで開ける()
    {
        var fw = FakeNetsh.CreateService(_netsh);
        var g = GatewayList.Parse("192.0.2.50, 10.1.2.0/24", out _);
        Assert.Empty(g.OpenRules(fw));
        Assert.Contains(FirewallRules.AddAllowRule("192.0.2.50", 3389, GatewayList.RuleMark), _netsh.Calls);
        Assert.Contains(FirewallRules.AddAllowRule("10.1.2.0/24", 3389, GatewayList.RuleMark), _netsh.Calls);
        Assert.Equal(GatewayList.RuleMark, _netsh.Descriptions[FirewallRules.AllowRuleName("192.0.2.50")]);
        Assert.True(FirewallRules.IsSafeDescription(GatewayList.RuleMark));
    }

    [Fact]
    public void 一覧から消したゲートウェイの規則だけを外す()
    {
        var fw = FakeNetsh.CreateService(_netsh);
        GatewayList.Parse("192.0.2.50, 192.0.2.60, 192.0.2.70", out _).OpenRules(fw);
        _netsh.ExistingRules.Add(FirewallRules.AllowRuleName("192.0.2.80")); // whitelist・手で作ったもの（印なし）
        _netsh.ExistingRules.Add(FirewallRules.AllowRuleName("192.0.2.90"));
        _netsh.Descriptions[FirewallRules.AllowRuleName("192.0.2.90")] = ApprovalHandler.RuleDescription(null); // 承認の規則

        var removed = Gateway.RemoveStaleRules(_netsh.ToRuleInfos(), FakeNetsh.CreateService(_netsh), a => a == "192.0.2.70");
        Assert.Equal(["192.0.2.60"], removed);
        Assert.Contains(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
        Assert.Contains(FirewallRules.AllowRuleName("192.0.2.70"), _netsh.ExistingRules); // whitelist にある
        Assert.Contains(FirewallRules.AllowRuleName("192.0.2.80"), _netsh.ExistingRules);
        Assert.Contains(FirewallRules.AllowRuleName("192.0.2.90"), _netsh.ExistingRules);
    }

    [Fact]
    public void whitelistから消してもゲートウェイの規則は外さない()
    {
        var dir = Path.Combine(Path.GetTempPath(), "zrg-gw-" + Guid.NewGuid().ToString("N"));
        try
        {
            var path = Path.Combine(dir, "whitelist.txt");
            Directory.CreateDirectory(dir);
            File.WriteAllText(path, $"{Gw}\n192.0.2.10\n");
            var fw = FakeNetsh.CreateService(_netsh);
            using (var w = new WhitelistWatcher(path, fw, NullLogger.Instance, Gateway))
            {
                w.Reload();
                File.WriteAllText(path, "# 空\n");
                w.Reload();
            }
            Assert.Contains(FirewallRules.AllowRuleName(Gw), _netsh.ExistingRules);
            Assert.DoesNotContain(FirewallRules.AllowRuleName("192.0.2.10"), _netsh.ExistingRules);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ---- Z-08: 承認の期限も利用者で合わせる ----

    private sealed class FakeSessions : ISessionControl
    {
        public IReadOnlyList<RemoteSessionInfo> EnumerateRemoteSessions() => [];
        public bool SendMessage(int sessionId, string title, string message) => true;
        public bool IsUserInGroup(int sessionId, string group) => false;
    }

    private SessionTimeLimiter Limiter(GatewayList? gateway, Func<string, bool>? isWhitelisted = null) =>
        new(TimeLimitPolicy.FromOptions(new ZrgOptions(), out _), ProtectionMode.Block, () => _now, new FakeSessions(), new FakeBlocker(),
            null, NullLogger.Instance, approvalExpiry: true, isWhitelisted: isWhitelisted, gateway: gateway);

    [Fact]
    public void 承認の期限_ゲートウェイ経由は利用者だけで合わせる()
    {
        var expires = _now.AddMinutes(30);
        var limiter = Limiter(Gateway, a => a == Gw); // ゲートウェイの IP が whitelist にあっても期限は効く
        limiter.UpdateApprovals([new ApprovalGrant("user1", "203.0.113.5", expires)]);
        limiter.OnEvents([Ev("SessionLogon", Gw, 2, @"CONTOSO\user1"), Ev("SessionLogon", Gw, 3, @"CONTOSO\user2")]);
        Assert.Equal(expires, limiter.ApprovalDeadline(2));
        Assert.Null(limiter.ApprovalDeadline(3));

        _now = _now.AddMinutes(30);
        var f = Assert.Single(limiter.Tick());
        Assert.Equal(TimeLimitReasons.ApprovalExpired, f.Reason);
        Assert.Equal(2, f.SessionId);
    }

    [Fact]
    public void 承認の期限_空なら今のままIPも合わせる()
    {
        var limiter = Limiter(GatewayList.Empty);
        limiter.UpdateApprovals([new ApprovalGrant("user1", "203.0.113.5", _now.AddMinutes(30))]);
        limiter.OnEvents([Ev("SessionLogon", Gw, 2, @"CONTOSO\user1")]);
        Assert.Null(limiter.ApprovalDeadline(2));
        Assert.Null(Limiter(null).ApprovalDeadline(2));
    }
}
