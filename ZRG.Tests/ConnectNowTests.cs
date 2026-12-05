using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-12 の (a)「いまつなぐ」の ZRGAgent の側: 承認の開始期限（start_by。ログオンがないまま来たら外す）と、
/// 直接の接続でも承認の user_name とログオンした人を合わせる設定 ApprovalRequiresUser（既定 false）。
/// 新しい項目・設定が既定（start_by なし・ApprovalRequiresUser=false）のときは、今の動きと同じであること。
/// </summary>
public class ConnectNowTests
{
    private DateTime _now = new(2026, 12, 1, 10, 0, 0);
    private readonly FakeNetsh _netsh = new();
    private readonly List<string> _log = [];
    private readonly List<ApprovalStartExpiredInfo> _startExpired = [];

    private sealed class FakeBlocker : IConnectionBlocker
    {
        public List<string> Blocked { get; } = [];
        public List<int> Disconnected { get; } = [];
        public bool BlockAddress(string sourceAddress) { Blocked.Add(sourceAddress); return true; }
        public bool DisconnectSession(int sessionId) { Disconnected.Add(sessionId); return true; }
    }

    private ApprovalHandler Handler(out FirewallService fw, bool requireUser = false, GatewayList? gateway = null)
    {
        fw = FakeNetsh.CreateService(_netsh);
        return new ApprovalHandler(fw, () => _now, null, _log.Add, NullLogger.Instance, gateway, requireUser, _startExpired.Add);
    }

    private ApprovalHandler Handler(bool requireUser = false, GatewayList? gateway = null) => Handler(out _, requireUser, gateway);

    private static ApprovalRecord Allow(string address, string user = @"CONTOSO\taro", string? expires = "2026-12-01T12:00:00", string? startBy = null) =>
        new() { Action = "allow", UserName = user, RemoteAddress = address, ExpiresAt = expires, StartBy = startBy };

    private static RdpSessionEvent Logon(string address, string user = "taro", string domain = "CONTOSO", DateTime? at = null, int session = 3, string type = "LogonSuccess_RDP") =>
        new() { EventType = type, SourceAddress = address, UserName = user, UserDomain = domain, SessionId = session, Timestamp = at ?? new DateTime(2026, 12, 1, 10, 5, 0) };

    private static string Rule(string address) => FirewallRules.AllowRuleName(address);

    private static DateTime T(int hour, int minute) => new(2026, 12, 1, hour, minute, 0);

    // ---- 既定は今のまま ----

    [Fact]
    public void 既定_ApprovalRequiresUserはfalse()
    {
        Assert.False(new ZrgOptions().ApprovalRequiresUser);
    }

    [Fact]
    public void 既定_開始期限のない承認は説明も動きも今のまま()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10")]);
        Assert.Equal(ApprovalHandler.RuleDescription(T(12, 0)), _netsh.Descriptions[Rule("192.0.2.10")]);
        Assert.DoesNotContain("start", _netsh.Descriptions[Rule("192.0.2.10")]);

        var calls = _netsh.Calls.Count;
        h.NoteLogons([Logon("192.0.2.10")]);
        Assert.Equal(calls, _netsh.Calls.Count); // 開始期限がなければ何もしない

        _now = T(11, 59);
        Assert.Empty(h.RemoveExpired());
        Assert.Contains("192.0.2.10", h.OpenedAddresses);
        _now = T(12, 0);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired()); // 期限（expires_at）では今までどおり外す
        Assert.Empty(_startExpired);
    }

    [Fact]
    public void 既定_利用者の照合なしなら_ほかの人のログオンも今までどおり許す()
    {
        var h = Handler(out var fw);
        h.Apply([Allow("192.0.2.10", @"CONTOSO\taro")]);
        var events = new[] { Logon("192.0.2.10", "jiro", session: 4), Logon("192.0.2.10", "taro", session: 5), Logon("198.51.100.7", "taro", session: 6) };

        var blocker1 = new FakeBlocker();
        var before = new ConnectionGuard(ProtectionMode.Block, fw.IsAllowed, blocker1, null, NullLogger.Instance).Check(events);
        var blocker2 = new FakeBlocker();
        var now = new ConnectionGuard(ProtectionMode.Block, fw.IsAllowed, blocker2, null, NullLogger.Instance, GatewayList.Empty, h.IsUserApproved, null).Check(events);

        Assert.Equal(before.Select(f => (f.Event.SessionId, f.Kind, f.UserMismatch)), now.Select(f => (f.Event.SessionId, f.Kind, f.UserMismatch)));
        Assert.Equal([6], now.Select(f => f.Event.SessionId)); // 承認の IP から来た jiro は許す（今のまま）
        Assert.Equal(blocker1.Blocked, blocker2.Blocked);
        Assert.Equal(blocker1.Disconnected, blocker2.Disconnected);
    }

    [Fact]
    public void 既定_Judgeに照合を渡さなければもとの判定と同じ()
    {
        Func<string, bool> allowed = a => a == "192.0.2.10";
        foreach (var ev in new[] { Logon("192.0.2.10"), Logon("198.51.100.7"), Logon("192.0.2.10", type: "LogonFailed_RDP"), Logon("192.0.2.10", type: "SessionReconnect"), Logon("LOCAL") })
        {
            Assert.Equal(ConnectionGuard.Judge(ev, allowed), ConnectionGuard.Judge(ev, allowed, null, null, null, out var mismatch));
            Assert.False(mismatch);
        }
    }

    // ---- 開始期限（start_by） ----

    [Fact]
    public void 開始期限_JSONから読む()
    {
        var json = """[{"action":"allow","user_name":"CONTOSO\\taro","remote_address":"192.0.2.10","expires_at":"2026-12-01T12:00:00+09:00","start_by":"2026-12-01T10:15:00+09:00"},{"action":"allow","user_name":"u","remote_address":"192.0.2.11"}]""";
        var list = JsonSerializer.Deserialize<List<ApprovalRecord>>(json, ExmentJson.Options)!;
        Assert.Equal("2026-12-01T10:15:00+09:00", list[0].StartBy);
        Assert.Null(list[1].StartBy);
    }

    [Fact]
    public void 開始期限_ログオンがなければ外し_一覧にあってももう開けない()
    {
        var h = Handler();
        var approval = Allow("192.0.2.10", startBy: "2026-12-01T10:15:00");
        var grants = h.Apply([approval]);
        Assert.Single(grants);
        Assert.Equal(ApprovalHandler.RuleDescription(T(12, 0), T(10, 15)), _netsh.Descriptions[Rule("192.0.2.10")]);
        Assert.Contains("startby=", _netsh.Descriptions[Rule("192.0.2.10")]);

        _now = T(10, 14);
        Assert.Empty(h.RemoveExpired());

        _now = T(10, 15);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired());
        Assert.Contains(FirewallRules.DeleteRule(Rule("192.0.2.10")), _netsh.Calls);
        var info = Assert.Single(_startExpired);
        Assert.Equal("192.0.2.10", info.RemoteAddress);
        Assert.Equal(T(10, 15), info.StartBy);
        Assert.Equal("RDP 許可を削除した", info.Action);
        Assert.Contains(_log, l => l.StartsWith("承認の開始期限が来た（ログオンがなかった）") && l.Contains("RDP 許可を削除しました"));

        // 次の一覧にも同じ承認がある（Exment は expires_at まで返す）: 開けない・知らせも 2 度は出さない
        var adds = _netsh.AddCount;
        Assert.Empty(h.Apply([approval]));
        Assert.Equal(adds, _netsh.AddCount);
        Assert.Empty(h.OpenedAddresses);
        Assert.Single(_startExpired);
        Assert.False(h.IsUserApproved(@"CONTOSO\taro"));
    }

    [Fact]
    public void 開始期限_ログオンがあれば期限まで開けておく()
    {
        var h = Handler(out var fw);
        var approval = Allow("192.0.2.10", startBy: "2026-12-01T10:15:00");
        h.Apply([approval]);

        h.NoteLogons([Logon("192.0.2.10", at: T(10, 5))]);
        Assert.Equal(ApprovalHandler.RuleDescription(T(12, 0), T(10, 15), started: true), _netsh.Descriptions[Rule("192.0.2.10")]);
        Assert.EndsWith("; started", _netsh.Descriptions[Rule("192.0.2.10")]);
        Assert.Contains("startby=", _netsh.Descriptions[Rule("192.0.2.10")]);

        _now = T(10, 30);
        Assert.Empty(h.RemoveExpired());
        Assert.Single(h.Apply([approval]));
        Assert.True(fw.IsAllowed("192.0.2.10"));
        Assert.Empty(_startExpired);

        _now = T(12, 0);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired()); // expires_at では外す
        Assert.Empty(_startExpired);
    }

    [Theory]
    [InlineData("LogonSuccess_RDP")]
    [InlineData("SessionLogon")]
    [InlineData("SessionReconnect")]
    public void 開始期限_RDPのログオン_再接続を数える(string type)
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon("192.0.2.10", type: type)]);
        _now = T(10, 20);
        Assert.Empty(h.RemoveExpired());
    }

    [Theory]
    [InlineData("LogonFailed_RDP", "192.0.2.10", 10, 5)]   // 失敗は数えない
    [InlineData("SessionLogoff", "192.0.2.10", 10, 5)]
    [InlineData("LogonSuccess_RDP", "192.0.2.11", 10, 5)]  // ほかの IP
    [InlineData("LogonSuccess_RDP", "LOCAL", 10, 5)]
    [InlineData("LogonSuccess_RDP", "192.0.2.10", 10, 16)] // 開始期限のあとのログオン
    public void 開始期限_数えないもの(string type, string address, int hour, int minute)
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon(address, type: type, at: T(hour, minute))]);
        _now = T(10, 20);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired());
    }

    [Fact]
    public void 開始期限_CIDRの承認はその中のIPのログオンで始まる()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.0/24", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon("192.0.2.77")]);
        _now = T(10, 20);
        Assert.Empty(h.RemoveExpired());
    }

    [Fact]
    public void 開始期限_もう過ぎた承認ははじめから開けない()
    {
        _now = T(10, 30);
        var h = Handler();
        Assert.Empty(h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00")]));
        Assert.Equal(0, _netsh.AddCount);
        var info = Assert.Single(_startExpired);
        Assert.Equal("この承認は使いません（RDP 許可は開けません）", info.Action);
        h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00")]);
        Assert.Single(_startExpired); // 1 度だけ
    }

    [Theory]
    [InlineData("tomorrow")]
    [InlineData("10:15")]
    [InlineData("12345")]
    public void 開始期限_読めなければその承認は使わない(string startBy)
    {
        var h = Handler();
        Assert.Empty(h.Apply([Allow("192.0.2.10", startBy: startBy)]));
        Assert.Equal(0, _netsh.AddCount);
        Assert.Contains(_log, l => l.StartsWith("承認の開始期限が読めません"));
    }

    [Fact]
    public void 開始期限_同じIPに開始期限のない承認があれば外さない()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.10", user: @"CONTOSO\jiro")]);
        Assert.Equal(ApprovalHandler.RuleDescription(T(12, 0)), _netsh.Descriptions[Rule("192.0.2.10")]);
        _now = T(10, 20);
        Assert.Empty(h.RemoveExpired());
        Assert.Single(h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.10", user: @"CONTOSO\jiro")]));
        Assert.Contains("192.0.2.10", h.OpenedAddresses);
    }

    [Fact]
    public void 開始期限_外したあとの新しい承認は新しく数える()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon("192.0.2.10")]);
        _now = T(12, 0);
        h.RemoveExpired(); // 期限で外した（始めた印も忘れる）

        _now = T(13, 0);
        h.Apply([Allow("192.0.2.10", expires: "2026-12-01T15:00:00", startBy: "2026-12-01T13:15:00")]);
        _now = T(13, 15);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired());
    }

    // ---- 起動し直したとき ----

    [Theory]
    [InlineData(null, false)]
    [InlineData("2026-12-01T10:15:00", false)]
    [InlineData("2026-12-01T10:15:00", true)]
    public void 説明は開始期限も読み戻せる(string? startBy, bool started)
    {
        DateTime? s = startBy == null ? null : DateTime.Parse(startBy);
        var description = ApprovalHandler.RuleDescription(T(12, 0), s, started);
        Assert.True(FirewallRules.IsSafeDescription(description));
        Assert.True(ApprovalHandler.TryParseRuleDescription(description, out var e, out var back, out var st));
        Assert.Equal(T(12, 0), e);
        Assert.Equal(s, back);
        Assert.Equal(s != null && started, st);
    }

    [Theory]
    [InlineData("ZRG approval; expires=none; startby=bad")]
    [InlineData("ZRG approval; expires=none; startby=")]
    [InlineData("ZRG approval; expires=none; other=1")]
    public void 説明の知らない続き_読めない開始期限は読まない(string description)
    {
        Assert.False(ApprovalHandler.TryParseRuleDescription(description, out _, out _, out _));
    }

    [Fact]
    public void 起動し直し_ログオンのないまま開始期限が過ぎたものは外し_始めたものは残す()
    {
        var first = Handler();
        first.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.11", startBy: "2026-12-01T10:15:00")]);
        first.NoteLogons([Logon("192.0.2.11")]);

        // サービスを止めている間に 10:15 を過ぎた
        _now = T(10, 30);
        _log.Clear();
        var h = Handler(out var fw);
        Assert.Equal(2, h.LoadRules(_netsh.ToRuleInfos()));
        Assert.False(fw.IsAllowed("192.0.2.10"));
        Assert.True(fw.IsAllowed("192.0.2.11"));
        Assert.Equal(["192.0.2.10"], h.RemoveExpired());

        // 一覧を読めた: 始めたものは使い続け、外したものはもう開けない
        Assert.Single(h.Apply([Allow("192.0.2.10", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.11", startBy: "2026-12-01T10:15:00")]));
        Assert.Equal(["192.0.2.11"], h.OpenedAddresses);
    }

    // ---- ゲートウェイ（Z-11）の IP の承認の開始期限: 利用者ごと ----

    [Fact]
    public void 開始期限_ゲートウェイの承認は利用者のログオンで始まる()
    {
        var gw = GatewayList.Parse("192.0.2.50", out _);
        var h = Handler(gateway: gw);
        h.Apply([Allow("192.0.2.50", @"CONTOSO\taro", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.50", @"CONTOSO\jiro", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon("192.0.2.50", "taro")]);

        _now = T(10, 20);
        Assert.Empty(h.RemoveExpired()); // ゲートウェイの規則は外さない
        Assert.True(h.IsUserApproved(@"CONTOSO\taro"));
        Assert.False(h.IsUserApproved(@"CONTOSO\jiro")); // ログオンがないまま開始期限が来た
        h.Apply([Allow("192.0.2.50", @"CONTOSO\taro", startBy: "2026-12-01T10:15:00"), Allow("192.0.2.50", @"CONTOSO\jiro", startBy: "2026-12-01T10:15:00")]);
        Assert.Contains(_startExpired, i => i.Users == @"CONTOSO\jiro");
        Assert.DoesNotContain(_netsh.Calls, c => c.Contains("delete rule"));
    }

    // ---- ApprovalRequiresUser ----

    [Fact]
    public void 照合_承認で開けていないIPはnull()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10")]);
        Assert.Null(h.CheckApprovalUser("198.51.100.7", @"CONTOSO\taro"));
        Assert.Null(h.CheckApprovalUser("LOCAL", @"CONTOSO\taro"));
    }

    [Theory]
    [InlineData(@"CONTOSO\taro", @"CONTOSO\taro", true)]
    [InlineData(@"CONTOSO\taro", @"contoso\TARO", true)]
    [InlineData("taro", @"CONTOSO\taro", true)]
    [InlineData("taro@contoso.example", @"CONTOSO\taro", true)]   // UPN は @ の前で比べる
    [InlineData(@"CONTOSO\taro", @"CONTOSO\jiro", false)]
    [InlineData(@"OTHER\taro", @"CONTOSO\taro", false)]
    [InlineData("taro@a.example", "taro@b.example", false)]
    [InlineData(@"CONTOSO\taro", "", false)]                   // 利用者が分からない
    [InlineData("", @"CONTOSO\jiro", true)]                    // user_name が空の承認は IP だけ（互換）
    public void 照合_承認の利用者と合わせる(string approvalUser, string sessionUser, bool expected)
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", approvalUser)]);
        Assert.Equal(expected, h.CheckApprovalUser("192.0.2.10", sessionUser));
    }

    [Fact]
    public void 照合_同じIPの承認のどれかと合えばよい()
    {
        var h = Handler();
        h.Apply([Allow("192.0.2.10", @"CONTOSO\taro"), Allow("192.0.2.10", @"CONTOSO\hanako")]);
        Assert.True(h.CheckApprovalUser("192.0.2.10", @"CONTOSO\hanako"));
        Assert.False(h.CheckApprovalUser("192.0.2.10", @"CONTOSO\jiro"));
    }

    [Fact]
    public void 照合_前の起動で開け_まだ一覧を読めていないなら許さない()
    {
        var first = Handler();
        first.Apply([Allow("192.0.2.10")]);
        var h = Handler();
        h.LoadRules(_netsh.ToRuleInfos());
        Assert.False(h.CheckApprovalUser("192.0.2.10", @"CONTOSO\taro"));
    }

    [Fact]
    public void 照合_Detectは知らせるだけ_Blockは閉じて切る()
    {
        var h = Handler(out var fw, requireUser: true);
        h.Apply([Allow("192.0.2.10", @"CONTOSO\taro")]);
        var events = new[] { Logon("192.0.2.10", "jiro", session: 4), Logon("192.0.2.10", "taro", session: 5), Logon("192.0.2.10", "jiro", type: "LogonFailed_RDP", session: 0) };

        var log = new List<string>();
        var detect = new FakeBlocker();
        var found = new ConnectionGuard(ProtectionMode.Detect, fw.IsAllowed, detect, log.Add, NullLogger.Instance, GatewayList.Empty, h.IsUserApproved, h.CheckApprovalUser).Check(events);
        var f = Assert.Single(found);
        Assert.Equal(4, f.Event.SessionId);
        Assert.True(f.UserMismatch);
        Assert.Equal("知らせただけ（Detect。承認の利用者と違う）", f.ActionText);
        Assert.Empty(detect.Blocked);
        Assert.Contains(log, l => l.StartsWith("許可していない接続（承認の利用者と違う）"));

        var block = new FakeBlocker();
        var blocked = new ConnectionGuard(ProtectionMode.Block, fw.IsAllowed, block, null, NullLogger.Instance, GatewayList.Empty, h.IsUserApproved, h.CheckApprovalUser).Check(events);
        Assert.Single(blocked);
        Assert.Equal(["192.0.2.10"], block.Blocked);
        Assert.Equal([4], block.Disconnected);
    }

    [Fact]
    public void 照合_IPで許していない接続はもとのとおり_照合の印は付けない()
    {
        var h = Handler(out var fw, requireUser: true);
        h.Apply([Allow("192.0.2.10", @"CONTOSO\taro")]);
        var found = new ConnectionGuard(ProtectionMode.Detect, fw.IsAllowed, new FakeBlocker(), null, NullLogger.Instance, GatewayList.Empty, h.IsUserApproved, h.CheckApprovalUser)
            .Check([Logon("198.51.100.7", "taro")]);
        Assert.False(Assert.Single(found).UserMismatch);
    }

    [Fact]
    public void 照合_ゲートウェイから来た接続は照合に回さない()
    {
        var gw = GatewayList.Parse("192.0.2.50", out _);
        var calls = 0;
        var kind = ConnectionGuard.Judge(Logon("192.0.2.50", "taro"), _ => true, gw, u => u == @"CONTOSO\taro", (_, _) => { calls++; return false; }, out var mismatch);
        Assert.Null(kind);
        Assert.False(mismatch);
        Assert.Equal(0, calls);
    }

    [Fact]
    public void 照合_requireUserなら_ほかの人のログオンでは開始期限を始めない()
    {
        var h = Handler(requireUser: true);
        h.Apply([Allow("192.0.2.10", @"CONTOSO\taro", startBy: "2026-12-01T10:15:00")]);
        h.NoteLogons([Logon("192.0.2.10", "jiro")]);
        _now = T(10, 20);
        Assert.Equal(["192.0.2.10"], h.RemoveExpired());

        // 既定（requireUser=false）では、同じ IP からのログオンなら誰でも始めたとする（IP だけで判定する今の考え方のまま）
        _now = T(10, 0);
        var loose = Handler();
        loose.Apply([Allow("192.0.2.10", @"CONTOSO\taro", startBy: "2026-12-01T10:15:00")]);
        loose.NoteLogons([Logon("192.0.2.10", "jiro")]);
        _now = T(10, 20);
        Assert.Empty(loose.RemoveExpired());
    }

    [Theory]
    [InlineData("taro@contoso.example", @"CONTOSO\taro", true)]
    [InlineData("taro@contoso.example", "taro", true)]
    [InlineData("taro@contoso.example", "TARO@CONTOSO.EXAMPLE", true)]
    [InlineData("taro@a.example", "taro@b.example", false)]
    [InlineData("taro@contoso.example", @"CONTOSO\jiro", false)]
    [InlineData("@contoso", "@contoso", true)]
    public void UPNの比べ方(string approvalUser, string sessionUser, bool same)
    {
        Assert.Equal(same, SessionTimeLimiter.SameUser(approvalUser, sessionUser));
    }
}
