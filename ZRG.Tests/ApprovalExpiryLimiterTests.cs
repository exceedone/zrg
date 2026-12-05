using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Z-08: 承認の期限（ApprovalExpired）。承認（Exment の expires_at）とセッション（利用者・接続元の IP）を合わせ、期限で知らせる・切る。</summary>
public class ApprovalExpiryLimiterTests
{
    private sealed class FakeSessions : ISessionControl
    {
        public List<RemoteSessionInfo> Existing { get; } = [];
        public List<(int SessionId, string Title, string Message)> Messages { get; } = [];
        public Dictionary<int, HashSet<string>> Groups { get; } = [];

        public IReadOnlyList<RemoteSessionInfo> EnumerateRemoteSessions() => Existing;

        public bool SendMessage(int sessionId, string title, string message)
        {
            Messages.Add((sessionId, title, message));
            return true;
        }

        public bool IsUserInGroup(int sessionId, string group) =>
            Groups.TryGetValue(sessionId, out var g) && g.Contains(group, StringComparer.OrdinalIgnoreCase);
    }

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

    // 2026-11-30（月）10:00
    private static readonly DateTime Start = new(2026, 11, 30, 10, 0, 0);
    private DateTime _now = Start;
    private readonly FakeSessions _sessions = new();
    private readonly FakeBlocker _blocker = new();
    private readonly List<string> _events = [];
    private readonly HashSet<string> _whitelist = [];

    private SessionTimeLimiter Create(int maxMinutes = 0, string hours = "", string exempt = "", ProtectionMode mode = ProtectionMode.Block,
        bool approvalExpiry = true)
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions
        {
            AllowedHours = hours,
            MaxSessionMinutes = maxMinutes,
            TimeLimitExemptUsers = exempt,
        }, out var warnings);
        Assert.Empty(warnings);
        return new SessionTimeLimiter(policy, mode, () => _now, _sessions, _blocker, _events.Add, NullLogger.Instance,
            approvalExpiry, a => WhitelistWatcher.IsCovered(_whitelist, a));
    }

    private RdpSessionEvent Logon(int session = 2, string address = "192.0.2.10", string user = @"CONTOSO\user1") =>
        new() { EventType = "SessionLogon", SessionId = session, SourceAddress = address, UserName = user, Timestamp = _now };

    private static ApprovalGrant Grant(string user, string address, DateTime? expires) => new(user, address, expires);

    private List<TimeLimitFinding> RunMinutes(SessionTimeLimiter limiter, int minutes)
    {
        var all = new List<TimeLimitFinding>();
        for (var i = 0; i < minutes; i++)
        {
            _now += TimeSpan.FromMinutes(1);
            all.AddRange(limiter.Tick());
        }
        return all;
    }

    [Fact]
    public void Z08の設定が空でも_承認の期限は効く()
    {
        var limiter = Create();
        Assert.True(limiter.Enabled);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(30))]);
        limiter.OnEvents([Logon()]);
        Assert.Equal(Start.AddMinutes(30), limiter.ApprovalDeadline(2));

        Assert.Empty(RunMinutes(limiter, 19));
        Assert.Empty(_sessions.Messages);
        Assert.Empty(RunMinutes(limiter, 1)); // 10 分前
        Assert.Contains("あと 10 分で承認の期限が切れます", Assert.Single(_sessions.Messages).Message);
        Assert.Empty(RunMinutes(limiter, 9)); // 1 分前
        Assert.Equal(2, _sessions.Messages.Count);
        Assert.Contains("あと 1 分", _sessions.Messages[1].Message);
        Assert.Contains(_events, e => e.StartsWith("SessionTimeLimitWarning\treason=ApprovalExpired"));

        var f = Assert.Single(RunMinutes(limiter, 1));
        Assert.Equal(TimeLimitReasons.ApprovalExpired, f.Reason);
        Assert.Equal(Start.AddMinutes(30), f.Deadline);
        Assert.True(f.SessionDisconnected);
        Assert.Equal([2], _blocker.Disconnected);
        Assert.Empty(_blocker.Blocked); // IP は閉じない（許可の規則を外すのは ApprovalHandler）
        Assert.Contains(_events, e => e.StartsWith("SessionTimeLimit\treason=ApprovalExpired\tsession=2"));
        Assert.Empty(RunMinutes(limiter, 10)); // 1 回だけ
    }

    [Fact]
    public void 承認の期限を見ないとき_Z08の設定が空なら何もしない()
    {
        var limiter = Create(approvalExpiry: false);
        Assert.False(limiter.Enabled);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        limiter.OnEvents([Logon()]);
        Assert.Empty(RunMinutes(limiter, 30));
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void 合うセッションだけが切られる()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        limiter.OnEvents([
            Logon(2),                                       // 合う
            Logon(3, address: "192.0.2.99"),                // IP が違う
            Logon(4, user: @"CONTOSO\user2"),                  // 利用者が違う
            Logon(5, user: @"OTHER\user1"),                 // ドメインなしの承認なので、名前で合う
        ]);
        var findings = RunMinutes(limiter, 10);
        Assert.Equal([2, 5], findings.Select(f => f.SessionId).Order());
        Assert.Equal([2, 5], _blocker.Disconnected.Order());
    }

    [Theory]
    [InlineData("user1", @"CONTOSO\user1", true)]
    [InlineData(@"CONTOSO\user1", @"CONTOSO\user1", true)]
    [InlineData(@"contoso\USER1", @"CONTOSO\user1", true)]
    [InlineData(@"CONTOSO\user1", "user1", true)]
    [InlineData(@"OTHER\user1", @"CONTOSO\user1", false)]
    [InlineData("user2", @"CONTOSO\user1", false)]
    [InlineData("", @"CONTOSO\user1", false)]
    public void 利用者の名前の比べ方(string approvalUser, string sessionUser, bool same)
    {
        Assert.Equal(same, SessionTimeLimiter.SameUser(approvalUser, sessionUser));
    }

    [Fact]
    public void 承認のCIDRに入る接続元も合う()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.0/24", Start.AddMinutes(5))]);
        limiter.OnEvents([Logon(2, address: "192.0.2.77"), Logon(3, address: "198.51.100.1")]);
        Assert.Equal([2], RunMinutes(limiter, 10).Select(f => f.SessionId));
    }

    [Fact]
    public void whitelistでも通っているセッションは切らない()
    {
        _whitelist.Add("192.0.2.0/24");
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        limiter.OnEvents([Logon()]);
        Assert.Null(limiter.ApprovalDeadline(2));
        Assert.Empty(RunMinutes(limiter, 30));
        Assert.Empty(_sessions.Messages);
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void いくつも合えば_いちばん遅い期限()
    {
        var limiter = Create();
        limiter.UpdateApprovals([
            Grant("user1", "192.0.2.10", Start.AddMinutes(20)),
            Grant(@"CONTOSO\user1", "192.0.2.0/24", Start.AddMinutes(60)),
            Grant("user1", "192.0.2.10", Start.AddMinutes(40)),
        ]);
        limiter.OnEvents([Logon()]);
        Assert.Equal(Start.AddMinutes(60), limiter.ApprovalDeadline(2));
    }

    [Fact]
    public void 期限のない承認も合えば_期限なし()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(20)), Grant("user1", "192.0.2.0/24", null)]);
        limiter.OnEvents([Logon()]);
        Assert.Null(limiter.ApprovalDeadline(2));
        Assert.Empty(RunMinutes(limiter, 60));
    }

    [Fact]
    public void 期限より前にMaxSessionMinutesが来るときは_そちらが先()
    {
        var limiter = Create(maxMinutes: 30);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(60))]);
        limiter.OnEvents([Logon()]);
        var f = Assert.Single(RunMinutes(limiter, 90));
        Assert.Equal(TimeLimitReasons.MaxDuration, f.Reason);
        Assert.Equal(Start.AddMinutes(30), f.Deadline);
    }

    [Fact]
    public void 期限がMaxSessionMinutesより早ければ_承認の期限()
    {
        var limiter = Create(maxMinutes: 120, hours: "Mon-Fri 08:00-20:00");
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(45))]);
        limiter.OnEvents([Logon()]);
        var f = Assert.Single(RunMinutes(limiter, 180));
        Assert.Equal(TimeLimitReasons.ApprovalExpired, f.Reason);
        Assert.Equal(Start.AddMinutes(45), f.Deadline);
    }

    [Fact]
    public void Detectは知らせるだけ()
    {
        var limiter = Create(mode: ProtectionMode.Detect);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(15))]);
        limiter.OnEvents([Logon()]);
        var f = Assert.Single(RunMinutes(limiter, 30));
        Assert.Equal(TimeLimitReasons.ApprovalExpired, f.Reason);
        Assert.Equal(ProtectionMode.Detect, f.Mode);
        Assert.False(f.SessionDisconnected);
        Assert.Empty(_blocker.Disconnected);
        Assert.Equal(3, _sessions.Messages.Count); // 10 分前・1 分前・過ぎた
        Assert.Contains("管理者に通知します", _sessions.Messages[0].Message);
        Assert.Contains("承認の期限を過ぎました", _sessions.Messages[2].Message);
    }

    [Fact]
    public void Detectで過ぎたあと_承認が延びたらまた見る()
    {
        var limiter = Create(mode: ProtectionMode.Detect);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(15))]);
        limiter.OnEvents([Logon()]);
        Assert.Single(RunMinutes(limiter, 20));

        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(60))]);
        var again = Assert.Single(RunMinutes(limiter, 60));
        Assert.Equal(Start.AddMinutes(60), again.Deadline);
    }

    [Fact]
    public void 承認が延びたら_知らせもやりなおす()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(15))]);
        limiter.OnEvents([Logon()]);
        RunMinutes(limiter, 10); // 10 分前・1 分前の手前（残り 5 分）
        Assert.Single(_sessions.Messages);

        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(60))]);
        Assert.Empty(RunMinutes(limiter, 40)); // 50 分: 10 分前
        Assert.Equal(2, _sessions.Messages.Count);
        Assert.Contains("あと 10 分", _sessions.Messages[1].Message);
        Assert.Single(RunMinutes(limiter, 10));
    }

    [Fact]
    public void 一覧から消えた承認も_期限で切る()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(15))]);
        limiter.OnEvents([Logon()]);
        RunMinutes(limiter, 5);
        limiter.UpdateApprovals([]); // Exment が返さなくなった（取り消し・時計のずれ）
        Assert.Equal(Start.AddMinutes(15), limiter.ApprovalDeadline(2));
        Assert.Equal(TimeLimitReasons.ApprovalExpired, Assert.Single(RunMinutes(limiter, 10)).Reason);
    }

    [Fact]
    public void 承認に合わないセッションは_承認の期限では切らない()
    {
        var limiter = Create();
        limiter.OnEvents([Logon()]);
        Assert.Null(limiter.ApprovalDeadline(2));
        Assert.Empty(RunMinutes(limiter, 60));
    }

    [Theory]
    [InlineData(@"CONTOSO\user1")]
    [InlineData("user1")]
    public void 除外の利用者は承認の期限でも切らない(string exempt)
    {
        var limiter = Create(exempt: exempt);
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        limiter.OnEvents([Logon()]);
        Assert.Empty(RunMinutes(limiter, 30));
        Assert.Empty(_sessions.Messages);
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void 起動のときに拾ったセッションも合わせる_接続元が分からなければ名前で()
    {
        _sessions.Existing.Add(new RemoteSessionInfo(2, @"CONTOSO\user1", "192.0.2.10", Start.AddMinutes(-30)));
        _sessions.Existing.Add(new RemoteSessionInfo(3, @"CONTOSO\user1", "", Start.AddMinutes(-30)));
        _sessions.Existing.Add(new RemoteSessionInfo(4, @"CONTOSO\user1", "198.51.100.1", Start.AddMinutes(-30)));
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        Assert.Equal(3, limiter.LoadExisting());
        Assert.Equal([2, 3], RunMinutes(limiter, 10).Select(f => f.SessionId).Order());
    }

    [Fact]
    public void Exmentに送る理由はApprovalExpired()
    {
        var limiter = Create();
        limiter.UpdateApprovals([Grant("user1", "192.0.2.10", Start.AddMinutes(5))]);
        limiter.OnEvents([Logon()]);
        var f = Assert.Single(RunMinutes(limiter, 10));
        var json = System.Text.Json.JsonSerializer.Serialize(SessionTimeLimitSender.BuildPayload([f], "PC1"), ExmentJson.Options);
        Assert.Contains("\"event_type\":\"SessionTimeLimit\"", json);
        Assert.Contains("\"reason\":\"ApprovalExpired\"", json);
    }

    [Fact]
    public void Describeに承認の期限()
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions(), out _);
        Assert.Contains("承認の期限 見る", policy.Describe(ProtectionMode.Block, approvalExpiry: true));
        Assert.Contains("承認の期限 見ない", policy.Describe(ProtectionMode.Block));
    }
}
