using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Z-08: 接続の時間の制限（時間帯・1 回の長さ・前もっての知らせ・Mode に合わせて切る・除外）。時刻は差しかえて進める。</summary>
public class SessionTimeLimiterTests
{
    private sealed class FakeClock(DateTime start)
    {
        public DateTime Now { get; set; } = start;
        public void Advance(TimeSpan by) => Now += by;
    }

    private sealed class FakeSessions : ISessionControl
    {
        public List<RemoteSessionInfo> Existing { get; } = [];
        public List<(int SessionId, string Title, string Message)> Messages { get; } = [];
        public Dictionary<int, HashSet<string>> Groups { get; } = [];
        public bool SendResult { get; set; } = true;

        public IReadOnlyList<RemoteSessionInfo> EnumerateRemoteSessions() => Existing;

        public bool SendMessage(int sessionId, string title, string message)
        {
            Messages.Add((sessionId, title, message));
            return SendResult;
        }

        public bool IsUserInGroup(int sessionId, string group) =>
            Groups.TryGetValue(sessionId, out var g) && g.Contains(group, StringComparer.OrdinalIgnoreCase);
    }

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

    // 2026-11-30 は月曜
    private static readonly DateTime Monday = new(2026, 11, 30);

    private readonly FakeClock _clock = new(Monday.AddHours(10));
    private readonly FakeSessions _sessions = new();
    private readonly FakeBlocker _blocker = new();
    private readonly List<string> _events = [];

    private SessionTimeLimiter Create(string hours = "", int maxMinutes = 0, string warn = "10,1", string exempt = "",
        ProtectionMode mode = ProtectionMode.Block)
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions
        {
            AllowedHours = hours,
            MaxSessionMinutes = maxMinutes,
            TimeLimitWarnMinutes = warn,
            TimeLimitExemptUsers = exempt,
        }, out var warnings);
        Assert.Empty(warnings);
        return new SessionTimeLimiter(policy, mode, () => _clock.Now, _sessions, _blocker, _events.Add, NullLogger.Instance);
    }

    private RdpSessionEvent Ev(string type, int session = 2, string address = "192.0.2.10", string user = @"CONTOSO\user1", DateTime? at = null) =>
        new() { EventType = type, SessionId = session, SourceAddress = address, UserName = user, Timestamp = at ?? _clock.Now };

    /// <summary>1 分ずつ進めて Tick し、出たものをまとめる。</summary>
    private List<TimeLimitFinding> RunMinutes(SessionTimeLimiter limiter, int minutes)
    {
        var all = new List<TimeLimitFinding>();
        for (var i = 0; i < minutes; i++)
        {
            _clock.Advance(TimeSpan.FromMinutes(1));
            all.AddRange(limiter.Tick());
        }
        return all;
    }

    // ---- 設定 ----

    [Fact]
    public void Default_IsNoLimit()
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions(), out var warnings);
        Assert.False(policy.Enabled);
        Assert.Empty(warnings);
        Assert.Equal([10, 1], policy.WarnMinutes);

        var limiter = new SessionTimeLimiter(policy, ProtectionMode.Block, () => _clock.Now, _sessions, _blocker, _events.Add, NullLogger.Instance);
        _sessions.Existing.Add(new RemoteSessionInfo(2, "u", "", Monday));
        Assert.Equal(0, limiter.LoadExisting());
        limiter.OnEvents([Ev("SessionLogon")]);
        _clock.Advance(TimeSpan.FromDays(3));
        Assert.Empty(limiter.Tick());
        Assert.Empty(limiter.TrackedSessions);
        Assert.Empty(_blocker.Disconnected);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void MaxSessionMinutes_ZeroOrLess_IsNoLimit(int minutes)
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions { MaxSessionMinutes = minutes }, out _);
        Assert.False(policy.Enabled);
        Assert.Equal(0, policy.MaxSessionMinutes);
    }

    [Fact]
    public void InvalidAllowedHours_WarnsAndRunsWithoutTheHoursLimit()
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions { AllowedHours = "Mon-Fry 08:00-20:00", MaxSessionMinutes = 60 }, out var warnings);
        var w = Assert.Single(warnings);
        Assert.Contains("AllowedHours が読めません", w);
        Assert.Contains("曜日「Fry」", w);
        Assert.Contains("時間帯の制限なしで動作します", w);
        Assert.Null(policy.Hours);
        Assert.True(policy.Enabled); // 長さの上限は効く

        var onlyHours = TimeLimitPolicy.FromOptions(new ZrgOptions { AllowedHours = "毎日" }, out _);
        Assert.False(onlyHours.Enabled);
    }

    [Theory]
    [InlineData("10,1", new[] { 10, 1 })]
    [InlineData("1,10", new[] { 10, 1 })]
    [InlineData(" 15 ; 5 ,1,5", new[] { 15, 5, 1 })]
    [InlineData("", new int[0])]
    public void WarnMinutes_Parse(string text, int[] expected)
    {
        Assert.True(TimeLimitPolicy.TryParseWarnMinutes(text, out var minutes));
        Assert.Equal(expected, minutes);
    }

    [Theory]
    [InlineData("10,x")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("1.5")]
    public void WarnMinutes_Invalid_FallsBackToDefault(string text)
    {
        Assert.False(TimeLimitPolicy.TryParseWarnMinutes(text, out _));
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions { MaxSessionMinutes = 30, TimeLimitWarnMinutes = text }, out var warnings);
        Assert.Contains("TimeLimitWarnMinutes", Assert.Single(warnings));
        Assert.Equal([10, 1], policy.WarnMinutes);
    }

    [Fact]
    public void Describe_ForTheStartupLog()
    {
        var policy = TimeLimitPolicy.FromOptions(new ZrgOptions { AllowedHours = "Mon 08:00-20:00", MaxSessionMinutes = 120, TimeLimitExemptUsers = "a, b" }, out _);
        var text = policy.Describe(ProtectionMode.Block);
        Assert.Contains("Mon 08:00-Mon 20:00", text);
        Assert.Contains("120 分", text);
        Assert.Contains("10・1 分前", text);
        Assert.Contains("除外 2 件", text);
        Assert.Contains("Block", text);
    }

    // ---- 1 回の長さの上限と、前もっての知らせ ----

    [Fact]
    public void MaxDuration_WarnsOnceEach_ThenDisconnectsOnce()
    {
        var limiter = Create(maxMinutes: 60);
        limiter.OnEvents([Ev("SessionLogon")]);

        Assert.Empty(RunMinutes(limiter, 49));
        Assert.Empty(_sessions.Messages);

        Assert.Empty(RunMinutes(limiter, 1)); // 50 分: 10 分前
        var first = Assert.Single(_sessions.Messages);
        Assert.Equal(2, first.SessionId);
        Assert.Equal(SessionTimeLimiter.MessageTitle, first.Title);
        Assert.Contains("あと 10 分", first.Message);
        Assert.Contains("切ります", first.Message);

        Assert.Empty(RunMinutes(limiter, 8));  // 58 分: まだ
        Assert.Single(_sessions.Messages);
        Assert.Empty(RunMinutes(limiter, 1));  // 59 分: 1 分前
        Assert.Equal(2, _sessions.Messages.Count);
        Assert.Contains("あと 1 分", _sessions.Messages[1].Message);

        var finding = Assert.Single(RunMinutes(limiter, 1)); // 60 分
        Assert.Equal(TimeLimitReasons.MaxDuration, finding.Reason);
        Assert.True(finding.SessionDisconnected);
        Assert.Equal(Monday.AddHours(11), finding.Deadline);
        Assert.Equal(Monday.AddHours(10), finding.StartedAt);
        Assert.Equal([2], _blocker.Disconnected);
        Assert.Empty(_blocker.Blocked); // IP は閉じない（切るだけ）

        // 切れなかったとき・切断の出来事が来るまでも、2 回は出ない
        Assert.Empty(RunMinutes(limiter, 30));
        Assert.Equal([2], _blocker.Disconnected);
        Assert.Equal(2, _sessions.Messages.Count);
        Assert.Equal(2, _events.Count(e => e.StartsWith("SessionTimeLimitWarning")));
        Assert.Single(_events, e => e.StartsWith("SessionTimeLimit\t"));
    }

    [Fact]
    public void Warnings_MissedWhilePollingLate_AreSentAsOneMessage()
    {
        var limiter = Create(maxMinutes: 60);
        limiter.OnEvents([Ev("SessionLogon")]);
        _clock.Advance(TimeSpan.FromMinutes(59.5)); // 10 分前・1 分前の両方を過ぎた
        Assert.Empty(limiter.Tick());
        var m = Assert.Single(_sessions.Messages);
        Assert.Contains("あと 1 分", m.Message);
        _clock.Advance(TimeSpan.FromSeconds(10));
        Assert.Empty(limiter.Tick());
        Assert.Single(_sessions.Messages);
    }

    [Fact]
    public void NoWarnMinutes_OnlyDisconnects()
    {
        var limiter = Create(maxMinutes: 30, warn: "");
        limiter.OnEvents([Ev("SessionLogon")]);
        Assert.Single(RunMinutes(limiter, 30));
        Assert.Empty(_sessions.Messages);
    }

    [Fact]
    public void Disconnect_Failed_IsReportedOnce()
    {
        _blocker.Result = false;
        var limiter = Create(maxMinutes: 5, warn: "");
        limiter.OnEvents([Ev("SessionLogon")]);
        var f = Assert.Single(RunMinutes(limiter, 10));
        Assert.False(f.SessionDisconnected);
        Assert.Equal("セッションを切れなかった", f.ActionText);
        Assert.Equal([2], _blocker.Disconnected);
    }

    [Fact]
    public void MessageFailure_StillCountsAsWarned()
    {
        _sessions.SendResult = false;
        var limiter = Create(maxMinutes: 20);
        limiter.OnEvents([Ev("SessionLogon")]);
        RunMinutes(limiter, 15);
        Assert.Single(_sessions.Messages);
        Assert.Contains(_events, e => e.StartsWith("SessionTimeLimitWarning") && e.Contains("sent=False"));
    }

    // ---- 再接続・切断・ログオフ ----

    [Fact]
    public void Reconnect_StartsCountingAgain()
    {
        var limiter = Create(maxMinutes: 60);
        limiter.OnEvents([Ev("SessionLogon")]);
        RunMinutes(limiter, 55); // 10 分前の知らせが出た
        Assert.Single(_sessions.Messages);

        limiter.OnEvents([Ev("SessionDisconnect"), Ev("SessionReconnect")]);
        Assert.Empty(RunMinutes(limiter, 49)); // 数え直したので、もとの 60 分では切らない
        Assert.Single(_sessions.Messages);
        RunMinutes(limiter, 1);                 // 新しい 50 分: 10 分前
        Assert.Equal(2, _sessions.Messages.Count);
        var f = Assert.Single(RunMinutes(limiter, 10));
        Assert.Equal(Monday.AddHours(10).AddMinutes(55), f.StartedAt);
    }

    [Fact]
    public void Events_AreReadInTheOrderTheyHappened()
    {
        // ログの読み取りは新しい順に返すので、並べなおしてから見る
        var limiter = Create(maxMinutes: 60);
        var t = _clock.Now;
        limiter.OnEvents([Ev("SessionReconnect", at: t.AddMinutes(2)), Ev("SessionDisconnect", at: t.AddMinutes(1)), Ev("SessionLogon", at: t)]);
        Assert.Equal([2], limiter.TrackedSessions);
    }

    [Theory]
    [InlineData("SessionDisconnect")]
    [InlineData("SessionLogoff")]
    public void DisconnectOrLogoff_StopsCounting(string type)
    {
        var limiter = Create(maxMinutes: 30);
        limiter.OnEvents([Ev("SessionLogon")]);
        RunMinutes(limiter, 10);
        limiter.OnEvents([Ev(type)]);
        Assert.Empty(limiter.TrackedSessions);
        Assert.Empty(RunMinutes(limiter, 120));
        Assert.Empty(_sessions.Messages);
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void SeveralSessions_AreCountedSeparately()
    {
        var limiter = Create(maxMinutes: 30, warn: "");
        limiter.OnEvents([Ev("SessionLogon", session: 2)]);
        RunMinutes(limiter, 10);
        limiter.OnEvents([Ev("SessionLogon", session: 3, address: "198.51.100.7", user: @"CONTOSO\user2")]);
        var first = Assert.Single(RunMinutes(limiter, 20));
        Assert.Equal(2, first.SessionId);
        var second = Assert.Single(RunMinutes(limiter, 10));
        Assert.Equal(3, second.SessionId);
        Assert.Equal("198.51.100.7", second.SourceAddress);
        Assert.Equal([2, 3], _blocker.Disconnected);
    }

    // ---- コンソールは対象外 ----

    [Theory]
    [InlineData("LOCAL")]
    [InlineData("")]
    [InlineData("-")]
    public void Console_IsNotLimited(string address)
    {
        var limiter = Create(hours: "Mon-Fri 08:00-20:00", maxMinutes: 10);
        limiter.OnEvents([Ev("SessionLogon", address: address)]);
        _clock.Now = Monday.AddHours(23);
        Assert.Empty(limiter.Tick());
        Assert.Empty(limiter.TrackedSessions);
    }

    [Fact]
    public void ReconnectFromConsole_StopsCounting()
    {
        var limiter = Create(maxMinutes: 30);
        limiter.OnEvents([Ev("SessionLogon")]);
        limiter.OnEvents([Ev("SessionDisconnect"), Ev("SessionReconnect", address: "LOCAL")]);
        Assert.Empty(limiter.TrackedSessions);
    }

    [Fact]
    public void SecurityLogon_WithoutSessionId_IsIgnored()
    {
        var limiter = Create(maxMinutes: 30);
        limiter.OnEvents([Ev("LogonSuccess_RDP", session: 0)]);
        Assert.Empty(limiter.TrackedSessions);
    }

    // ---- 時間帯 ----

    [Fact]
    public void ConnectedOutsideHours_IsReportedAtOnce_WithoutWarning()
    {
        _clock.Now = Monday.AddHours(21);
        var limiter = Create(hours: "Mon-Fri 08:00-20:00");
        limiter.OnEvents([Ev("SessionLogon")]);
        var f = Assert.Single(limiter.Tick());
        Assert.Equal(TimeLimitReasons.OutsideHours, f.Reason);
        Assert.Equal([2], _blocker.Disconnected);
        Assert.Empty(_sessions.Messages);
        Assert.Empty(limiter.Tick());
    }

    [Fact]
    public void ConnectedOnSunday_IsOutsideHours()
    {
        _clock.Now = new DateTime(2026, 12, 6, 10, 0, 0); // 日曜
        var limiter = Create(hours: "Mon-Fri 08:00-20:00; Sat 09:00-12:00");
        limiter.OnEvents([Ev("SessionLogon")]);
        Assert.Equal(TimeLimitReasons.OutsideHours, Assert.Single(limiter.Tick()).Reason);
    }

    [Fact]
    public void HoursEnd_WhileConnected_WarnsAndDisconnectsAtTheEnd()
    {
        _clock.Now = Monday.AddHours(19);
        var limiter = Create(hours: "Mon-Fri 08:00-20:00");
        limiter.OnEvents([Ev("SessionLogon")]);
        Assert.Empty(RunMinutes(limiter, 50));
        var m = Assert.Single(_sessions.Messages);
        Assert.Contains("あと 10 分で", m.Message);
        Assert.Contains("時間帯が終わります", m.Message);
        Assert.Empty(RunMinutes(limiter, 9));
        Assert.Equal(2, _sessions.Messages.Count);
        var f = Assert.Single(RunMinutes(limiter, 1));
        Assert.Equal(TimeLimitReasons.OutsideHours, f.Reason);
        Assert.Equal(Monday.AddHours(20), f.Deadline);
        Assert.Equal(Monday.AddHours(20), f.Time);
    }

    [Fact]
    public void OvernightHours_DoNotEndAtMidnight()
    {
        _clock.Now = Monday.AddHours(23);
        var limiter = Create(hours: "Mon-Fri 22:00-06:00", warn: "");
        limiter.OnEvents([Ev("SessionLogon")]);
        Assert.Empty(RunMinutes(limiter, 6 * 60 + 59)); // 火曜 5:59 まで
        var f = Assert.Single(RunMinutes(limiter, 1));
        Assert.Equal(Monday.AddDays(1).AddHours(6), f.Deadline);
    }

    [Fact]
    public void EarlierOfHoursAndDuration_IsUsed()
    {
        _clock.Now = Monday.AddHours(19);
        var limiter = Create(hours: "Mon-Fri 08:00-20:00", maxMinutes: 120, warn: "");
        limiter.OnEvents([Ev("SessionLogon")]);
        Assert.Equal(TimeLimitReasons.OutsideHours, Assert.Single(RunMinutes(limiter, 60)).Reason);

        _clock.Now = Monday.AddDays(1).AddHours(9);
        limiter.OnEvents([Ev("SessionLogon", session: 3)]);
        Assert.Equal(TimeLimitReasons.MaxDuration, Assert.Single(RunMinutes(limiter, 120)).Reason);
    }

    [Fact]
    public void AlwaysAllowedHours_AndNoDuration_NeverEnds()
    {
        var limiter = Create(hours: "Daily 00:00-24:00");
        limiter.OnEvents([Ev("SessionLogon")]);
        _clock.Advance(TimeSpan.FromDays(10));
        Assert.Empty(limiter.Tick());
        Assert.Empty(_sessions.Messages);
    }

    // ---- Detect と Block ----

    [Fact]
    public void Detect_OnlyReports_AndTellsTheUser()
    {
        var limiter = Create(maxMinutes: 30, mode: ProtectionMode.Detect);
        limiter.OnEvents([Ev("SessionLogon")]);
        var findings = RunMinutes(limiter, 40);
        var f = Assert.Single(findings);
        Assert.Equal(ProtectionMode.Detect, f.Mode);
        Assert.False(f.SessionDisconnected);
        Assert.Equal("知らせただけ（Detect）", f.ActionText);
        Assert.Empty(_blocker.Disconnected);
        Assert.Equal(3, _sessions.Messages.Count);              // 10 分前・1 分前・過ぎた
        Assert.DoesNotContain("切ります", _sessions.Messages[0].Message);
        Assert.Contains("管理者に通知します", _sessions.Messages[0].Message);
        Assert.Contains("過ぎました", _sessions.Messages[2].Message);
        Assert.Contains(_events, e => e.StartsWith("SessionTimeLimit\t") && e.Contains("mode=Detect"));
    }

    // ---- 除外 ----

    [Theory]
    [InlineData(@"CONTOSO\admin")]
    [InlineData(@"contoso\ADMIN")]
    [InlineData("admin")]
    [InlineData(@"other\x, CONTOSO\admin")]
    [InlineData("x;admin")]
    public void ExemptUser_IsNotLimited(string exempt)
    {
        var limiter = Create(maxMinutes: 10, exempt: exempt);
        limiter.OnEvents([Ev("SessionLogon", user: @"CONTOSO\admin")]);
        Assert.Empty(RunMinutes(limiter, 60));
        Assert.Empty(_sessions.Messages);
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void ExemptName_WithAnotherDomain_DoesNotMatch()
    {
        var limiter = Create(maxMinutes: 10, warn: "", exempt: @"OTHER\admin");
        limiter.OnEvents([Ev("SessionLogon", user: @"CONTOSO\admin")]);
        Assert.Single(RunMinutes(limiter, 10));
    }

    [Fact]
    public void ExemptGroup_IsNotLimited()
    {
        _sessions.Groups[2] = ["ZRG-Exempt"];
        var limiter = Create(maxMinutes: 10, warn: "", exempt: "zrg-exempt");
        limiter.OnEvents([Ev("SessionLogon", session: 2), Ev("SessionLogon", session: 3, user: @"CONTOSO\user2")]);
        var f = Assert.Single(RunMinutes(limiter, 20));
        Assert.Equal(3, f.SessionId);
    }

    // ---- サービスの起動のとき ----

    [Fact]
    public void LoadExisting_PicksUpConnectedSessions_WithTheirConnectTime()
    {
        _sessions.Existing.Add(new RemoteSessionInfo(2, @"CONTOSO\user1", "", Monday.AddHours(9).AddMinutes(30)));
        _sessions.Existing.Add(new RemoteSessionInfo(3, @"CONTOSO\user2", "", null));               // 分からなければ、いまから
        _sessions.Existing.Add(new RemoteSessionInfo(4, @"CONTOSO\user3", "", Monday.AddHours(12))); // 先の時刻（時計のずれ）も、いまから
        var limiter = Create(maxMinutes: 60, warn: "");
        Assert.Equal(3, limiter.LoadExisting());
        Assert.Equal([2, 3, 4], limiter.TrackedSessions.Order());

        var f = Assert.Single(RunMinutes(limiter, 30));
        Assert.Equal(2, f.SessionId);
        Assert.Equal(Monday.AddHours(9).AddMinutes(30), f.StartedAt);
        Assert.Equal(2, RunMinutes(limiter, 30).Count);
    }

    [Fact]
    public void LoadExisting_OutsideHours_IsReportedOnTheFirstTick()
    {
        _clock.Now = Monday.AddHours(22);
        _sessions.Existing.Add(new RemoteSessionInfo(2, @"CONTOSO\user1", "", Monday.AddHours(19)));
        var limiter = Create(hours: "Mon-Fri 08:00-20:00");
        limiter.LoadExisting();
        Assert.Equal(TimeLimitReasons.OutsideHours, Assert.Single(limiter.Tick()).Reason);
    }

    [Fact]
    public void LoadExisting_SkipsSessionZero()
    {
        _sessions.Existing.Add(new RemoteSessionInfo(0, "", "", null));
        var limiter = Create(maxMinutes: 60);
        Assert.Equal(0, limiter.LoadExisting());
    }

    // ---- events と Exment ----

    [Fact]
    public void EventLine_HasTheReasonAndWhatWasDone()
    {
        var f = new TimeLimitFinding(Monday.AddHours(20), 2, @"CONTOSO\user1", "192.0.2.10", TimeLimitReasons.OutsideHours,
            Monday.AddHours(19), Monday.AddHours(20), ProtectionMode.Block, true);
        Assert.Equal("SessionTimeLimit\treason=OutsideHours\tsession=2\tuser=CONTOSO\\user1\tfrom=192.0.2.10" +
                     "\tstarted=2026-11-30 19:00:00\tdeadline=2026-11-30 20:00:00\tmode=Block\taction=セッションを切った（ログオフはしない）", f.EventLine);
    }

    [Fact]
    public void Payload_IsSessionTimeLimitEvent()
    {
        var f = new TimeLimitFinding(Monday.AddHours(11), 2, @"CONTOSO\user1", "192.0.2.10", TimeLimitReasons.MaxDuration,
            Monday.AddHours(10), Monday.AddHours(11), ProtectionMode.Detect, false);
        var json = JsonSerializer.Serialize(SessionTimeLimitSender.BuildPayload([f], "PC1"));
        using var doc = JsonDocument.Parse(json);
        var e = Assert.Single(doc.RootElement.EnumerateArray().ToList());
        Assert.Equal("SessionTimeLimit", e.GetProperty("event_type").GetString());
        Assert.Equal("MaxDuration", e.GetProperty("reason").GetString());
        Assert.Equal(2, e.GetProperty("session_id").GetInt32());
        Assert.Equal(@"CONTOSO\user1", e.GetProperty("user_name").GetString());
        Assert.Equal("192.0.2.10", e.GetProperty("source_address").GetString());
        Assert.Equal("Detect", e.GetProperty("mode").GetString());
        Assert.False(e.GetProperty("session_disconnected").GetBoolean());
        Assert.Equal("PC1", e.GetProperty("machine_name").GetString());
        Assert.StartsWith("2026-11-30T10:00:00", e.GetProperty("started_at").GetString());
        Assert.StartsWith("2026-11-30T11:00:00", e.GetProperty("deadline").GetString());
    }

    private sealed class CaptureHandler(HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        public List<(HttpRequestMessage Request, string Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request, request.Content == null ? "" : await request.Content.ReadAsStringAsync(ct)));
            return new HttpResponseMessage(status);
        }
    }

    private sealed class FakeHttpFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static TimeLimitFinding SampleFinding() =>
        new(Monday.AddHours(11), 2, "u", "192.0.2.10", TimeLimitReasons.MaxDuration, Monday.AddHours(10), Monday.AddHours(11), ProtectionMode.Block, true);

    [Fact]
    public async Task Sender_PostsToEvents_WithTheToken()
    {
        var handler = new CaptureHandler();
        var sender = new SessionTimeLimitSender(new FakeHttpFactory(handler),
            new ZrgOptions { ExmentApiUrl = "https://exment.example/api", ExmentApiToken = "tok" }, NullLogger.Instance);
        await sender.SendAsync([SampleFinding()]);
        var (req, body) = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, req.Method);
        Assert.Equal("https://exment.example/api/zrg/events", req.RequestUri!.ToString());
        Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
        Assert.Equal("tok", req.Headers.Authorization.Parameter);
        Assert.Contains("\"event_type\":\"SessionTimeLimit\"", body);
    }

    [Fact]
    public async Task Sender_WithoutExment_OrEmpty_SendsNothing()
    {
        var handler = new CaptureHandler();
        await new SessionTimeLimitSender(new FakeHttpFactory(handler), new ZrgOptions(), NullLogger.Instance).SendAsync([SampleFinding()]);
        await new SessionTimeLimitSender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance).SendAsync([]);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Sender_Failure_DoesNotThrow()
    {
        var handler = new CaptureHandler(HttpStatusCode.InternalServerError);
        await new SessionTimeLimitSender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance)
            .SendAsync([SampleFinding()]);
        Assert.Single(handler.Requests);
    }
}
