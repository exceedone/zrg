using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-12 の (b): ログオンの直後の確かめ（既定は Off で今と同じ・TOTP を Exment で確かめる・時間切れ・回数・Exment に届かないとき・
/// 除外・whitelist・Detect と Block・切断とログオフ＋IP を閉じる）。時計・窓・Exment・止める処理は差しかえる。
/// </summary>
public class LogonVerificationTests
{
    private sealed class FakeClock(DateTime start)
    {
        public DateTime Now { get; set; } = start;
        public void Advance(TimeSpan by) => Now += by;
    }

    private sealed class FakeUi : ILogonVerificationUi
    {
        public Dictionary<int, Func<LogonVerifyRequestInfo, CancellationToken, Task<LogonVerifyAnswer>>> Handlers { get; } = [];
        public List<int> Opened { get; } = [];
        public List<int> Closed { get; } = [];
        public bool Result { get; set; } = true;

        public bool Open(int sessionId, Func<LogonVerifyRequestInfo, CancellationToken, Task<LogonVerifyAnswer>> handler)
        {
            Opened.Add(sessionId);
            Handlers[sessionId] = handler;
            return Result;
        }

        public void Close(int sessionId) => Closed.Add(sessionId);

        public Task<LogonVerifyAnswer> Code(int sessionId, string code) => Handlers[sessionId](new LogonVerifyRequestInfo("code", code), default);
        public Task<LogonVerifyAnswer> Status(int sessionId) => Handlers[sessionId](new LogonVerifyRequestInfo("status", null), default);
    }

    private sealed class FakeTotp : ITotpVerifier
    {
        public Queue<TotpCheckResult> Results { get; } = new();
        public TotpCheckResult Default { get; set; } = TotpCheckResult.Ok;
        public List<(string User, string Code, int Session, string Source)> Calls { get; } = [];
        public TaskCompletionSource<TotpCheckResult>? Hold { get; set; }

        public async Task<TotpCheckResult> CheckAsync(string userName, string code, int sessionId, string sourceAddress, CancellationToken ct)
        {
            Calls.Add((userName, code, sessionId, sourceAddress));
            if (Hold != null) return await Hold.Task;
            return Results.Count > 0 ? Results.Dequeue() : Default;
        }
    }

    private sealed class FakeBlocker : IConnectionBlocker, ISessionLogoff
    {
        public List<string> Blocked { get; } = [];
        public List<int> Disconnected { get; } = [];
        public List<int> LoggedOff { get; } = [];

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

        public bool LogoffSession(int sessionId)
        {
            LoggedOff.Add(sessionId);
            return true;
        }
    }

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

    private static readonly DateTime T0 = new(2026, 12, 1, 10, 0, 0);
    private const string Code = "123456";

    private readonly FakeClock _clock = new(T0);
    private readonly FakeUi _ui = new();
    private readonly FakeTotp _totp = new();
    private readonly FakeBlocker _blocker = new();
    private readonly FakeSessions _sessions = new();
    private readonly List<LogonVerificationRecord> _records = [];
    private readonly List<string> _log = [];

    private static LogonVerificationPolicy Totp(int seconds = 60, LogonVerificationFailAction action = LogonVerificationFailAction.Disconnect,
        params string[] exempt) => new(LogonVerificationMethod.Totp, seconds, exempt, action);

    private LogonVerifier Verifier(LogonVerificationPolicy policy, ProtectionMode mode = ProtectionMode.Block,
        Func<string, bool>? whitelisted = null, GatewayList? gateway = null) =>
        new(policy, mode, () => _clock.Now, _ui, _totp, _blocker, _blocker, _sessions, _records.Add, _log.Add,
            NullLogger.Instance, whitelisted, gateway);

    private static RdpSessionEvent Ev(string type, int session, string from = "203.0.113.5", string user = @"CONTOSO\taro", int secondsAfter = 0) =>
        new() { EventType = type, SessionId = session, SourceAddress = from, UserName = user, Timestamp = T0.AddSeconds(secondsAfter) };

    // ---- 設定（既定は Off） ----

    [Fact]
    public void 既定の設定はOff()
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions(), useExment: true, out var warnings);
        Assert.False(p.Enabled);
        Assert.Empty(warnings);
        Assert.Equal("しない（Off）", p.Describe(ProtectionMode.Block));
    }

    [Fact]
    public void リポジトリのappsettingsはOffで今と同じ()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        var zrg = JsonNode.Parse(File.ReadAllText(path))!["ZRG"]!.AsObject();
        Assert.Equal("Off", zrg["LogonVerification"]!.GetValue<string>());
        Assert.Equal("Disconnect", zrg["LogonVerificationFailAction"]!.GetValue<string>());

        var options = new ZrgOptions();
        new ConfigurationBuilder().AddJsonFile(path).Build().GetSection(ZrgOptions.Section).Bind(options);
        Assert.False(LogonVerificationPolicy.FromOptions(options, useExment: true, out _).Enabled);
    }

    [Theory]
    [InlineData("Totp", true)]
    [InlineData(" totp ", true)]
    [InlineData("Off", false)]
    [InlineData("", false)]
    public void しかたを読む(string text, bool enabled)
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = text }, useExment: true, out var warnings);
        Assert.Equal(enabled, p.Enabled);
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData("ExmentConfirm")]
    [InlineData("Yes")]
    public void 読めないしかたは警告してOff(string text)
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = text }, useExment: true, out var warnings);
        Assert.False(p.Enabled);
        Assert.Single(warnings);
    }

    [Fact]
    public void スタンドアロンではOff()
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = "Totp" }, useExment: false, out var warnings);
        Assert.False(p.Enabled);
        Assert.Contains("Exment 連携", Assert.Single(warnings));
    }

    [Theory]
    [InlineData(60, 60, 0)]
    [InlineData(15, 15, 0)]
    [InlineData(600, 600, 0)]
    [InlineData(14, 60, 1)]
    [InlineData(0, 60, 1)]
    [InlineData(601, 60, 1)]
    public void 秒数は範囲の中だけ(int given, int used, int warningCount)
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = "Totp", LogonVerificationSeconds = given }, true, out var warnings);
        Assert.Equal(used, p.Seconds);
        Assert.Equal(warningCount, warnings.Count);
    }

    [Theory]
    [InlineData("Disconnect", LogonVerificationFailAction.Disconnect, 0)]
    [InlineData("", LogonVerificationFailAction.Disconnect, 0)]
    [InlineData("logoffandblock", LogonVerificationFailAction.LogoffAndBlock, 0)]
    [InlineData("Logoff", LogonVerificationFailAction.Disconnect, 1)]
    public void 通らなかったときのことを読む(string text, LogonVerificationFailAction action, int warningCount)
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = "Totp", LogonVerificationFailAction = text }, true, out var warnings);
        Assert.Equal(action, p.FailAction);
        Assert.Equal(warningCount, warnings.Count);
    }

    [Fact]
    public void 除外の名前を読む()
    {
        var p = LogonVerificationPolicy.FromOptions(new ZrgOptions { LogonVerification = "Totp", LogonVerificationExemptUsers = @"CONTOSO\admin; ZRG-Exempt" }, true, out _);
        Assert.Equal([@"CONTOSO\admin", "ZRG-Exempt"], p.ExemptNames);
    }

    [Fact]
    public async Task Offなら何もしない()
    {
        _sessions.Existing.Add(new RemoteSessionInfo(5, @"CONTOSO\taro", "203.0.113.5", T0));
        var v = Verifier(LogonVerificationPolicy.Off);
        Assert.False(v.Enabled);
        Assert.Equal(0, v.LoadExisting());
        v.OnEvents([Ev("SessionLogon", 3), Ev("SessionReconnect", 4), Ev("SessionLogoff", 3)]);
        _clock.Advance(TimeSpan.FromHours(1));
        v.Tick();
        var answer = await v.HandleAsync(3, new LogonVerifyRequestInfo("code", Code), default);

        Assert.Equal(LogonVerifyStatus.NotPending, answer.Status);
        Assert.Empty(_ui.Opened);
        Assert.Empty(_totp.Calls);
        Assert.Empty(_blocker.Disconnected);
        Assert.Empty(_blocker.LoggedOff);
        Assert.Empty(_blocker.Blocked);
        Assert.Empty(_sessions.Messages);
        Assert.Empty(_records);
        Assert.Empty(_log);
    }

    // ---- 始める ----

    [Fact]
    public void ログオンと再接続で窓を出す_コンソールは求めない()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3), Ev("SessionReconnect", 4, "10.0.0.8"), Ev("SessionLogon", 1, "LOCAL"), Ev("LogonSuccess_RDP", 0)]);
        Assert.Equal([3, 4], _ui.Opened);
        Assert.Equal([3, 4], v.PendingSessions.Order());
    }

    [Fact]
    public void 起動のときにいまのセッションにも求める()
    {
        _sessions.Existing.Add(new RemoteSessionInfo(5, @"CONTOSO\taro", "203.0.113.5", T0.AddHours(-1)));
        var v = Verifier(Totp());
        Assert.Equal(1, v.LoadExisting());
        Assert.Equal([5], _ui.Opened);
    }

    [Fact]
    public async Task 正しいコードで通る()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        var status = await _ui.Status(3);
        Assert.Equal(LogonVerifyStatus.Pending, status.Status);
        Assert.Equal(60, status.SecondsLeft);
        Assert.Equal(5, status.AttemptsLeft);

        var a = await _ui.Code(3, Code);
        Assert.Equal(LogonVerifyStatus.Passed, a.Status);
        Assert.Equal((@"CONTOSO\taro", Code, 3, "203.0.113.5"), Assert.Single(_totp.Calls));
        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.Verified, LogonVerificationEvents.ReasonTotp), (r.EventType, r.Reason));
        Assert.Equal([3], _ui.Closed);
        Assert.Empty(v.PendingSessions);

        // 通ったあとは時間が来ても何もしない
        _clock.Advance(TimeSpan.FromMinutes(5));
        v.Tick();
        Assert.Empty(_blocker.Disconnected);
        Assert.Single(_records);
        // 窓が聞きなおしたら、通った答え
        Assert.Equal(LogonVerifyStatus.Passed, (await _ui.Status(3)).Status);
    }

    [Fact]
    public async Task コードは記録とログに出さない()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        _totp.Default = TotpCheckResult.Invalid;
        await _ui.Code(3, "987654");
        _totp.Default = TotpCheckResult.Ok;
        await _ui.Code(3, "135790");

        Assert.DoesNotContain(_log, l => l.Contains("987654") || l.Contains("135790"));
        Assert.DoesNotContain(_records, r => r.EventLine.Contains("987654") || r.EventLine.Contains("135790"));
        var payload = JsonSerializer.Serialize(LogonVerificationSender.BuildPayload(_records, "PC-01"));
        Assert.DoesNotContain("987654", payload);
        Assert.DoesNotContain("135790", payload);
        Assert.DoesNotContain("\"code\"", payload);
    }

    // ---- 時間切れ（Detect・Block の切断・ログオフ＋IP を閉じる） ----

    [Fact]
    public void 時間切れ_Detectは知らせるだけ()
    {
        var v = Verifier(Totp(), ProtectionMode.Detect);
        v.OnEvents([Ev("SessionLogon", 3)]);
        _clock.Advance(TimeSpan.FromSeconds(59));
        v.Tick();
        Assert.Empty(_records);
        _clock.Advance(TimeSpan.FromSeconds(1));
        v.Tick();

        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.Failed, LogonVerificationEvents.ReasonTimeout), (r.EventType, r.Reason));
        Assert.Equal("知らせただけ（Detect）", r.ActionText);
        Assert.Empty(_blocker.Disconnected);
        Assert.Empty(_blocker.LoggedOff);
        Assert.Empty(_blocker.Blocked);
        Assert.Single(_sessions.Messages);
        // 1 回だけ
        v.Tick();
        Assert.Single(_records);
    }

    [Fact]
    public void 時間切れ_Blockは既定で切断()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();

        Assert.Equal([3], _blocker.Disconnected);
        Assert.Empty(_blocker.LoggedOff);
        Assert.Empty(_blocker.Blocked);
        var r = Assert.Single(_records);
        Assert.True(r.SessionDisconnected);
        Assert.Equal("セッションを切った（ログオフはしない）", r.ActionText);
    }

    [Fact]
    public void 時間切れ_LogoffAndBlockはログオフしてIPを閉じる()
    {
        var v = Verifier(Totp(action: LogonVerificationFailAction.LogoffAndBlock));
        v.OnEvents([Ev("SessionLogon", 3)]);
        _clock.Advance(TimeSpan.FromSeconds(61));
        v.Tick();

        Assert.Equal([3], _blocker.LoggedOff);
        Assert.Equal(["203.0.113.5"], _blocker.Blocked);
        Assert.Empty(_blocker.Disconnected);
        var r = Assert.Single(_records);
        Assert.True(r.SessionLoggedOff && r.AddressBlocked);
        Assert.Equal("ログオフした・Firewall で閉じた", r.ActionText);
    }

    [Fact]
    public void ゲートウェイから来た接続はIPを閉じない()
    {
        var v = Verifier(Totp(action: LogonVerificationFailAction.LogoffAndBlock), gateway: GatewayList.Parse("10.0.0.1", out _));
        v.OnEvents([Ev("SessionLogon", 3, "10.0.0.1")]);
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();

        Assert.Equal([3], _blocker.LoggedOff);
        Assert.Empty(_blocker.Blocked);
        Assert.Contains("ゲートウェイ経由", Assert.Single(_records).ActionText);
    }

    [Fact]
    public void 窓を出せなくても時間で通らなかったものになる()
    {
        _ui.Result = false;
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        Assert.Contains(_log, l => l.StartsWith("LogonVerificationStarted") && l.Contains("window=failed"));
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();
        Assert.Equal([3], _blocker.Disconnected);
    }

    [Fact]
    public void 切断しても待ち続け_時間で通らなかったものになる()
    {
        var v = Verifier(Totp(action: LogonVerificationFailAction.LogoffAndBlock));
        v.OnEvents([Ev("SessionLogon", 3), Ev("SessionDisconnect", 3, "", secondsAfter: 5)]);
        Assert.Equal([3], v.PendingSessions);
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();
        Assert.Equal([3], _blocker.LoggedOff);
    }

    [Fact]
    public void 確かめる前にログオフしたら記録だけ()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3), Ev("SessionLogoff", 3, "", secondsAfter: 10)]);
        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.Failed, LogonVerificationEvents.ReasonSessionEnded), (r.EventType, r.Reason));
        Assert.Empty(_blocker.Disconnected);
        Assert.Empty(v.PendingSessions);
    }

    [Fact]
    public void コンソールにつなぎ直したらやめる()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3), Ev("SessionReconnect", 3, "LOCAL", secondsAfter: 10)]);
        Assert.Empty(v.PendingSessions);
        _clock.Advance(TimeSpan.FromMinutes(2));
        v.Tick();
        Assert.Empty(_records);
        Assert.Empty(_blocker.Disconnected);
    }

    // ---- 試せる回数・形 ----

    [Fact]
    public async Task 五回違えたら通らない()
    {
        _totp.Default = TotpCheckResult.Invalid;
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        for (var i = 1; i <= 4; i++)
        {
            var a = await _ui.Code(3, Code);
            Assert.Equal(LogonVerifyStatus.Wrong, a.Status);
            Assert.Equal(5 - i, a.AttemptsLeft);
        }
        Assert.Empty(_blocker.Disconnected);
        var last = await _ui.Code(3, Code);
        Assert.Equal(LogonVerifyStatus.Failed, last.Status);
        Assert.Equal([3], _blocker.Disconnected); // 時間を待たずに
        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.ReasonTooManyAttempts, 5), (r.Reason, r.Attempts));
        // もう試せない
        Assert.Equal(LogonVerifyStatus.Failed, (await _ui.Code(3, Code)).Status);
        Assert.Equal(5, _totp.Calls.Count);
    }

    [Fact]
    public async Task 形の違うものはExmentに送らず1回と数える()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        foreach (var bad in new[] { "12345", "abcdef", "1234567", "１２３４５６" })
            Assert.Equal(LogonVerifyStatus.Wrong, (await _ui.Code(3, bad)).Status);
        Assert.Empty(_totp.Calls);
        Assert.Equal(LogonVerifyStatus.Failed, (await _ui.Code(3, "")).Status);
        Assert.Equal(LogonVerificationEvents.ReasonTooManyAttempts, Assert.Single(_records).Reason);
    }

    [Theory]
    [InlineData(TotpCheckResult.Locked, LogonVerificationEvents.ReasonLocked)]
    [InlineData(TotpCheckResult.NotEnrolled, LogonVerificationEvents.ReasonNotEnrolled)]
    [InlineData(TotpCheckResult.Ambiguous, LogonVerificationEvents.ReasonAmbiguous)]
    public async Task 止められている_登録がない_決められないはすぐ通らない(TotpCheckResult result, string reason)
    {
        _totp.Default = result;
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        Assert.Equal(LogonVerifyStatus.Failed, (await _ui.Code(3, Code)).Status);
        Assert.Equal(reason, Assert.Single(_records).Reason);
        Assert.Equal([3], _blocker.Disconnected);
    }

    [Fact]
    public async Task 確かめている途中の2つめはbusy()
    {
        _totp.Hold = new TaskCompletionSource<TotpCheckResult>();
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        var first = _ui.Code(3, Code);
        Assert.Equal(LogonVerifyStatus.Busy, (await _ui.Code(3, "654321")).Status);
        _totp.Hold.SetResult(TotpCheckResult.Ok);
        Assert.Equal(LogonVerifyStatus.Passed, (await first).Status);
        Assert.Single(_totp.Calls);
    }

    [Fact]
    public async Task 確かめている途中に時間が来ても答えを少し待つ()
    {
        _totp.Hold = new TaskCompletionSource<TotpCheckResult>();
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        var pending = _ui.Code(3, Code);
        _clock.Advance(TimeSpan.FromSeconds(65));
        v.Tick();
        Assert.Empty(_records);
        _totp.Hold.SetResult(TotpCheckResult.Ok);
        Assert.Equal(LogonVerifyStatus.Passed, (await pending).Status);
        Assert.Equal(LogonVerificationEvents.Verified, Assert.Single(_records).EventType);
    }

    [Fact]
    public void 確かめている途中でも長すぎれば通らない()
    {
        _totp.Hold = new TaskCompletionSource<TotpCheckResult>();
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        _ = _ui.Code(3, Code);
        _clock.Advance(TimeSpan.FromSeconds(60) + LogonVerifier.BusyGrace);
        v.Tick();
        Assert.Equal(LogonVerificationEvents.ReasonTimeout, Assert.Single(_records).Reason);
        Assert.Equal([3], _blocker.Disconnected);
    }

    // ---- つなぎ直し ----

    [Fact]
    public async Task 再接続で時間は数えなおすが_違えた回数は続ける()
    {
        _totp.Default = TotpCheckResult.Invalid;
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        await _ui.Code(3, Code);
        await _ui.Code(3, Code);
        _clock.Advance(TimeSpan.FromSeconds(50));
        v.OnEvents([Ev("SessionReconnect", 3, secondsAfter: 50)]);
        var s = await _ui.Status(3);
        Assert.Equal((60, 3), (s.SecondsLeft, s.AttemptsLeft));
        _clock.Advance(TimeSpan.FromSeconds(30));
        v.Tick();
        Assert.Empty(_records);
    }

    [Fact]
    public async Task 通ったあとの再接続でも求める()
    {
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        await _ui.Code(3, Code);
        v.OnEvents([Ev("SessionReconnect", 3, secondsAfter: 600)]);
        Assert.Equal([3, 3], _ui.Opened);
        Assert.Equal(LogonVerifyStatus.Pending, (await _ui.Status(3)).Status);
    }

    // ---- 除外・whitelist（決めたこと 7） ----

    [Fact]
    public void 除外の利用者には求めない()
    {
        _sessions.Groups[4] = ["ZRG-Exempt"];
        var v = Verifier(Totp(exempt: [@"CONTOSO\admin", "ZRG-Exempt"]));
        v.OnEvents([Ev("SessionLogon", 3, user: @"CONTOSO\admin"), Ev("SessionLogon", 4, user: @"CONTOSO\ops")]);
        Assert.Empty(_ui.Opened);
        Assert.All(_records, r => Assert.Equal((LogonVerificationEvents.Skipped, LogonVerificationEvents.ReasonExemptUser), (r.EventType, r.Reason)));
        Assert.Equal(2, _records.Count);
        _clock.Advance(TimeSpan.FromMinutes(5));
        v.Tick();
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public void whitelistのIPからの接続にも求める()
    {
        var v = Verifier(Totp(), whitelisted: a => a == "192.168.1.20");
        v.OnEvents([Ev("SessionLogon", 3, "192.168.1.20")]);
        Assert.Equal([3], _ui.Opened);
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();
        Assert.Equal([3], _blocker.Disconnected);
    }

    // ---- Exment に届かないとき（決めたこと 6） ----

    [Fact]
    public async Task 届かない_Detectは通して記録()
    {
        _totp.Default = TotpCheckResult.Unavailable;
        var v = Verifier(Totp(), ProtectionMode.Detect);
        v.OnEvents([Ev("SessionLogon", 3)]);
        Assert.Equal(LogonVerifyStatus.Passed, (await _ui.Code(3, Code)).Status);
        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.Skipped, LogonVerificationEvents.ReasonExmentUnavailable), (r.EventType, r.Reason));
        _clock.Advance(TimeSpan.FromMinutes(2));
        v.Tick();
        Assert.Single(_records);
    }

    [Fact]
    public async Task 届かない_Blockは止める()
    {
        _totp.Default = TotpCheckResult.Unavailable;
        var v = Verifier(Totp(action: LogonVerificationFailAction.LogoffAndBlock));
        v.OnEvents([Ev("SessionLogon", 3)]);
        var a = await _ui.Code(3, Code);
        Assert.Equal(LogonVerifyStatus.Unavailable, a.Status);
        Assert.Equal(5, a.AttemptsLeft); // 届かないのは違えた数に入れない
        Assert.Empty(_records);
        _clock.Advance(TimeSpan.FromSeconds(60));
        v.Tick();
        var r = Assert.Single(_records);
        Assert.Equal((LogonVerificationEvents.Failed, LogonVerificationEvents.ReasonExmentUnavailable), (r.EventType, r.Reason));
        Assert.Equal([3], _blocker.LoggedOff);
        Assert.Empty(_blocker.Blocked); // 届かないのはその人を疑う理由にならないので IP は閉じない
    }

    [Fact]
    public async Task 届かない_Blockでもいちど届けば通る()
    {
        _totp.Results.Enqueue(TotpCheckResult.Unavailable);
        _totp.Results.Enqueue(TotpCheckResult.Ok);
        var v = Verifier(Totp());
        v.OnEvents([Ev("SessionLogon", 3)]);
        Assert.Equal(LogonVerifyStatus.Unavailable, (await _ui.Code(3, Code)).Status);
        Assert.Equal(LogonVerifyStatus.Passed, (await _ui.Code(3, "654321")).Status);
        Assert.Equal(LogonVerificationEvents.Verified, Assert.Single(_records).EventType);
    }

    [Fact]
    public async Task 届かない_BlockでもwhitelistのIPは通す()
    {
        _totp.Default = TotpCheckResult.Unavailable;
        var v = Verifier(Totp(), whitelisted: a => a == "192.168.1.20");
        v.OnEvents([Ev("SessionLogon", 3, "192.168.1.20")]);
        Assert.Equal(LogonVerifyStatus.Passed, (await _ui.Code(3, Code)).Status);
        Assert.Equal(LogonVerificationEvents.ReasonExmentUnavailable, Assert.Single(_records).Reason);
        Assert.Empty(_blocker.Disconnected);
    }

    [Fact]
    public async Task 届かない_ゲートウェイのIPはwhitelistにあっても通さない()
    {
        _totp.Default = TotpCheckResult.Unavailable;
        var v = Verifier(Totp(), whitelisted: _ => true, gateway: GatewayList.Parse("10.0.0.1", out _));
        v.OnEvents([Ev("SessionLogon", 3, "10.0.0.1")]);
        Assert.Equal(LogonVerifyStatus.Unavailable, (await _ui.Code(3, Code)).Status);
    }

    [Fact]
    public async Task Exmentが例外を投げたら届かないとする()
    {
        var v = new LogonVerifier(Totp(), ProtectionMode.Block, () => _clock.Now, _ui, new ThrowingTotp(), _blocker, _blocker, _sessions,
            _records.Add, _log.Add, NullLogger.Instance);
        v.OnEvents([Ev("SessionLogon", 3)]);
        Assert.Equal(LogonVerifyStatus.Unavailable, (await _ui.Code(3, Code)).Status);
    }

    private sealed class ThrowingTotp : ITotpVerifier
    {
        public Task<TotpCheckResult> CheckAsync(string userName, string code, int sessionId, string sourceAddress, CancellationToken ct) =>
            throw new HttpRequestException("down");
    }

    // ---- Exment に聞く部分（zrg/verify） ----

    private sealed class VerifyHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<(HttpRequestMessage Request, string Body)> Requests { get; } = [];
        public bool Throw { get; init; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (Throw) throw new HttpRequestException("down");
            Requests.Add((request, await request.Content!.ReadAsStringAsync(ct)));
            return new HttpResponseMessage(status) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };
        }
    }

    private sealed class FakeHttpFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static ExmentTotpVerifier Exment(HttpMessageHandler handler) =>
        new(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://exment.example/admin/api/plugins/exment_zrg", ExmentApiToken = "test-key" },
            NullLogger.Instance, "PC-01");

    [Theory]
    [InlineData("{\"result\":\"ok\"}", TotpCheckResult.Ok)]
    [InlineData("{\"result\":\"invalid\"}", TotpCheckResult.Invalid)]
    [InlineData("{\"result\":\"locked\"}", TotpCheckResult.Locked)]
    [InlineData("{\"result\":\"not_enrolled\"}", TotpCheckResult.NotEnrolled)]
    [InlineData("{\"result\":\"ambiguous\"}", TotpCheckResult.Ambiguous)]
    [InlineData("{\"result\":\"something\"}", TotpCheckResult.Unavailable)]
    [InlineData("{}", TotpCheckResult.Unavailable)]
    [InlineData("not json", TotpCheckResult.Unavailable)]
    public async Task Exmentの答えを読む(string body, TotpCheckResult expected)
    {
        var handler = new VerifyHandler(HttpStatusCode.OK, body);
        Assert.Equal(expected, await Exment(handler).CheckAsync(@"CONTOSO\taro", Code, 3, "203.0.113.5", default));
    }

    [Fact]
    public async Task Exmentに送るもの()
    {
        var handler = new VerifyHandler(HttpStatusCode.OK, "{\"result\":\"ok\"}");
        await Exment(handler).CheckAsync(@"CONTOSO\taro", Code, 3, "203.0.113.5", default);
        var (req, body) = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, req.Method);
        Assert.Equal("https://exment.example/admin/api/plugins/exment_zrg/zrg/verify", req.RequestUri!.ToString());
        Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
        var json = JsonDocument.Parse(body).RootElement;
        Assert.Equal("PC-01", json.GetProperty("machine_name").GetString());
        Assert.Equal(@"CONTOSO\taro", json.GetProperty("user_name").GetString());
        Assert.Equal(Code, json.GetProperty("code").GetString());
        Assert.Equal(3, json.GetProperty("session_id").GetInt32());
        Assert.Equal("203.0.113.5", json.GetProperty("source_address").GetString());
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task 二百でなければ届かないとする(HttpStatusCode status)
    {
        var handler = new VerifyHandler(status, "{\"result\":\"ok\"}");
        Assert.Equal(TotpCheckResult.Unavailable, await Exment(handler).CheckAsync(@"CONTOSO\taro", Code, 3, "203.0.113.5", default));
    }

    [Fact]
    public async Task つながらなければ届かないとする()
    {
        var handler = new VerifyHandler(HttpStatusCode.OK, "") { Throw = true };
        Assert.Equal(TotpCheckResult.Unavailable, await Exment(handler).CheckAsync(@"CONTOSO\taro", Code, 3, "203.0.113.5", default));
    }

    [Fact]
    public async Task ExmentのURLがなければ届かないとする()
    {
        var handler = new VerifyHandler(HttpStatusCode.OK, "{\"result\":\"ok\"}");
        var v = new ExmentTotpVerifier(new FakeHttpFactory(handler), new ZrgOptions(), NullLogger.Instance);
        Assert.Equal(TotpCheckResult.Unavailable, await v.CheckAsync(@"CONTOSO\taro", Code, 3, "203.0.113.5", default));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void Exmentに送る記録の形()
    {
        var r = new LogonVerificationRecord(T0, LogonVerificationEvents.Failed, LogonVerificationEvents.ReasonTimeout, 3, @"CONTOSO\taro", "203.0.113.5",
            T0.AddSeconds(-60), 2, ProtectionMode.Block, LogonVerificationFailAction.LogoffAndBlock, SessionLoggedOff: true, AddressBlocked: true);
        var json = JsonDocument.Parse(JsonSerializer.Serialize(LogonVerificationSender.BuildPayload([r], "PC-01"))).RootElement[0];
        Assert.Equal("LogonVerificationFailed", json.GetProperty("event_type").GetString());
        Assert.Equal("Timeout", json.GetProperty("reason").GetString());
        Assert.Equal("LogoffAndBlock", json.GetProperty("fail_action").GetString());
        Assert.Equal("ログオフした・Firewall で閉じた", json.GetProperty("action").GetString());
        Assert.Equal(2, json.GetProperty("attempts").GetInt32());
        Assert.Equal("PC-01", json.GetProperty("machine_name").GetString());
        Assert.Contains("LogonVerificationFailed\treason=Timeout\tsession=3", r.EventLine);
    }

    // ---- 除外の照合（Z-08 と同じもの） ----

    [Fact]
    public void 除外の照合は時間の制限と同じ書き方()
    {
        _sessions.Groups[7] = ["ZRG-Exempt"];
        Assert.True(ExemptUsers.Matches([@"CONTOSO\admin"], 1, @"contoso\ADMIN", _sessions, NullLogger.Instance, "x"));
        Assert.True(ExemptUsers.Matches(["admin"], 1, @"OTHER\admin", _sessions, NullLogger.Instance, "x"));
        Assert.False(ExemptUsers.Matches([@"CONTOSO\admin"], 1, @"OTHER\admin", _sessions, NullLogger.Instance, "x"));
        Assert.True(ExemptUsers.Matches(["ZRG-Exempt"], 7, @"CONTOSO\ops", _sessions, NullLogger.Instance, "x"));
        Assert.False(ExemptUsers.Matches([], 7, @"CONTOSO\ops", _sessions, NullLogger.Instance, "x"));
    }
}
