using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ZRGAgent;

/// <summary>ログオンの直後の確かめのしかた（Z-12 の (b)。appsettings の <c>LogonVerification</c>）。</summary>
public enum LogonVerificationMethod
{
    /// <summary>しない（既定。今のまま）。</summary>
    Off,

    /// <summary>認証アプリの 6 桁（TOTP。RFC 6238）を聞き、Exment で確かめる（秘密は Exment にある。決めたこと 9）。</summary>
    Totp,
}

/// <summary>通らなかったときに Block ですること（appsettings の <c>LogonVerificationFailAction</c>。決めたこと 8）。</summary>
public enum LogonVerificationFailAction
{
    /// <summary>切断（既定。今の Block と同じ WTSDisconnectSession。動いているものは残る）。</summary>
    Disconnect,

    /// <summary>ログオフ（WTSLogoffSession）し、接続元の IP を閉じる（Z-05 と同じ <c>ZRG-RDP-Block-&lt;IP&gt;</c>）。</summary>
    LogoffAndBlock,
}

/// <summary>ログオンの確かめの設定（Z-12。appsettings の <c>LogonVerification</c>・<c>LogonVerificationSeconds</c>・<c>LogonVerificationExemptUsers</c>・<c>LogonVerificationFailAction</c>）。</summary>
public sealed record LogonVerificationPolicy(
    LogonVerificationMethod Method,
    int Seconds,
    IReadOnlyList<string> ExemptNames,
    LogonVerificationFailAction FailAction)
{
    public const int DefaultSeconds = 60;
    public const int MinSeconds = 15;
    public const int MaxSeconds = 600;

    /// <summary>1 回の接続で試せる回数（設計 5.2 の 6）。これだけ違えば、その接続は通らなかったものとする。</summary>
    public const int MaxAttempts = 5;

    public static readonly LogonVerificationPolicy Off = new(LogonVerificationMethod.Off, DefaultSeconds, [], LogonVerificationFailAction.Disconnect);

    public bool Enabled => Method != LogonVerificationMethod.Off;

    /// <summary>
    /// 設定から作る。読めないものは <paramref name="warnings"/> に入れ、安全な側で動く: しかたが読めなければ Off（勝手に切らない。Mode と同じ）、
    /// 秒数が範囲の外なら 60、通らなかったときのことが読めなければ Disconnect（今の Block と同じ）。
    /// Exment 連携でない（<paramref name="useExment"/> が false）なら、TOTP の秘密がないので Off（警告）。
    /// </summary>
    public static LogonVerificationPolicy FromOptions(ZrgOptions o, bool useExment, out List<string> warnings)
    {
        warnings = [];
        var text = o.LogonVerification?.Trim() ?? "";
        LogonVerificationMethod method;
        if (text.Length == 0 || text.Equals("Off", StringComparison.OrdinalIgnoreCase)) method = LogonVerificationMethod.Off;
        else if (text.Equals("Totp", StringComparison.OrdinalIgnoreCase)) method = LogonVerificationMethod.Totp;
        else
        {
            warnings.Add(text.Equals("ExmentConfirm", StringComparison.OrdinalIgnoreCase)
                ? "LogonVerification の ExmentConfirm（Exment の画面で押す形）はまだありません。ログオンの確認はしません（Off）"
                : $"LogonVerification の値「{text}」が読めません（Off か Totp）。ログオンの確認はしません（Off）");
            method = LogonVerificationMethod.Off;
        }
        if (method == LogonVerificationMethod.Off) return Off;

        if (!useExment)
        {
            warnings.Add("LogonVerification は Exment 連携のときだけ効きます（TOTP の秘密は Exment にあり、この PC には保存しません）。ログオンの確認はしません（Off）");
            return Off;
        }

        var seconds = o.LogonVerificationSeconds;
        if (seconds is < MinSeconds or > MaxSeconds)
        {
            warnings.Add($"LogonVerificationSeconds の値 {seconds} は範囲（{MinSeconds}〜{MaxSeconds}）の外です。{DefaultSeconds} 秒で動作します");
            seconds = DefaultSeconds;
        }

        var actionText = o.LogonVerificationFailAction?.Trim() ?? "";
        LogonVerificationFailAction action;
        if (actionText.Length == 0 || actionText.Equals("Disconnect", StringComparison.OrdinalIgnoreCase)) action = LogonVerificationFailAction.Disconnect;
        else if (actionText.Equals("LogoffAndBlock", StringComparison.OrdinalIgnoreCase)) action = LogonVerificationFailAction.LogoffAndBlock;
        else
        {
            warnings.Add($"LogonVerificationFailAction の値「{actionText}」が読めません（Disconnect か LogoffAndBlock）。Disconnect で動作します");
            action = LogonVerificationFailAction.Disconnect;
        }
        return new LogonVerificationPolicy(method, seconds, TimeLimitPolicy.SplitNames(o.LogonVerificationExemptUsers), action);
    }

    /// <summary>起動のときのログの文。</summary>
    public string Describe(ProtectionMode mode) =>
        !Enabled
            ? "しない（Off）"
            : $"{Method}（Exment で確認）、待つのは {Seconds} 秒、試せるのは {MaxAttempts} 回、除外 {ExemptNames.Count} 件、" +
              (mode == ProtectionMode.Block
                  ? (FailAction == LogonVerificationFailAction.LogoffAndBlock ? "通らなければログオフし IP を閉じる（Block）" : "通らなければ切る（Block）")
                  : "通らなければ通知のみ（Detect）");
}

/// <summary>記録の種類（events と Exment の <c>event_type</c>）と理由。</summary>
public static class LogonVerificationEvents
{
    /// <summary>通った。</summary>
    public const string Verified = "LogonVerified";
    /// <summary>通らなかった。</summary>
    public const string Failed = "LogonVerificationFailed";
    /// <summary>確かめずに通した（除外の利用者、Exment に届かず決まりで通した）。</summary>
    public const string Skipped = "LogonVerificationSkipped";

    public const string ReasonTotp = "Totp";
    public const string ReasonTimeout = "Timeout";
    public const string ReasonTooManyAttempts = "TooManyAttempts";
    public const string ReasonLocked = "Locked";
    public const string ReasonNotEnrolled = "NotEnrolled";
    public const string ReasonAmbiguous = "AccountAmbiguous";
    public const string ReasonExmentUnavailable = "ExmentUnavailable";
    public const string ReasonExemptUser = "ExemptUser";
    public const string ReasonSessionEnded = "SessionEnded";
}

/// <summary>確かめの 1 件の結果と、したこと（events と Exment に出す）。</summary>
public sealed record LogonVerificationRecord(
    DateTime Time,
    string EventType,
    string Reason,
    int SessionId,
    string UserName,
    string SourceAddress,
    DateTime StartedAt,
    int Attempts,
    ProtectionMode Mode,
    LogonVerificationFailAction FailAction,
    bool SessionDisconnected = false,
    bool SessionLoggedOff = false,
    bool AddressBlocked = false,
    bool ViaGateway = false)
{
    public string ActionText => EventType switch
    {
        LogonVerificationEvents.Verified => "通した",
        LogonVerificationEvents.Skipped => Reason == LogonVerificationEvents.ReasonExemptUser ? "確認せずに通した（除外の利用者）" : "確認せずに通した（Exment に届かない）",
        _ when Reason == LogonVerificationEvents.ReasonSessionEnded => "なし（確認する前にログオフした）",
        _ when Mode == ProtectionMode.Detect => "知らせただけ（Detect）",
        _ when FailAction == LogonVerificationFailAction.LogoffAndBlock => string.Join("・",
            SessionLoggedOff ? "ログオフした" : "ログオフできなかった",
            ViaGateway ? "ゲートウェイ経由なので IP は閉じない"
                : Reason == LogonVerificationEvents.ReasonExmentUnavailable ? "Exment に届かないためなので IP は閉じない"
                : AddressBlocked ? "Firewall で閉じた" : "Firewall で閉じられなかった"),
        _ => SessionDisconnected ? "セッションを切った（ログオフはしない）" : "セッションを切れなかった",
    };

    /// <summary>events_*.log の 1 行（コードは書かない）。</summary>
    public string EventLine =>
        $"{EventType}\treason={Reason}\tsession={SessionId}\tuser={UserName}\tfrom={SourceAddress}" +
        $"\tstarted={StartedAt:yyyy-MM-dd HH:mm:ss}\tattempts={Attempts}\tmode={Mode}\taction={ActionText}";
}

/// <summary>Exment での確かめの結果。</summary>
public enum TotpCheckResult
{
    /// <summary>合った。</summary>
    Ok,
    /// <summary>違った（時刻のずれの幅の外・使ったことのあるコードも）。</summary>
    Invalid,
    /// <summary>その人は試しすぎで止められている（Exment の側の回数の制限）。</summary>
    Locked,
    /// <summary>その Windows のアカウントの人が、TOTP を登録していない（Exment のユーザーの項目に Windows のアカウントがない人も）。</summary>
    NotEnrolled,
    /// <summary>その Windows のアカウントに合う Exment のユーザーが 2 人以上いる（どれの秘密か決められない）。</summary>
    Ambiguous,
    /// <summary>Exment に届かない・答えが読めない。</summary>
    Unavailable,
}

/// <summary>Exment に 6 桁を確かめてもらう部分。テストでは差しかえる。</summary>
public interface ITotpVerifier
{
    Task<TotpCheckResult> CheckAsync(string userName, string code, int sessionId, string sourceAddress, CancellationToken ct);
}

/// <summary>そのセッションに確かめの窓を出す部分（ZRGMonitor を確かめの形で起動し、パイプを開く）。テストでは差しかえる。</summary>
public interface ILogonVerificationUi
{
    /// <summary>窓を出す（パイプを開いてから ZRGMonitor を起動）。出せなければ false（そのときも、時間が来れば通らなかったものとする）。</summary>
    bool Open(int sessionId, Func<LogonVerifyRequestInfo, CancellationToken, Task<LogonVerifyAnswer>> handler);

    /// <summary>窓を閉じる（窓が答えを見せられるよう、少し待ってから）。</summary>
    void Close(int sessionId);
}

/// <summary>ZRGMonitor が聞いたこと（パイプの形 <c>LogonVerifyRequest</c> の外向きの写し）。</summary>
public sealed record LogonVerifyRequestInfo(string Type, string? Code);

/// <summary>サービスの答え（パイプの形 <c>LogonVerifyResponse</c> の外向きの写し）。</summary>
public sealed record LogonVerifyAnswer(string Status, int SecondsLeft, int AttemptsLeft, string Message);

/// <summary>ログオフ（WTSLogoffSession）。テストでは差しかえる。</summary>
public interface ISessionLogoff
{
    bool LogoffSession(int sessionId);
}

/// <summary>
/// ログオンの直後の確かめ（Z-12 の (b)。2 段目。設計 設計メモ の 5.2）。
/// RDP のログオン・再接続（LocalSessionManager の 21・25。接続元が IP のもの。コンソールは求めない）のたびに、そのセッションに窓を出して
/// 認証アプリの 6 桁を聞き、Exment で確かめる。判定はサービス（ここ）だけがする: 決めた秒数のうちに「通った」がなければ通らなかったものとする
/// （ZRGMonitor を殺しても通らない）。whitelist の IP からの接続にも求める（決めたこと 7）。除外の利用者には求めない。
/// 通らなかったら Detect は知らせるだけ、Block は切る（既定）か、ログオフして IP を閉じる（<see cref="LogonVerificationFailAction.LogoffAndBlock"/>。決めたこと 8）。
/// Exment に届かないとき（決めたこと 6）: Detect は通して記録、Block は止める。ただし whitelist の IP からの接続は通す（除外の利用者ははじめから求めない）。
/// <paramref name="policy"/> が Off（既定）なら何もしない（今と同じ）。
/// </summary>
public sealed class LogonVerifier(
    LogonVerificationPolicy policy,
    ProtectionMode mode,
    Func<DateTime> clock,
    ILogonVerificationUi ui,
    ITotpVerifier totp,
    IConnectionBlocker blocker,
    ISessionLogoff logoff,
    ISessionControl sessions,
    Action<LogonVerificationRecord>? onRecord,
    Action<string>? eventLog,
    ILogger logger,
    Func<string, bool>? isWhitelisted = null,
    GatewayList? gateway = null)
{
    public const string MessageTitle = "ZRG: ログオンの確認";

    /// <summary>確かめの途中で時間が来ても、Exment の答えをこの分だけ待つ（そのあとは通らなかったものとする）。</summary>
    public static readonly TimeSpan BusyGrace = TimeSpan.FromSeconds(30);

    private sealed class Pending
    {
        public required int SessionId { get; init; }
        public required string UserName { get; init; }
        public required string SourceAddress { get; init; }
        public required DateTime StartedAt { get; set; }
        public required DateTime Deadline { get; set; }
        public int Attempts { get; set; }
        public bool Busy { get; set; }
        public bool LastUnavailable { get; set; }
    }

    private readonly object _lock = new();
    private readonly Dictionary<int, Pending> _pending = [];
    /// <summary>終わったセッションの答え（窓が聞きなおしたとき用。新しく始めるか、ログオフで忘れる）。</summary>
    private readonly Dictionary<int, LogonVerifyAnswer> _done = [];

    public bool Enabled => policy.Enabled;

    /// <summary>確かめを待っているセッション（テスト・ログ用）。</summary>
    public IReadOnlyCollection<int> PendingSessions
    {
        get { lock (_lock) return [.. _pending.Keys]; }
    }

    /// <summary>サービスの起動のときに、いまつながっている RDP のセッションにも求める（前に通ったかは分からないので、安全な側）。</summary>
    public int LoadExisting()
    {
        if (!Enabled) return 0;
        var count = 0;
        foreach (var s in sessions.EnumerateRemoteSessions())
        {
            if (s.SessionId <= 0) continue;
            Start(s.SessionId, s.UserName, s.SourceAddress);
            count++;
        }
        return count;
    }

    /// <summary>RDP の出来事を、起きた順に見る。21・25（接続元が IP）で始め（始めなおし）、23 で忘れる。切断（24）では続ける（時間が来れば通らなかったもの）。</summary>
    public void OnEvents(IEnumerable<RdpSessionEvent> events)
    {
        if (!Enabled) return;
        foreach (var ev in events.OrderBy(e => e.Timestamp))
        {
            if (ev.SessionId <= 0) continue;
            switch (ev.EventType)
            {
                case "SessionLogon" or "SessionReconnect":
                    if (IpRange.TryParseSource(ev.SourceAddress, out _))
                        Start(ev.SessionId, ev.UserName, ev.SourceAddress);
                    else
                        Drop(ev.SessionId, "コンソールに再接続した（ローカルのログオンには求めない）");
                    break;
                case "SessionLogoff":
                    Ended(ev.SessionId);
                    break;
            }
        }
    }

    /// <summary>ポーリングごとに呼ぶ。時間が来たものを、通らなかったものとする。</summary>
    public void Tick()
    {
        if (!Enabled) return;
        var now = clock();
        List<Pending> due;
        lock (_lock)
            due = _pending.Values.Where(p => now >= p.Deadline && (!p.Busy || now >= p.Deadline + BusyGrace)).ToList();
        foreach (var p in due)
            Fail(p, p.LastUnavailable ? LogonVerificationEvents.ReasonExmentUnavailable : LogonVerificationEvents.ReasonTimeout);
    }

    private void Start(int sessionId, string userName, string sourceAddress)
    {
        var now = clock();
        if (ExemptUsers.Matches(policy.ExemptNames, sessionId, userName, sessions, logger, "LogonVerificationExemptUsers"))
        {
            lock (_lock)
            {
                _pending.Remove(sessionId);
                _done[sessionId] = Answer(LogonVerifyStatus.Passed, 0, 0, "確認は不要です。");
            }
            ui.Close(sessionId);
            Emit(new LogonVerificationRecord(now, LogonVerificationEvents.Skipped, LogonVerificationEvents.ReasonExemptUser, sessionId, userName, sourceAddress,
                now, 0, mode, policy.FailAction));
            return;
        }

        Pending p;
        lock (_lock)
        {
            _done.Remove(sessionId);
            if (_pending.TryGetValue(sessionId, out var before) && SameUser(before.UserName, userName))
            {
                // つなぎ直し（25）: 時間は数えなおす。違えた回数は続ける（つなぎ直して回数を戻せないように）
                before.StartedAt = now;
                before.Deadline = now.AddSeconds(policy.Seconds);
                p = before;
            }
            else
            {
                p = new Pending
                {
                    SessionId = sessionId,
                    UserName = userName,
                    SourceAddress = sourceAddress,
                    StartedAt = now,
                    Deadline = now.AddSeconds(policy.Seconds),
                };
                _pending[sessionId] = p;
            }
        }

        var opened = false;
        try
        {
            opened = ui.Open(sessionId, (req, ct) => HandleAsync(sessionId, req, ct));
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Session {Id} に確認のウィンドウを表示できませんでした", sessionId);
        }
        eventLog?.Invoke($"LogonVerificationStarted\tsession={sessionId}\tuser={userName}\tfrom={sourceAddress}\tseconds={policy.Seconds}\twindow={(opened ? "shown" : "failed")}");
        if (opened)
            logger.LogInformation("ログオンの確認を開始しました: Session {Id} ({User} from {Addr})、{Sec} 秒", sessionId, userName, sourceAddress, policy.Seconds);
        else
            logger.LogWarning("ログオンの確認のウィンドウを表示できませんでした: Session {Id} ({User} from {Addr})。{Sec} 秒で通らなかったものとします",
                sessionId, userName, sourceAddress, policy.Seconds);
    }

    private static bool SameUser(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>窓（ZRGMonitor）から聞かれたことに答える。判定はここ。コードはログに出さない。</summary>
    internal async Task<LogonVerifyAnswer> HandleAsync(int sessionId, LogonVerifyRequestInfo request, CancellationToken ct)
    {
        Pending p;
        string code;
        var check = false;
        lock (_lock)
        {
            if (!_pending.TryGetValue(sessionId, out var found))
                return _done.TryGetValue(sessionId, out var done) ? done : Answer(LogonVerifyStatus.NotPending, 0, 0, "現在、確認するものはありません。");
            p = found;
            if (request.Type != LogonVerifyProtocol.TypeCode)
                return Answer(LogonVerifyStatus.Pending, SecondsLeft(p), AttemptsLeft(p), "認証アプリの 6 桁を入力してください。");
            if (p.Busy)
                return Answer(LogonVerifyStatus.Busy, SecondsLeft(p), AttemptsLeft(p), "1 つ前のコードを確認しています。");
            if (clock() >= p.Deadline)
                return Answer(LogonVerifyStatus.Failed, 0, 0, "時間が過ぎました。");
            code = request.Code ?? "";
            if (!LogonVerifyProtocol.IsCode(code))
            {
                // 形の違うものも 1 回と数える（数えないと、形を変えて試せる回数を増やせる）
                p.Attempts++;
                if (p.Attempts < LogonVerificationPolicy.MaxAttempts)
                    return Answer(LogonVerifyStatus.Wrong, SecondsLeft(p), AttemptsLeft(p), "数字 6 桁を入力してください。");
            }
            else
            {
                p.Busy = true;
                check = true;
            }
        }
        if (!check)
            return Fail(p, LogonVerificationEvents.ReasonTooManyAttempts) ?? Answer(LogonVerifyStatus.Failed, 0, 0, "通りませんでした。");

        TotpCheckResult result;
        try
        {
            result = await totp.CheckAsync(p.UserName, code, sessionId, p.SourceAddress, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning("ログオンの確認: Exment に確認できませんでした（{Error}）", ex.GetType().Name);
            result = TotpCheckResult.Unavailable;
        }
        finally
        {
            lock (_lock) p.Busy = false;
        }

        lock (_lock)
        {
            // 待っている間に、時間切れ・ログオフ・つなぎ直し（別の人）で終わっていたら、その答え
            if (!_pending.TryGetValue(sessionId, out var current) || !ReferenceEquals(current, p))
                return _done.TryGetValue(sessionId, out var done) ? done : Answer(LogonVerifyStatus.NotPending, 0, 0, "現在、確認するものはありません。");
        }

        switch (result)
        {
            case TotpCheckResult.Ok:
                return Pass(p, LogonVerificationEvents.Verified, LogonVerificationEvents.ReasonTotp, "確認しました。");
            case TotpCheckResult.Invalid:
                lock (_lock)
                {
                    p.Attempts++;
                    p.LastUnavailable = false;
                    if (p.Attempts < LogonVerificationPolicy.MaxAttempts)
                        return Answer(LogonVerifyStatus.Wrong, SecondsLeft(p), AttemptsLeft(p), "コードが違います。");
                }
                return Fail(p, LogonVerificationEvents.ReasonTooManyAttempts) ?? Answer(LogonVerifyStatus.Failed, 0, 0, "通りませんでした。");
            case TotpCheckResult.Locked:
                lock (_lock) p.Attempts++;
                return Fail(p, LogonVerificationEvents.ReasonLocked) ?? Answer(LogonVerifyStatus.Failed, 0, 0, "通りませんでした。");
            case TotpCheckResult.NotEnrolled:
                return Fail(p, LogonVerificationEvents.ReasonNotEnrolled) ?? Answer(LogonVerifyStatus.Failed, 0, 0, "通りませんでした。");
            case TotpCheckResult.Ambiguous:
                return Fail(p, LogonVerificationEvents.ReasonAmbiguous) ?? Answer(LogonVerifyStatus.Failed, 0, 0, "通りませんでした。");
            default:
                if (UnavailablePasses(p))
                    return Pass(p, LogonVerificationEvents.Skipped, LogonVerificationEvents.ReasonExmentUnavailable,
                        "Exment に届かないため、確認せずに通しました（管理者に記録が残ります）。");
                lock (_lock)
                {
                    p.LastUnavailable = true;
                    return Answer(LogonVerifyStatus.Unavailable, SecondsLeft(p), AttemptsLeft(p),
                        "Exment に届かず、確認できませんでした。少し待ってもう一度入力してください。");
                }
        }
    }

    /// <summary>Exment に届かないときに通すか（決めたこと 6）: Detect、または whitelist の IP（ゲートウェイの IP は除く）からの接続。</summary>
    private bool UnavailablePasses(Pending p) =>
        mode == ProtectionMode.Detect
        || (gateway?.Contains(p.SourceAddress) != true && isWhitelisted?.Invoke(p.SourceAddress) == true);

    private LogonVerifyAnswer Pass(Pending p, string eventType, string reason, string message)
    {
        var answer = Answer(LogonVerifyStatus.Passed, 0, AttemptsLeft(p), message);
        lock (_lock)
        {
            if (!_pending.TryGetValue(p.SessionId, out var current) || !ReferenceEquals(current, p)) return answer;
            _pending.Remove(p.SessionId);
            _done[p.SessionId] = answer;
        }
        ui.Close(p.SessionId);
        Emit(new LogonVerificationRecord(clock(), eventType, reason, p.SessionId, p.UserName, p.SourceAddress, p.StartedAt, p.Attempts, mode, policy.FailAction));
        return answer;
    }

    /// <summary>通らなかった。Mode に合わせて知らせる・切る。もう終わっていたら null。</summary>
    private LogonVerifyAnswer? Fail(Pending p, string reason)
    {
        var message = reason switch
        {
            LogonVerificationEvents.ReasonTimeout => "時間のうちに確認できませんでした。",
            LogonVerificationEvents.ReasonTooManyAttempts => $"{LogonVerificationPolicy.MaxAttempts} 回違えました。",
            LogonVerificationEvents.ReasonLocked => "試行回数が多すぎるため、しばらく確認できません。",
            LogonVerificationEvents.ReasonNotEnrolled => "認証アプリが登録されていません（Exment の「ZRG のいまつなぐ」の画面で登録します）。",
            LogonVerificationEvents.ReasonAmbiguous => "この Windows のアカウントの人が Exment に 2 人以上います。管理者に知らせてください。",
            LogonVerificationEvents.ReasonExmentUnavailable => "Exment に届かず確認できませんでした。",
            _ => "確認できませんでした。",
        };
        message += mode == ProtectionMode.Block
            ? (policy.FailAction == LogonVerificationFailAction.LogoffAndBlock ? " ログオフします。" : " 接続を切ります。")
            : " 管理者に通知しました。";
        var answer = Answer(LogonVerifyStatus.Failed, 0, 0, message);
        lock (_lock)
        {
            if (!_pending.TryGetValue(p.SessionId, out var current) || !ReferenceEquals(current, p)) return null;
            _pending.Remove(p.SessionId);
            _done[p.SessionId] = answer;
        }

        var viaGateway = gateway?.Contains(p.SourceAddress) == true;
        bool disconnected = false, loggedOff = false, blocked = false;
        if (mode == ProtectionMode.Block)
        {
            if (policy.FailAction == LogonVerificationFailAction.LogoffAndBlock)
            {
                loggedOff = logoff.LogoffSession(p.SessionId);
                // ゲートウェイの IP は閉じない（全員が入れなくなる。Z-11）。Exment に届かないのは、その人を疑う理由にならないので IP は閉じない
                if (!viaGateway && reason != LogonVerificationEvents.ReasonExmentUnavailable)
                    blocked = blocker.BlockAddress(p.SourceAddress);
            }
            else
            {
                disconnected = blocker.DisconnectSession(p.SessionId);
            }
        }
        else
        {
            sessions.SendMessage(p.SessionId, MessageTitle, message);
        }
        ui.Close(p.SessionId);
        Emit(new LogonVerificationRecord(clock(), LogonVerificationEvents.Failed, reason, p.SessionId, p.UserName, p.SourceAddress, p.StartedAt, p.Attempts,
            mode, policy.FailAction, disconnected, loggedOff, blocked, viaGateway));
        return answer;
    }

    /// <summary>確かめる前にログオフした（23）。記録だけ（何もしない）。</summary>
    private void Ended(int sessionId)
    {
        Pending? p;
        lock (_lock)
        {
            _done.Remove(sessionId);
            if (!_pending.Remove(sessionId, out p)) return;
        }
        ui.Close(sessionId);
        Emit(new LogonVerificationRecord(clock(), LogonVerificationEvents.Failed, LogonVerificationEvents.ReasonSessionEnded, p.SessionId, p.UserName,
            p.SourceAddress, p.StartedAt, p.Attempts, mode, policy.FailAction));
    }

    private void Drop(int sessionId, string why)
    {
        lock (_lock)
        {
            _done.Remove(sessionId);
            if (!_pending.Remove(sessionId)) return;
        }
        ui.Close(sessionId);
        eventLog?.Invoke($"LogonVerificationCancelled\tsession={sessionId}\treason={why}");
        logger.LogInformation("ログオンの確認を中止しました: Session {Id}（{Why}）", sessionId, why);
    }

    private void Emit(LogonVerificationRecord record)
    {
        eventLog?.Invoke(record.EventLine);
        if (record.EventType == LogonVerificationEvents.Verified)
            logger.LogInformation("ログオンの確認に成功しました: Session {Id} ({User} from {Addr})", record.SessionId, record.UserName, record.SourceAddress);
        else
            logger.LogWarning("ログオンの確認: {Type} {Reason} Session {Id} ({User} from {Addr}) → {Action}",
                record.EventType, record.Reason, record.SessionId, record.UserName, record.SourceAddress, record.ActionText);
        try
        {
            onRecord?.Invoke(record);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "ログオンの確認の記録を渡せませんでした");
        }
    }

    private int SecondsLeft(Pending p) => Math.Max(0, (int)Math.Ceiling((p.Deadline - clock()).TotalSeconds));

    private static int AttemptsLeft(Pending p) => Math.Max(0, LogonVerificationPolicy.MaxAttempts - p.Attempts);

    private static LogonVerifyAnswer Answer(string status, int seconds, int attempts, string message) => new(status, seconds, attempts, message);
}

/// <summary>
/// Exment（ExmentZRG の <c>POST zrg/verify</c>）に 6 桁を確かめてもらう。送るのは PC・利用者（Windows のアカウント）・コード・セッション・接続元。
/// 秘密は Exment から出ない。答えは <c>{"result": "ok" | "invalid" | "locked" | "not_enrolled" | "ambiguous"}</c>。
/// 届かない・200 でない・読めない答えは <see cref="TotpCheckResult.Unavailable"/>（通さない側。通すかは <see cref="LogonVerifier"/> が決まりで決める）。
/// コードはログに出さない。
/// </summary>
public sealed class ExmentTotpVerifier(IHttpClientFactory httpFactory, ZrgOptions options, ILogger logger, string? machineName = null) : ITotpVerifier
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public static string VerifyUrl(string exmentApiUrl) => $"{exmentApiUrl}/zrg/verify";

    private sealed record VerifyAnswer([property: JsonPropertyName("result")] string? Result);

    public async Task<TotpCheckResult> CheckAsync(string userName, string code, int sessionId, string sourceAddress, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(options.ExmentApiUrl)) return TotpCheckResult.Unavailable;
        try
        {
            var client = ExmentEvents.CreateClient(httpFactory, options);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Timeout);
            using var response = await client.PostAsJsonAsync(VerifyUrl(options.ExmentApiUrl), new
            {
                machine_name = machineName ?? Environment.MachineName,
                user_name = userName,
                code,
                session_id = sessionId,
                source_address = sourceAddress,
            }, ExmentJson.Options, cts.Token);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                logger.LogWarning("ログオンの確認: Exment の zrg/verify が {Status} を返しました（ExmentZRG が古い・API キーの権限がないなど）", (int)response.StatusCode);
                return TotpCheckResult.Unavailable;
            }
            var answer = await response.Content.ReadFromJsonAsync<VerifyAnswer>(cancellationToken: cts.Token);
            return Parse(answer?.Result);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or NotSupportedException or InvalidOperationException)
        {
            if (ct.IsCancellationRequested) throw;
            logger.LogWarning("ログオンの確認: Exment に届きませんでした（{Error}）", ex.GetType().Name);
            return TotpCheckResult.Unavailable;
        }
    }

    /// <summary>Exment の答えの <c>result</c>。知らないものは Unavailable（通さない側）。</summary>
    public static TotpCheckResult Parse(string? result) => result?.Trim().ToLowerInvariant() switch
    {
        "ok" => TotpCheckResult.Ok,
        "invalid" => TotpCheckResult.Invalid,
        "locked" => TotpCheckResult.Locked,
        "not_enrolled" => TotpCheckResult.NotEnrolled,
        "ambiguous" => TotpCheckResult.Ambiguous,
        _ => TotpCheckResult.Unavailable,
    };
}

/// <summary>確かめの結果を Exment に送る（<c>/zrg/events</c>。event_type は <see cref="LogonVerificationEvents"/>）。コード・秘密は送らない。</summary>
public sealed class LogonVerificationSender(IHttpClientFactory httpFactory, ZrgOptions options, ILogger logger)
{
    public static IEnumerable<object> BuildPayload(IEnumerable<LogonVerificationRecord> records, string machineName) =>
        records.Select(r => new
        {
            timestamp = r.Time.ToString("o", CultureInfo.InvariantCulture),
            event_type = r.EventType,
            reason = r.Reason,
            method = "Totp",
            session_id = r.SessionId,
            user_name = r.UserName,
            source_address = r.SourceAddress,
            started_at = r.StartedAt.ToString("o", CultureInfo.InvariantCulture),
            attempts = r.Attempts,
            mode = r.Mode.ToString(),
            fail_action = r.FailAction.ToString(),
            action = r.ActionText,
            session_disconnected = r.SessionDisconnected,
            session_logged_off = r.SessionLoggedOff,
            address_blocked = r.AddressBlocked,
            machine_name = machineName,
        });

    public async Task SendAsync(IReadOnlyList<LogonVerificationRecord> records, CancellationToken ct = default)
    {
        if (records.Count == 0 || string.IsNullOrEmpty(options.ExmentApiUrl)) return;
        try
        {
            var client = ExmentEvents.CreateClient(httpFactory, options);
            var result = await ExmentEvents.PostAsync(client, $"{options.ExmentApiUrl}/zrg/events", BuildPayload(records, Environment.MachineName), ct);
            if (!result.IsSuccessStatusCode)
                logger.LogWarning("Exment へのログオンの確認の記録の送信に失敗: {Status}", (int)result.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Exment へのログオンの確認の記録の送信に失敗");
        }
    }
}
