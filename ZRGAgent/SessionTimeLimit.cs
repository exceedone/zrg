using System.ComponentModel;
using System.Globalization;
using System.Net.Http.Json;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ZRGAgent;

/// <summary>接続の時間の制限の設定（Z-08）。appsettings の <c>AllowedHours</c>・<c>MaxSessionMinutes</c>・<c>TimeLimitWarnMinutes</c>・<c>TimeLimitExemptUsers</c> から作る。</summary>
public sealed record TimeLimitPolicy(
    AllowedHours? Hours,
    int MaxSessionMinutes,
    IReadOnlyList<int> WarnMinutes,
    IReadOnlyList<string> ExemptNames)
{
    public static readonly IReadOnlyList<int> DefaultWarnMinutes = [10, 1];

    /// <summary>時間帯も長さの上限もなければ、何もしない（既定）。承認の期限（Exment 連携）は、これが false でも効く（<see cref="SessionTimeLimiter"/>）。</summary>
    public bool Enabled => Hours != null || MaxSessionMinutes > 0;

    /// <summary>設定から作る。読めないものは <paramref name="warnings"/> に入れ、その部分は「なし」（時間帯）・既定（知らせる時）で動く。</summary>
    public static TimeLimitPolicy FromOptions(ZrgOptions o, out List<string> warnings)
    {
        warnings = [];
        if (!AllowedHours.TryParse(o.AllowedHours, out var hours, out var error))
            warnings.Add($"AllowedHours が読めません: {error}。時間帯の制限なしで動作します");
        if (!TryParseWarnMinutes(o.TimeLimitWarnMinutes, out var warn))
        {
            warnings.Add($"TimeLimitWarnMinutes の値「{o.TimeLimitWarnMinutes}」が読めません（1 以上の分を , で区切る。例 10,1）。10 分前・1 分前で動作します");
            warn = [.. DefaultWarnMinutes];
        }
        return new TimeLimitPolicy(hours, Math.Max(0, o.MaxSessionMinutes), warn, SplitNames(o.TimeLimitExemptUsers));
    }

    /// <summary>起動のときのログの文。</summary>
    public string Describe(ProtectionMode mode, bool approvalExpiry = false) =>
        $"時間帯 {(Hours?.ToString() ?? "なし")}、1 回の上限 {(MaxSessionMinutes > 0 ? $"{MaxSessionMinutes} 分" : "なし")}、" +
        $"承認の期限 {(approvalExpiry ? "見る" : "見ない")}、" +
        $"予告 {(WarnMinutes.Count > 0 ? string.Join("・", WarnMinutes) + " 分前" : "なし")}、除外 {ExemptNames.Count} 件、" +
        (mode == ProtectionMode.Block ? "超えたら切断（Block）" : "超えたら通知のみ（Detect）");

    /// <summary>「10,1」のような分の並び。空なら前もって知らせない（空の並び）。大きい順・重なりなし。</summary>
    public static bool TryParseWarnMinutes(string? text, out List<int> minutes)
    {
        minutes = [];
        foreach (var item in (text ?? "").Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!int.TryParse(item, NumberStyles.None, CultureInfo.InvariantCulture, out var m) || m <= 0) return false;
            minutes.Add(m);
        }
        minutes = minutes.Distinct().OrderDescending().ToList();
        return true;
    }

    /// <summary>「DOMAIN\user, ZRG-Exempt」のような名前の並び（, か ; で区切る）。</summary>
    public static List<string> SplitNames(string? text) =>
        (text ?? "").Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
}

/// <summary>超えた理由（Exment の <c>reason</c>）。</summary>
public static class TimeLimitReasons
{
    /// <summary>つないでよい時間帯の外（時間帯の外につないだ・つないでいる間に時間帯が終わった）。</summary>
    public const string OutsideHours = "OutsideHours";

    /// <summary>1 回の接続の長さの上限（MaxSessionMinutes）を超えた。</summary>
    public const string MaxDuration = "MaxDuration";

    /// <summary>承認（Exment の <c>/zrg/approvals</c>）の期限（<c>expires_at</c>）が来た。</summary>
    public const string ApprovalExpired = "ApprovalExpired";
}

/// <summary>時間の制限を超えた 1 件と、したこと。</summary>
public sealed record TimeLimitFinding(
    DateTime Time,
    int SessionId,
    string UserName,
    string SourceAddress,
    string Reason,
    DateTime StartedAt,
    DateTime Deadline,
    ProtectionMode Mode,
    bool SessionDisconnected)
{
    public const string EventType = "SessionTimeLimit";

    public string ActionText =>
        Mode == ProtectionMode.Detect
            ? "知らせただけ（Detect）"
            : SessionDisconnected ? "セッションを切った（ログオフはしない）" : "セッションを切れなかった";

    /// <summary>events_*.log の 1 行。</summary>
    public string EventLine =>
        $"{EventType}\treason={Reason}\tsession={SessionId}\tuser={UserName}\tfrom={SourceAddress}" +
        $"\tstarted={StartedAt:yyyy-MM-dd HH:mm:ss}\tdeadline={Deadline:yyyy-MM-dd HH:mm:ss}\tmode={Mode}\taction={ActionText}";
}

/// <summary>いまつながっている RDP のセッション（サービスの起動のときに拾う）。</summary>
public sealed record RemoteSessionInfo(int SessionId, string UserName, string SourceAddress, DateTime? ConnectedAt);

/// <summary>セッションへの問い合わせ・知らせ。テストでは差しかえる（本物のセッションに触らない）。切るのは <see cref="IConnectionBlocker"/>。</summary>
public interface ISessionControl
{
    /// <summary>RDP でつながっている（Active の）セッション。コンソールは入れない（WTSEnumerateSessions）。</summary>
    IReadOnlyList<RemoteSessionInfo> EnumerateRemoteSessions();

    /// <summary>そのセッションに知らせの窓を出す（WTSSendMessage。待たない）。</summary>
    bool SendMessage(int sessionId, string title, string message);

    /// <summary>そのセッションの利用者が、そのグループに入っているか。</summary>
    bool IsUserInGroup(int sessionId, string group);
}

/// <summary>
/// 接続の時間の制限（Z-08）。RDP のセッションごとに、つないだ時刻（21・25。再接続で数え直す）を覚え、
/// つないでよい時間帯の終わり・1 回の長さの上限・承認の期限のいちばん早いものを期限にする。期限の前に知らせ（TimeLimitWarnMinutes）、
/// 過ぎたら Mode に合わせて知らせる（Detect）・切る（Block。ログオフはしない）。切断（24）・ログオフ（23）で忘れる。
/// コンソール（接続元が IP でない）は見ない。
/// 承認の期限は <paramref name="approvalExpiry"/> が true（Exment 連携）のときに見る（<see cref="UpdateApprovals"/>）。セッションの利用者と接続元の IP に合う承認の
/// いちばん遅い期限（期限のない承認が合えば期限なし）。<paramref name="isWhitelisted"/> が true の接続元（whitelist）は、承認の期限では切らない。
/// </summary>
public sealed class SessionTimeLimiter(
    TimeLimitPolicy policy,
    ProtectionMode mode,
    Func<DateTime> clock,
    ISessionControl sessions,
    IConnectionBlocker blocker,
    Action<string>? eventLog,
    ILogger logger,
    bool approvalExpiry = false,
    Func<string, bool>? isWhitelisted = null,
    GatewayList? gateway = null)
{
    public const string MessageTitle = "ZRG: 接続の時間の制限";

    private sealed class Tracked
    {
        public required int SessionId { get; init; }
        public required string UserName { get; init; }
        public required string SourceAddress { get; init; }
        public required DateTime StartedAt { get; init; }
        public required bool Exempt { get; init; }
        public HashSet<int> Warned { get; } = [];
        /// <summary>知らせを出したときの期限（承認が延びて期限が遅くなったら、知らせをやりなおす）。</summary>
        public DateTime? WarnedFor { get; set; }
        public bool Exceeded { get; set; }
        public string? ExceededReason { get; set; }
    }

    private readonly Dictionary<int, Tracked> _sessions = [];

    /// <summary>
    /// 知っている承認（利用者・IP ごとの期限。null は期限なし）。一覧から消えた期限つきの承認も、期限から 1 日は覚えておく
    /// （Exment は期限の切れた承認を返さないので、消えたあとも、その承認で通ったセッションを期限で終わらせるため）。
    /// </summary>
    private readonly Dictionary<(string User, string Address), DateTime?> _approvals = [];

    public bool Enabled => policy.Enabled || approvalExpiry;

    /// <summary>
    /// いま有効な承認を受け取る（ポーリングごと。<see cref="ApprovalHandler.Apply"/> の戻り）。
    /// 一覧にあるものは期限を新しくし（同じ利用者・IP がいくつもあればいちばん遅いもの）、一覧にないものは、期限つきで期限から 1 日たっていなければ覚えておく。
    /// </summary>
    public void UpdateApprovals(IEnumerable<ApprovalGrant> current)
    {
        if (!approvalExpiry) return;
        var now = clock();
        var next = new Dictionary<(string User, string Address), DateTime?>();
        foreach (var g in current)
        {
            var key = (g.UserName, g.RemoteAddress);
            next[key] = next.TryGetValue(key, out var e) ? ApprovalExpiry.Later(e, g.ExpiresAt) : g.ExpiresAt;
        }
        foreach (var (key, expires) in _approvals)
        {
            if (!next.ContainsKey(key) && expires is { } x && x > now.AddDays(-1))
                next[key] = expires;
        }
        _approvals.Clear();
        foreach (var (key, expires) in next) _approvals[key] = expires;
    }

    /// <summary>
    /// そのセッションが通った承認の期限（テスト・ログ用）。合う承認がない・期限のない承認が合う・whitelist の接続元なら null。
    /// 接続元が分からない（起動のときに拾い、接続元を読めなかった）ときは、利用者の名前だけで合わせる。
    /// </summary>
    public DateTime? ApprovalDeadline(int sessionId) =>
        _sessions.TryGetValue(sessionId, out var t) ? ApprovalDeadline(t) : null;

    private DateTime? ApprovalDeadline(Tracked t)
    {
        if (!approvalExpiry || _approvals.Count == 0) return null;
        var hasIp = IpRange.TryParseSource(t.SourceAddress, out var ip);
        // ゲートウェイから来た接続（Z-11）: 接続元はゲートウェイの IP なので、利用者だけで承認を合わせる（承認で通ったのと同じ探し方）。
        // ゲートウェイの IP が whitelist にあっても、承認の期限は効かせる
        if (hasIp && gateway?.Contains(t.SourceAddress) == true) hasIp = false;
        else if (hasIp && isWhitelisted?.Invoke(t.SourceAddress) == true) return null;
        DateTime? latest = null;
        var matched = false;
        foreach (var ((user, address), expires) in _approvals)
        {
            if (!SameUser(user, t.UserName)) continue;
            if (hasIp && !IpRange.Contains(address, ip)) continue;
            if (expires == null) return null; // 期限のない承認でも通っている
            latest = matched ? ApprovalExpiry.Later(latest, expires) : expires;
            matched = true;
        }
        return matched ? latest : null;
    }

    /// <summary>
    /// 承認の user_name とセッションの利用者が同じか。どちらかにドメインがなければ、利用者の名前だけで比べる（大文字小文字は問わない）。
    /// UPN（<c>user@corp.example</c>。Z-12 で Exment のユーザーの項目に書けるもの）は、<c>DOMAIN\user</c> とはドメインの形が違って比べられないので、
    /// ドメインがないものと同じに <c>@</c> の前の名前で比べる。両方が <c>DOMAIN\user</c>、両方が UPN のときは、まるごと同じでなければ違う人。
    /// </summary>
    public static bool SameUser(string approvalUser, string sessionUser)
    {
        if (approvalUser.Length == 0 || sessionUser.Length == 0) return false;
        if (approvalUser.Equals(sessionUser, StringComparison.OrdinalIgnoreCase)) return true;
        if (approvalUser.Contains('\\') && sessionUser.Contains('\\')) return false;
        if (IsUpn(approvalUser) && IsUpn(sessionUser)) return false;
        return BareName(approvalUser).Equals(BareName(sessionUser), StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsUpn(string name) => !name.Contains('\\') && name.IndexOf('@') > 0;

    private static string BareName(string name) =>
        name.Contains('\\') ? name[(name.LastIndexOf('\\') + 1)..] : IsUpn(name) ? name[..name.IndexOf('@')] : name;

    /// <summary>見ているセッションの番号（テスト・ログ用）。</summary>
    public IReadOnlyCollection<int> TrackedSessions => _sessions.Keys;

    /// <summary>サービスの起動のときに、いまつながっている RDP のセッションを拾う。つないだ時刻が分からなければ、いまから数える。</summary>
    public int LoadExisting()
    {
        if (!Enabled) return 0;
        var now = clock();
        var count = 0;
        foreach (var s in sessions.EnumerateRemoteSessions())
        {
            if (s.SessionId <= 0) continue;
            var started = s.ConnectedAt is { } c && c <= now ? c : now;
            Track(s.SessionId, s.UserName, s.SourceAddress, started);
            count++;
        }
        return count;
    }

    /// <summary>RDP の出来事を、起きた順に見る。21・25 で数え始め（数え直し）、23・24 で忘れる。</summary>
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
                        Track(ev.SessionId, ev.UserName, ev.SourceAddress, ev.Timestamp == default ? clock() : ev.Timestamp);
                    else
                        _sessions.Remove(ev.SessionId); // コンソールにつなぎ直した（RDP でなくなった）
                    break;
                case "SessionLogoff" or "SessionDisconnect":
                    _sessions.Remove(ev.SessionId);
                    break;
            }
        }
    }

    /// <summary>ポーリングごとに呼ぶ。前もっての知らせを出し、期限を過ぎたものを返す（1 つの接続につき 1 回だけ）。</summary>
    public List<TimeLimitFinding> Tick()
    {
        var findings = new List<TimeLimitFinding>();
        if (!Enabled) return findings;
        var now = clock();
        foreach (var t in _sessions.Values.ToList())
        {
            if (t.Exempt) continue;
            if (Deadline(t, now) is not { } d) continue;
            if (t.Exceeded)
            {
                // Detect で承認の期限を過ぎたあと、承認が延びた（新しい承認が来た）ら、また見る
                if (t.ExceededReason != TimeLimitReasons.ApprovalExpired || d.Deadline <= now) continue;
                t.Exceeded = false;
                t.ExceededReason = null;
                t.Warned.Clear();
            }

            if (now >= d.Deadline)
            {
                t.Exceeded = true;
                t.ExceededReason = d.Reason;
                findings.Add(Exceed(t, d.Reason, d.Deadline, now));
                continue;
            }

            if (t.WarnedFor is { } before && d.Deadline > before) t.Warned.Clear(); // 期限が延びた（承認が延びた）
            var remaining = d.Deadline - now;
            var due = policy.WarnMinutes.Where(w => remaining <= TimeSpan.FromMinutes(w) && !t.Warned.Contains(w)).ToList();
            if (due.Count == 0) continue;
            // いくつも過ぎていたら（時間帯の終わりの間際につないだなど）、知らせは 1 回にまとめる
            foreach (var w in due) t.Warned.Add(w);
            t.WarnedFor = d.Deadline;
            Warn(t, d.Reason, remaining);
        }
        return findings;
    }

    /// <summary>
    /// そのセッションの期限と理由。時間帯の終わり・つないだ時刻＋上限・承認の期限のいちばん早いもの（同じ時刻なら時間帯・上限のほう）。
    /// 時間帯の外なら、いま（ほかが早ければそちら）。期限がなければ null。
    /// </summary>
    private (DateTime Deadline, string Reason)? Deadline(Tracked t, DateTime now)
    {
        (DateTime Deadline, string Reason)? best = null;
        if (policy.MaxSessionMinutes > 0)
            best = (t.StartedAt.AddMinutes(policy.MaxSessionMinutes), TimeLimitReasons.MaxDuration);
        if (policy.Hours != null && policy.Hours.NextEnd(now) is { } end && (best == null || end < best.Value.Deadline))
            best = (end, TimeLimitReasons.OutsideHours);
        if (ApprovalDeadline(t) is { } expires && (best == null || expires < best.Value.Deadline))
            best = (expires, TimeLimitReasons.ApprovalExpired);
        return best;
    }

    private string ReasonText(string reason) => reason switch
    {
        TimeLimitReasons.OutsideHours => "接続できる時間帯の外",
        TimeLimitReasons.MaxDuration => $"1 回の接続の長さの上限 {policy.MaxSessionMinutes} 分",
        TimeLimitReasons.ApprovalExpired => "承認の期限",
        _ => reason,
    };

    private void Warn(Tracked t, string reason, TimeSpan remaining)
    {
        var minutes = Math.Max(1, (int)Math.Ceiling(remaining.TotalMinutes));
        var why = reason switch
        {
            TimeLimitReasons.OutsideHours => "接続できる時間帯が終わります",
            TimeLimitReasons.ApprovalExpired => "承認の期限が切れます",
            _ => ReasonText(reason) + "になります",
        };
        var message = mode == ProtectionMode.Block
            ? $"あと {minutes} 分で{why}。そのとき、この接続を切ります。\n作業を保存してください（切ってもログオフはしないので、開いているものは残ります）。"
            : $"あと {minutes} 分で{why}。過ぎると管理者に通知します。";
        var sent = sessions.SendMessage(t.SessionId, MessageTitle, message);
        eventLog?.Invoke($"{TimeLimitFinding.EventType}Warning\treason={reason}\tsession={t.SessionId}\tuser={t.UserName}\tminutes={minutes}\tsent={sent}");
        logger.LogInformation("接続の時間の制限の予告: Session {Id} ({User}) あと {Min} 分（{Reason}）{Sent}",
            t.SessionId, t.UserName, minutes, ReasonText(reason), sent ? "" : " ※通知のウィンドウを表示できませんでした");
    }

    private TimeLimitFinding Exceed(Tracked t, string reason, DateTime deadline, DateTime now)
    {
        var disconnected = false;
        if (mode == ProtectionMode.Block)
        {
            disconnected = blocker.DisconnectSession(t.SessionId);
        }
        else
        {
            sessions.SendMessage(t.SessionId, MessageTitle, $"{ReasonText(reason)}を過ぎました。管理者に通知しました。");
        }
        var finding = new TimeLimitFinding(now, t.SessionId, t.UserName, t.SourceAddress, reason, t.StartedAt, deadline, mode, disconnected);
        eventLog?.Invoke(finding.EventLine);
        logger.LogWarning("接続の時間の制限を超えました: Session {Id} ({User} from {Addr}) {Reason} → {Action}",
            t.SessionId, t.UserName, t.SourceAddress, ReasonText(reason), finding.ActionText);
        return finding;
    }

    private void Track(int sessionId, string userName, string sourceAddress, DateTime startedAt)
    {
        _sessions[sessionId] = new Tracked
        {
            SessionId = sessionId,
            UserName = userName,
            SourceAddress = sourceAddress,
            StartedAt = startedAt,
            Exempt = IsExempt(sessionId, userName),
        };
    }

    /// <summary>TimeLimitExemptUsers の利用者（DOMAIN\user か user）・グループに入っているか。</summary>
    private bool IsExempt(int sessionId, string userName) =>
        ExemptUsers.Matches(policy.ExemptNames, sessionId, userName, sessions, logger, "TimeLimitExemptUsers");
}

/// <summary>
/// 除外する利用者・グループの照合（Z-08 の TimeLimitExemptUsers、Z-12 の LogonVerificationExemptUsers。同じ書き方）。
/// 名前は <c>DOMAIN\user</c>（まるごと）か <c>user</c>（ドメインを問わない）。ほかに、そのセッションの利用者がその名前のグループに入っているかを見る。
/// </summary>
public static class ExemptUsers
{
    public static bool Matches(IReadOnlyList<string> names, int sessionId, string userName, ISessionControl sessions, ILogger logger, string settingName)
    {
        if (names.Count == 0) return false;
        var bare = userName.Contains('\\') ? userName[(userName.LastIndexOf('\\') + 1)..] : userName;
        foreach (var name in names)
        {
            if (name.Equals(userName, StringComparison.OrdinalIgnoreCase)) return true;
            if (!name.Contains('\\') && name.Equals(bare, StringComparison.OrdinalIgnoreCase)) return true;
        }
        foreach (var name in names)
        {
            try
            {
                if (sessions.IsUserInGroup(sessionId, name)) return true;
            }
            catch (Exception ex)
            {
                logger.LogWarning("{Setting} の「{Name}」を確認できませんでした: {Error}", settingName, name, ex.Message);
            }
        }
        return false;
    }
}

/// <summary>
/// 時間の制限を超えたものを Exment に送る（<c>/zrg/events</c> に event_type <c>SessionTimeLimit</c>。RecordDigest・PolicyViolation と同じ作り）。
/// Exment の側（受けて保存し、見せる）は exment-plugin の側で受け持つ。
/// </summary>
public sealed class SessionTimeLimitSender(IHttpClientFactory httpFactory, ZrgOptions options, ILogger logger)
{
    public static IEnumerable<object> BuildPayload(IEnumerable<TimeLimitFinding> findings, string machineName) =>
        findings.Select(f => new
        {
            timestamp = f.Time.ToString("o", CultureInfo.InvariantCulture),
            event_type = TimeLimitFinding.EventType,
            reason = f.Reason,
            session_id = f.SessionId,
            user_name = f.UserName,
            source_address = f.SourceAddress,
            started_at = f.StartedAt.ToString("o", CultureInfo.InvariantCulture),
            deadline = f.Deadline.ToString("o", CultureInfo.InvariantCulture),
            mode = f.Mode.ToString(),
            action = f.ActionText,
            session_disconnected = f.SessionDisconnected,
            machine_name = machineName,
        });

    public async Task SendAsync(IReadOnlyList<TimeLimitFinding> findings, CancellationToken ct = default)
    {
        if (findings.Count == 0 || string.IsNullOrEmpty(options.ExmentApiUrl)) return;
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(options.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", options.ExmentApiToken);

            var response = await ExmentEvents.PostAsync(client, $"{options.ExmentApiUrl}/zrg/events",
                BuildPayload(findings, Environment.MachineName), ct);
            if (response.IsSuccessStatusCode)
                logger.LogInformation("Exment に接続の時間の制限 {Count} 件を送信しました", findings.Count);
            else
                logger.LogWarning("Exment への接続の時間の制限の送信に失敗: {Status}", (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Exment への接続の時間の制限の送信に失敗");
        }
    }
}

/// <summary>本物: WTSEnumerateSessions・WTSQuerySessionInformation・WTSSendMessage・WTSQueryUserToken。</summary>
public sealed partial class WtsSessionControl(ILogger logger) : ISessionControl
{
    private const int WTSUserName = 5;
    private const int WTSDomainName = 7;
    private const int WTSClientAddress = 14;
    private const int WTSClientProtocolType = 16;
    private const int AfInet = 2;
    private const int WTSSessionInfo = 24;
    private const int WTSActive = 0;
    private const ushort ProtocolRdp = 2;
    /// <summary>WTSINFOW の ConnectTime の位置（State・SessionId・数 6 つ＝32、WinStationName 32 字・Domain 17 字・UserName 21 字＝140、8 にそろえて 176）。</summary>
    private const int ConnectTimeOffset = 176;
    private const int MB_ICONWARNING = 0x30;
    private const int MB_SETFOREGROUND = 0x10000;
    private const int MB_TOPMOST = 0x40000;

    public IReadOnlyList<RemoteSessionInfo> EnumerateRemoteSessions()
    {
        var list = new List<RemoteSessionInfo>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var pSessions, out var count))
        {
            logger.LogWarning("セッション一覧の取得に失敗: {Err}", new Win32Exception(Marshal.GetLastWin32Error()).Message);
            return list;
        }
        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(pSessions + i * size);
                if (info.State != WTSActive || info.SessionId <= 0) continue;
                var id = (uint)info.SessionId;
                if (QueryUShort(id, WTSClientProtocolType) != ProtocolRdp) continue; // コンソールは見ない
                var user = QueryString(id, WTSUserName);
                var domain = QueryString(id, WTSDomainName);
                list.Add(new RemoteSessionInfo(info.SessionId, domain.Length > 0 ? $"{domain}\\{user}" : user, QueryClientAddress(id), QueryConnectTime(id)));
            }
        }
        finally
        {
            WTSFreeMemory(pSessions);
        }
        return list;
    }

    public bool SendMessage(int sessionId, string title, string message)
    {
        if (WTSSendMessageW(IntPtr.Zero, (uint)sessionId, title, (uint)(title.Length * 2), message, (uint)(message.Length * 2),
                MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST, 0, out _, false))
            return true;
        logger.LogWarning("Session {Id} に通知を表示できませんでした: {Err}", sessionId, new Win32Exception(Marshal.GetLastWin32Error()).Message);
        return false;
    }

    public bool IsUserInGroup(int sessionId, string group)
    {
        if (!WTSQueryUserToken((uint)sessionId, out var token)) return false;
        try
        {
            using var identity = new WindowsIdentity(token);
            return new WindowsPrincipal(identity).IsInRole(group);
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return false;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    private static string QueryString(uint sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var p, out _)) return "";
        try
        {
            return Marshal.PtrToStringUni(p) ?? "";
        }
        finally
        {
            WTSFreeMemory(p);
        }
    }

    private static ushort? QueryUShort(uint sessionId, int infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var p, out var bytes)) return null;
        try
        {
            return bytes >= 2 ? (ushort)Marshal.ReadInt16(p) : null;
        }
        finally
        {
            WTSFreeMemory(p);
        }
    }

    /// <summary>
    /// 接続元の IPv4（WTSClientAddress。WTS_CLIENT_ADDRESS の AddressFamily が AF_INET なら、Address の 3〜6 バイトめ）。
    /// 承認の期限（Z-08）で、起動のときに拾ったセッションと承認の IP を合わせるため。IPv6・読めなければ ""（利用者の名前だけで合わせる）。
    /// </summary>
    private static string QueryClientAddress(uint sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTSClientAddress, out var p, out var bytes)) return "";
        try
        {
            if (bytes < 4 + 6 || Marshal.ReadInt32(p) != AfInet) return "";
            return string.Join('.', Enumerable.Range(4 + 2, 4).Select(i => Marshal.ReadByte(p, i)));
        }
        finally
        {
            WTSFreeMemory(p);
        }
    }

    /// <summary>つないだ時刻（WTSINFOW の ConnectTime。再接続で新しくなる）。読めなければ null。</summary>
    private static DateTime? QueryConnectTime(uint sessionId)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTSSessionInfo, out var p, out var bytes)) return null;
        try
        {
            if (bytes < ConnectTimeOffset + 8) return null;
            var fileTime = Marshal.ReadInt64(p, ConnectTimeOffset);
            return fileTime > 0 ? DateTime.FromFileTime(fileTime) : null;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
        finally
        {
            WTSFreeMemory(p);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public int State;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSEnumerateSessionsW(IntPtr hServer, uint Reserved, uint Version, out IntPtr ppSessionInfo, out int pCount);

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformationW(IntPtr hServer, uint SessionId, int WTSInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

    [LibraryImport("wtsapi32.dll")]
    private static partial void WTSFreeMemory(IntPtr pMemory);

    [LibraryImport("wtsapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSSendMessageW(IntPtr hServer, uint SessionId, string pTitle, uint TitleLength,
        string pMessage, uint MessageLength, int Style, uint Timeout, out int pResponse, [MarshalAs(UnmanagedType.Bool)] bool bWait);

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr hObject);
}
