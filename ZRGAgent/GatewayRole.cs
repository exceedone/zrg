using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Net.Http.Json;

namespace ZRGAgent;

/// <summary>この ZRGAgent の役（Z-11 の 5.2。appsettings の <c>Role</c>）。</summary>
public enum AgentRole
{
    /// <summary>接続先の PC（既定。今までの動き）。</summary>
    Endpoint,

    /// <summary>
    /// RD Gateway のサーバー。RDP の Firewall の制御・ZRGMonitor・PolicyCheck・セッションの見張りはせず、RDG のイベントを読んで Exment に出し、
    /// Mode が Block なら承認のない接続を WMI で切る。
    /// </summary>
    Gateway,
}

public static class AgentRoles
{
    /// <summary><c>Endpoint</c>・<c>Gateway</c>（大文字小文字は問わない）。空は Endpoint。ほかの字は Endpoint（今の動き）で valid が false。</summary>
    public static AgentRole Parse(string? text, out bool valid)
    {
        var t = text?.Trim() ?? "";
        valid = true;
        if (t.Length == 0 || t.Equals("Endpoint", StringComparison.OrdinalIgnoreCase)) return AgentRole.Endpoint;
        if (t.Equals("Gateway", StringComparison.OrdinalIgnoreCase)) return AgentRole.Gateway;
        valid = false;
        return AgentRole.Endpoint;
    }
}

/// <summary>ゲートウェイでの承認の判定の結果（Z-11 の 5.2）。</summary>
public enum GatewayVerdict
{
    /// <summary>判定しない（つないだ出来事でない・Exment なし・承認を読めない・つなぐ先の名前か利用者の名前が分からない）。切らない。</summary>
    Unknown,

    /// <summary>利用者と本当の接続元の IP の両方が合う承認がある。</summary>
    Approved,

    /// <summary>利用者は合うが、承認の remote_address が本当の接続元と違う（ゲートウェイの IP の承認など）。5.1 と同じく利用者で許す。</summary>
    ApprovedUserOnly,

    /// <summary>その PC に、その利用者の使える承認がない。</summary>
    Unauthorized,
}

/// <summary>
/// ゲートウェイを通った接続を、つなぐ先の PC の承認（Exment の <c>/zrg/approvals?machine=&lt;つなぐ先&gt;</c>）で判定する（純粋な関数）。
/// 5.1（接続先の PC）と同じく利用者で合わせる（<see cref="SessionTimeLimiter.SameUser"/>）。承認の remote_address が本当の接続元を含めば
/// <see cref="GatewayVerdict.Approved"/>、含まなければ <see cref="GatewayVerdict.ApprovedUserOnly"/>（記録に残すだけで許す）。
/// 承認は allow で、<c>expires_at</c> が読めて、まだ来ていないものだけ。開始期限（<c>start_by</c>）は接続先の PC が見るので、ここでは見ない。
/// </summary>
internal static class GatewayJudge
{
    public static GatewayVerdict Judge(GatewayConnectionEvent ev, IReadOnlyList<ApprovalRecord>? approvals, DateTime now)
    {
        if (ev.Stage is not (GatewayStages.Connected or GatewayStages.Reauthorized)) return GatewayVerdict.Unknown;
        if (approvals == null || ev.TargetMachine.Length == 0) return GatewayVerdict.Unknown;
        var user = ev.UserName.Trim();
        // 利用者の名前が読めない（XML の項目の名前が実物と違うなど）ときは判定しない（切らない・承認のない接続として出さない）
        if (user.Length == 0) return GatewayVerdict.Unknown;

        var userMatched = false;
        foreach (var a in approvals)
        {
            if (!string.Equals(a.Action, "allow", StringComparison.Ordinal)) continue;
            if (!ApprovalExpiry.TryParse(a.ExpiresAt, out var expires) || expires is { } e && e <= now) continue;
            if (!SessionTimeLimiter.SameUser(a.UserName.Trim(), user)) continue;
            userMatched = true;
            if (ev.ClientAddressIsIp && IpRange.TryParseSource(ev.ClientAddress, out var ip) && IpRange.Contains(a.RemoteAddress, ip))
                return GatewayVerdict.Approved;
        }
        return userMatched ? GatewayVerdict.ApprovedUserOnly : GatewayVerdict.Unauthorized;
    }
}

/// <summary>RDG のいまの接続（<c>Win32_TSGatewayConnection</c> の要るところだけ）。</summary>
public sealed record GatewayLiveConnection(string ConnectionKey, string UserName, string ClientAddress, string ConnectedResource);

/// <summary>
/// RDG の接続の一覧と切断（<c>root\CIMV2\TerminalServices</c> の <c>Win32_TSGatewayConnection</c>）。テストでは差しかえる（本物の WMI を呼ばない）。
/// </summary>
public interface IGatewayConnections
{
    IReadOnlyList<GatewayLiveConnection> List();

    /// <summary>その接続（ConnectionKey は「tunnelId:channelId」）の <c>Disconnect()</c>。戻りは WMI の戻り値（0 が成功）。</summary>
    uint Disconnect(string connectionKey);

    /// <summary><c>DisconnectUser(UserName)</c>（その人のすべての接続。UserName は <c>DOMAIN\user</c>）。戻りは WMI の戻り値（0 が成功）。</summary>
    uint DisconnectUser(string userName);
}

/// <summary>切り方（<see cref="GatewayBlockPlanner.Plan"/> の結果）。</summary>
public sealed record GatewayBlockPlan(IReadOnlyList<string> ConnectionKeys, string? UserName)
{
    public static readonly GatewayBlockPlan Nothing = new([], null);
    public bool IsEmpty => ConnectionKeys.Count == 0 && UserName == null;
}

/// <summary>
/// 承認のない接続を、RDG のいまの接続のどれを切るかに直す（純粋な関数）。
/// 利用者が同じで、つなぐ先（PC の名前にして比べる）が同じで、接続元が同じ（分かるとき）ものを <c>Disconnect</c> で切る。
/// その利用者のいまの接続がすべて承認のないもの（<paramref name="isAuthorized"/> が false）なら、まとめて <c>DisconnectUser</c> で切る
/// （利用者の名前は WMI が返した形〈DOMAIN\user〉を使う）。承認のある別の PC への接続がある人は、その接続を切らないよう 1 つずつ切る。
/// </summary>
public static class GatewayBlockPlanner
{
    public static GatewayBlockPlan Plan(GatewayConnectionEvent ev, IReadOnlyList<GatewayLiveConnection> live,
        Func<GatewayLiveConnection, bool> isAuthorized)
    {
        var mine = live.Where(c => SameUserExact(c.UserName, ev.UserName)).ToList();
        if (mine.Count == 0) return GatewayBlockPlan.Nothing;

        var targets = mine.Where(c => SameTarget(c, ev)).ToList();
        if (targets.Count == 0) return GatewayBlockPlan.Nothing;

        if (mine.All(c => !isAuthorized(c)) && mine[0].UserName.Contains('\\'))
            return new GatewayBlockPlan([], mine[0].UserName);
        return new GatewayBlockPlan(targets.Select(c => c.ConnectionKey).Distinct().ToList(), null);
    }

    /// <summary>
    /// RDG の上では同じ人を同じ形で比べる（イベントと WMI はどちらも RDG が書くので）。ただし一方だけドメインがない・UPN のときは
    /// <see cref="SessionTimeLimiter.SameUser"/> と同じく名前だけで比べる。
    /// </summary>
    private static bool SameUserExact(string a, string b) => SessionTimeLimiter.SameUser(a.Trim(), b.Trim());

    private static bool SameTarget(GatewayLiveConnection c, GatewayConnectionEvent ev)
    {
        var resourceMatch = string.Equals(c.ConnectedResource.Trim(), ev.Resource.Trim(), StringComparison.OrdinalIgnoreCase)
            || (ev.TargetMachine.Length > 0
                && string.Equals(GatewayEventParser.TargetMachineName(c.ConnectedResource), ev.TargetMachine, StringComparison.OrdinalIgnoreCase));
        if (!resourceMatch) return false;
        // 接続元が両方とも IP で分かれば合わせる（同じ人が別の場所から承認つきでつないでいるものを切らない）
        if (ev.ClientAddressIsIp && IpRange.TryParseSource(c.ClientAddress, out var live) && IpRange.TryParseSource(ev.ClientAddress, out var seen))
            return live.Equals(seen);
        return true;
    }
}

/// <summary>見つけた承認のない接続と、したこと。</summary>
public sealed record GatewayFinding(GatewayConnectionEvent Event, GatewayVerdict Verdict, ProtectionMode Mode,
    IReadOnlyList<string> DisconnectedKeys, string? DisconnectedUser, IReadOnlyList<string> Failed)
{
    public bool Disconnected => DisconnectedKeys.Count > 0 || DisconnectedUser != null;

    /// <summary>定期の見直し（<see cref="GatewayRechecker"/>）で見つけたものか（イベントのときでなく）。</summary>
    public bool Recheck { get; init; }

    public string ActionText => (Recheck ? "定期の見直し: " : "") + BaseActionText;

    private string BaseActionText =>
        Mode == ProtectionMode.Detect ? "知らせただけ（Detect）"
        : DisconnectedUser != null ? $"ゲートウェイで利用者の接続をすべて切った（DisconnectUser {DisconnectedUser}）"
        : DisconnectedKeys.Count > 0 ? $"ゲートウェイで接続を切った（Disconnect {string.Join(", ", DisconnectedKeys)}）"
        : Failed.Count > 0 ? $"ゲートウェイで切れなかった（{string.Join(", ", Failed)}）"
        : "ゲートウェイで切る接続が見つからなかった（もう切れたか、名前が合わない）";
}

/// <summary>Exment の <c>/zrg/events</c> に送る形（Z-11 の 5.2）。</summary>
public static class GatewayPayload
{
    /// <summary>
    /// RDG の出来事（event_type <c>GatewayConnection</c>）。<c>source_address</c> は本当の接続元（クライアントの IP）、<c>machine_name</c> は
    /// ゲートウェイの名前、<c>target_machine</c> はつなぐ先の PC の名前（Exment の machine_name と同じ形。分からなければ空）、
    /// <c>resource</c> は RDG のイベントのまま。接続先の PC の ZRG が本当の接続元を知るのは、Exment がこれを返す形にしてから。
    /// </summary>
    public static IEnumerable<object> Connections(IEnumerable<GatewayConnectionEvent> events, string gatewayName) =>
        events.Select(e => (object)new
        {
            timestamp = e.Timestamp.ToString("o", CultureInfo.InvariantCulture),
            event_type = GatewayConnectionEvent.ExmentEventType,
            gateway_event_id = e.EventId,
            stage = e.Stage,
            reason = e.Reason.Length == 0 ? e.Stage : e.Reason,
            user_name = e.UserName,
            source_address = e.ClientAddress,
            resource = e.Resource,
            target_machine = e.TargetMachine,
            auth_type = NullIfEmpty(e.AuthType),
            protocol = NullIfEmpty(e.Protocol),
            bytes_transferred = e.BytesTransferred,
            bytes_received = e.BytesReceived,
            duration_seconds = e.DurationSeconds,
            session_timeout_minutes = e.SessionTimeoutMinutes,
            error = NullIfEmpty(e.Error),
            machine_name = gatewayName,
            gateway = true,
        });

    /// <summary>
    /// 承認のない接続（いまの <c>UnauthorizedConnection</c> と同じ種類。<c>via_gateway</c>・<c>target_machine</c> を足す）。
    /// <c>reason</c> は <c>GatewayNoApproval</c>。
    /// </summary>
    public static IEnumerable<object> Findings(IEnumerable<GatewayFinding> findings, string gatewayName) =>
        findings.Select(f => (object)new
        {
            timestamp = f.Event.Timestamp.ToString("o", CultureInfo.InvariantCulture),
            event_type = "UnauthorizedConnection",
            reason = "GatewayNoApproval",
            original_event_type = f.Recheck ? $"{GatewayConnectionEvent.ExmentEventType}.Recheck" : $"{GatewayConnectionEvent.ExmentEventType}.{f.Event.Stage}",
            recheck = f.Recheck ? true : (bool?)null, // イベントのときは送らない（今までの形のまま）
            kind = UnauthorizedKind.Connected.ToString(),
            mode = f.Mode.ToString(),
            action = f.ActionText,
            session_disconnected = f.Disconnected,
            user_name = f.Event.UserName,
            source_address = f.Event.ClientAddress,
            resource = f.Event.Resource,
            target_machine = f.Event.TargetMachine,
            via_gateway = true,
            machine_name = gatewayName,
        });

    /// <summary>events_&lt;日付&gt;.log の 1 行。</summary>
    public static string EventLine(GatewayConnectionEvent e) =>
        string.Join('\t', new[]
        {
            GatewayConnectionEvent.ExmentEventType, e.Stage, e.Reason, $"id={e.EventId}", $"user={e.UserName}", $"from={e.ClientAddress}",
            $"to={e.Resource}", e.DurationSeconds is { } d ? $"seconds={d}" : "",
            e.BytesTransferred is { } t ? $"sent={t}" : "", e.BytesReceived is { } r ? $"received={r}" : "",
            e.Error.Length > 0 ? $"error={e.Error}" : "",
        }.Where(s => s.Length > 0));

    private static string? NullIfEmpty(string s) => s.Length == 0 ? null : s;
}

/// <summary>
/// 本物の <c>Win32_TSGatewayConnection</c>（WMI のスクリプトの COM〈WbemScripting.SWbemLocator〉で呼ぶ。NuGet を足さない）。
/// 管理者で、RD Gateway の役割が入ったサーバーの上でだけ動く。**実機（試しの VM）でまだ確かめていない**。
/// </summary>
public sealed class WmiGatewayConnections : IGatewayConnections
{
    public const string Namespace = @"root\CIMV2\TerminalServices";
    public const string ClassName = "Win32_TSGatewayConnection";

    private static dynamic Services()
    {
        dynamic locator = Activator.CreateInstance(Type.GetTypeFromProgID("WbemScripting.SWbemLocator", throwOnError: true)!)!;
        return locator.ConnectServer(".", Namespace);
    }

    public IReadOnlyList<GatewayLiveConnection> List()
    {
        var list = new List<GatewayLiveConnection>();
        foreach (dynamic c in Services().ExecQuery($"SELECT ConnectionKey, UserName, ClientAddress, ConnectedResource FROM {ClassName}"))
            list.Add(new GatewayLiveConnection(Text(c.ConnectionKey), Text(c.UserName), Text(c.ClientAddress), Text(c.ConnectedResource)));
        return list;
    }

    public uint Disconnect(string connectionKey)
    {
        // ConnectionKey は「数:数」だけ（WMI のパスに字を入れるので確かめる）
        if (!IsConnectionKey(connectionKey)) throw new ArgumentException("ConnectionKey の形でない", nameof(connectionKey));
        dynamic obj = Services().Get($"{ClassName}.ConnectionKey=\"{connectionKey}\"");
        return Convert.ToUInt32(obj.Disconnect());
    }

    public uint DisconnectUser(string userName)
    {
        if (userName.Contains('"') || userName.Contains('\0')) throw new ArgumentException("利用者の名前に使えない字", nameof(userName));
        // DisconnectUser は引数をとる。クラスのメソッドとして呼ぶ（static かどうかは文書に書かれていない。実機で確かめる）
        dynamic cls = Services().Get(ClassName);
        dynamic inParams = cls.Methods_.Item("DisconnectUser").InParameters.SpawnInstance_();
        inParams.Properties_.Item("UserName").Value = userName;
        dynamic outParams = cls.ExecMethod_("DisconnectUser", inParams);
        return Convert.ToUInt32(outParams.ReturnValue);
    }

    internal static bool IsConnectionKey(string key)
    {
        var parts = key.Split(':');
        return parts.Length == 2 && parts.All(p => p.Length > 0 && p.All(char.IsAsciiDigit));
    }

    private static string Text(object? value) => Convert.ToString(value, CultureInfo.InvariantCulture)?.Trim() ?? "";
}

/// <summary>
/// ゲートウェイの役の 1 回分（Z-11 の 5.2）: 読んだ RDG の出来事を判定し、Mode が Block なら切る。
/// 読み取り・承認・WMI は差しかえられる（テストでは本物を使わない）。
/// </summary>
internal sealed class GatewayRoleHandler(
    ProtectionMode mode,
    IGatewayConnections connections,
    Func<DateTime> clock,
    Action<string>? eventLog,
    ILogger logger)
{
    /// <summary>
    /// 出来事を処理する。<paramref name="approvalsFor"/> はつなぐ先の PC の名前から承認の一覧（Exment がないとき・読めないときは null）。
    /// 承認のない接続（<see cref="GatewayVerdict.Unauthorized"/>）を返す。
    /// </summary>
    public List<GatewayFinding> Handle(IReadOnlyList<GatewayConnectionEvent> events, Func<string, IReadOnlyList<ApprovalRecord>?> approvalsFor)
    {
        var findings = new List<GatewayFinding>();
        var now = clock();
        foreach (var ev in events)
        {
            eventLog?.Invoke(GatewayPayload.EventLine(ev));
            if (ev.Stage is not (GatewayStages.Connected or GatewayStages.Reauthorized)) continue;
            var verdict = GatewayJudge.Judge(ev, ev.TargetMachine.Length == 0 ? null : approvalsFor(ev.TargetMachine), now);
            if (verdict == GatewayVerdict.ApprovedUserOnly)
                eventLog?.Invoke($"{GatewayConnectionEvent.ExmentEventType}\tApprovedUserOnly\tuser={ev.UserName}\tfrom={ev.ClientAddress}\tto={ev.Resource}");
            if (verdict != GatewayVerdict.Unauthorized) continue;
            findings.Add(mode == ProtectionMode.Block ? Block(ev, approvalsFor, now) : new GatewayFinding(ev, verdict, mode, [], null, []));
        }
        foreach (var f in findings)
        {
            logger.LogWarning("ゲートウェイ: 承認のない接続 {User} from {Addr} to {Resource} → {Action}",
                f.Event.UserName, f.Event.ClientAddress, f.Event.Resource, f.ActionText);
            eventLog?.Invoke($"UnauthorizedConnection\tGatewayNoApproval\tuser={f.Event.UserName}\tfrom={f.Event.ClientAddress}\tto={f.Event.Resource}\t{f.ActionText}");
        }
        return findings;
    }

    private GatewayFinding Block(GatewayConnectionEvent ev, Func<string, IReadOnlyList<ApprovalRecord>?> approvalsFor, DateTime now)
    {
        var done = new List<string>();
        var failed = new List<string>();
        string? doneUser = null;
        try
        {
            var live = connections.List();
            // ほかの接続に承認があるか（判定できないものは「ある」とみなし、まとめて切らない）
            var plan = GatewayBlockPlanner.Plan(ev, live, c =>
            {
                var probe = ev with { Resource = c.ConnectedResource, TargetMachine = GatewayEventParser.TargetMachineName(c.ConnectedResource), Stage = GatewayStages.Connected };
                return GatewayJudge.Judge(probe, probe.TargetMachine.Length == 0 ? null : approvalsFor(probe.TargetMachine), now) != GatewayVerdict.Unauthorized;
            });
            if (plan.UserName != null)
            {
                var rc = connections.DisconnectUser(plan.UserName);
                if (rc == 0) doneUser = plan.UserName;
                else failed.Add($"DisconnectUser {plan.UserName}: {rc}");
            }
            foreach (var key in plan.ConnectionKeys)
            {
                var rc = connections.Disconnect(key);
                if (rc == 0) done.Add(key);
                else failed.Add($"Disconnect {key}: {rc}");
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "ゲートウェイの接続を切断できませんでした（WMI）");
            failed.Add(ex.GetType().Name);
        }
        return new GatewayFinding(ev, GatewayVerdict.Unauthorized, ProtectionMode.Block, done, doneUser, failed);
    }
}

/// <summary>定期の見直しの設定（appsettings の <c>GatewayRecheckMinutes</c>。Z-11 の 5.2）。</summary>
public static class GatewayRecheckSettings
{
    /// <summary>間隔の下限（分）。0 より大きく 1 分未満は 1 分にする。</summary>
    public const double MinMinutes = 1;

    /// <summary>間隔の上限（分。1 日）。</summary>
    public const double MaxMinutes = 1440;

    /// <summary>1 回の見直しで切る（Detect なら知らせる）数の上限。残りは次の見直しで。</summary>
    public const int MaxPerPass = 10;

    /// <summary>
    /// 分の数（小数も可）を間隔にする。空・0 は <see cref="TimeSpan.Zero"/>（しない。既定）。読めない字・負・NaN・無限は Zero で valid が false。
    /// 0 より大きく 1 分未満は 1 分、1440 分より大きいものは 1440 分。
    /// </summary>
    public static TimeSpan Parse(string? text, out bool valid)
    {
        valid = true;
        var t = text?.Trim() ?? "";
        if (t.Length == 0) return TimeSpan.Zero;
        if (!double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out var minutes) || !double.IsFinite(minutes) || minutes < 0)
        {
            valid = false;
            return TimeSpan.Zero;
        }
        if (minutes == 0) return TimeSpan.Zero;
        return TimeSpan.FromMinutes(Math.Clamp(minutes, MinMinutes, MaxMinutes));
    }
}

/// <summary>
/// 定期の見直し（Z-11 の 5.2。<c>GatewayRecheckMinutes</c>。既定はしない）: 間隔ごとに RDG のいまの接続（<see cref="IGatewayConnections.List"/>）を
/// 1 つずつ、つなぐ先の PC の承認で判定し直し（<see cref="GatewayJudge"/> をそのまま使う）、承認のない（期限が過ぎた・取り消された・もとからない）
/// 接続だけを、Block なら <c>Disconnect</c> で 1 つずつ切る（<c>DisconnectUser</c> でまとめては切らない）。Detect なら知らせるだけ。
/// 締め出さない: 承認が読めない（Exment に届かない）・利用者の名前が分からない・つなぐ先が IP のものは判定しない（切らない）。
/// 一度扱った接続（ConnectionKey）は、一覧から消えるまで二度と切ろうとせず、記録も出さない。1 回で扱う数は <paramref name="maxPerPass"/> まで。
/// 最初の見直しは、作ってから 1 間隔のあと。
/// </summary>
internal sealed class GatewayRechecker(
    TimeSpan interval,
    ProtectionMode mode,
    IGatewayConnections connections,
    Func<DateTime> clock,
    Action<string>? eventLog,
    ILogger logger,
    int maxPerPass = GatewayRecheckSettings.MaxPerPass)
{
    private readonly HashSet<string> _handled = new(StringComparer.Ordinal);
    private DateTime? _next;

    public bool Enabled => interval > TimeSpan.Zero;

    /// <summary>
    /// 時が来ていれば 1 回見直す。<paramref name="approvalsFor"/> はつなぐ先の PC の名前から承認の一覧（読めなければ null）。
    /// 見つけた承認のない接続を返す（したことつき）。しないとき（既定・時が来ていない）は WMI も Exment も呼ばない。
    /// </summary>
    public async Task<List<GatewayFinding>> TickAsync(
        Func<string, CancellationToken, Task<IReadOnlyList<ApprovalRecord>?>> approvalsFor, CancellationToken ct)
    {
        if (!Enabled) return [];
        var now = clock();
        _next ??= now + interval;
        if (now < _next.Value) return [];
        _next = now + interval;

        IReadOnlyList<GatewayLiveConnection> live;
        try
        {
            live = connections.List();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "定期の見直し: RD Gateway の接続の一覧を読めませんでした（WMI。何もしません）");
            return [];
        }

        // 一覧から消えた接続は忘れる（同じキーが後で別の接続に使われても見られるように）
        _handled.IntersectWith(live.Select(c => c.ConnectionKey));
        var candidates = live
            .Where(c => c.ConnectionKey.Trim().Length > 0 && !_handled.Contains(c.ConnectionKey))
            .Select(c => (Live: c, Event: Probe(c, now)))
            // 利用者の名前・つなぐ先の名前が分からないものは判定しない（承認も読みに行かない）
            .Where(x => x.Event.UserName.Trim().Length > 0 && x.Event.TargetMachine.Length > 0)
            .ToList();
        if (candidates.Count == 0) return [];

        var approvals = new Dictionary<string, IReadOnlyList<ApprovalRecord>?>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in candidates.Select(x => x.Event.TargetMachine).Distinct(StringComparer.OrdinalIgnoreCase))
            approvals[target] = await approvalsFor(target, ct);

        var findings = new List<GatewayFinding>();
        var skipped = 0;
        foreach (var (c, ev) in candidates)
        {
            if (GatewayJudge.Judge(ev, approvals.GetValueOrDefault(ev.TargetMachine), now) != GatewayVerdict.Unauthorized) continue;
            if (findings.Count >= maxPerPass)
            {
                skipped++; // 扱わずに残す（次の見直しで）
                continue;
            }
            _handled.Add(c.ConnectionKey);
            findings.Add(mode == ProtectionMode.Block ? Disconnect(c, ev) : new GatewayFinding(ev, GatewayVerdict.Unauthorized, mode, [], null, []) { Recheck = true });
        }
        if (skipped > 0)
            logger.LogWarning("定期の見直し: 承認のない接続が多いので {Max} 件だけ扱いました（残り {Skipped} 件は次の見直しで）", maxPerPass, skipped);
        foreach (var f in findings)
        {
            logger.LogWarning("ゲートウェイ: 承認のない接続 {User} from {Addr} to {Resource} → {Action}",
                f.Event.UserName, f.Event.ClientAddress, f.Event.Resource, f.ActionText);
            eventLog?.Invoke($"UnauthorizedConnection\tGatewayNoApproval\tuser={f.Event.UserName}\tfrom={f.Event.ClientAddress}\tto={f.Event.Resource}\t{f.ActionText}");
        }
        return findings;
    }

    private GatewayFinding Disconnect(GatewayLiveConnection c, GatewayConnectionEvent ev)
    {
        List<string> done = [];
        List<string> failed = [];
        try
        {
            var rc = connections.Disconnect(c.ConnectionKey);
            if (rc == 0) done.Add(c.ConnectionKey);
            else failed.Add($"Disconnect {c.ConnectionKey}: {rc}");
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "定期の見直し: ゲートウェイの接続を切断できませんでした（WMI）");
            failed.Add(ex.GetType().Name);
        }
        return new GatewayFinding(ev, GatewayVerdict.Unauthorized, ProtectionMode.Block, done, null, failed) { Recheck = true };
    }

    /// <summary>いまの接続を、判定にかける出来事の形にする（段は Connected）。</summary>
    internal static GatewayConnectionEvent Probe(GatewayLiveConnection c, DateTime now)
    {
        var isIp = IpRange.TryParseSource(c.ClientAddress, out var ip);
        return new GatewayConnectionEvent
        {
            Timestamp = now,
            Stage = GatewayStages.Connected,
            UserName = c.UserName,
            ClientAddress = isIp ? ip.ToString() : c.ClientAddress,
            ClientAddressIsIp = isIp,
            Resource = c.ConnectedResource,
            TargetMachine = GatewayEventParser.TargetMachineName(c.ConnectedResource),
        };
    }
}

/// <summary>RDG の Operational ログから、前に読んだ時刻より新しいものを読む（EventLogReader。Z-16 と同じ読み方）。</summary>
public sealed class GatewayEventReader(ILogger logger)
{
    private DateTime _lastCheck = DateTime.UtcNow;

    public List<GatewayConnectionEvent> GetNewEvents()
    {
        var since = _lastCheck;
        _lastCheck = DateTime.UtcNow;
        var events = new List<GatewayConnectionEvent>();
        try
        {
            var filter = string.Join(" or ", GatewayEventParser.EventIds.Select(id => $"EventID={id}"));
            var query = new EventLogQuery(GatewayEventParser.LogName, PathType.LogName, RdpSessionMonitor.XPath(filter, since));
            using var reader = new EventLogReader(query);
            for (var record = reader.ReadEvent(); record != null; record = reader.ReadEvent())
            {
                using (record)
                {
                    var ev = GatewayEventParser.Parse(record.ToXml());
                    if (ev != null) events.Add(ev);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "RD Gateway のログ（{Log}）の読み取りに失敗", GatewayEventParser.LogName);
        }
        return events;
    }
}

/// <summary>
/// ゲートウェイの役の見回り（<c>Role=Gateway</c> のときだけ。Worker から呼ぶ）。RDG のイベントを読み、events と Exment に出し、
/// Exment の承認（つなぐ先の PC ごと）で判定し、Mode が Block なら WMI で切る。Exment がなければ記録だけ（判定しない）。
/// </summary>
internal sealed class GatewayRoleRunner(ZrgOptions options, IHttpClientFactory httpFactory, ILogger logger, IGatewayConnections? connections = null)
{
    public async Task RunAsync(CancellationToken ct)
    {
        var useExment = !string.IsNullOrEmpty(options.ExmentApiUrl);
        var mode = ProtectionModes.Parse(options.Mode, out var valid);
        if (!valid) logger.LogWarning("Mode の値 {Value} が読めません（Detect か Block）。Detect（通知のみ）で動作します", options.Mode);
        logger.LogInformation("ゲートウェイの役（Role=Gateway）: RD Gateway のイベントを読みます。Mode {Mode}。RDP の Firewall の制御・ZRGMonitor・PolicyCheck はしません", mode);
        if (!useExment)
            logger.LogWarning("ゲートウェイの役: Exment 連携でないので承認で判定できません。記録だけします（切りません）");

        var recheckInterval = GatewayRecheckSettings.Parse(options.GatewayRecheckMinutes, out var recheckValid);
        if (!recheckValid)
            logger.LogWarning("GatewayRecheckMinutes の値 {Value} が読めません（分の数）。定期の見直しはしません", options.GatewayRecheckMinutes);
        if (recheckInterval > TimeSpan.Zero && !useExment)
        {
            logger.LogWarning("ゲートウェイの役: Exment 連携でないので定期の見直し（GatewayRecheckMinutes）はしません");
            recheckInterval = TimeSpan.Zero;
        }
        if (recheckInterval > TimeSpan.Zero)
            logger.LogInformation("ゲートウェイの役: {Minutes} 分ごとにいまの接続を承認で見直します（Mode {Mode}）", recheckInterval.TotalMinutes, mode);

        using var eventLogger = new EventLogger(options.MonitorOutputDir);
        var reader = new GatewayEventReader(logger);
        var wmi = connections ?? new WmiGatewayConnections();
        var handler = new GatewayRoleHandler(mode, wmi, () => DateTime.Now, eventLogger.Log, logger);
        var rechecker = new GatewayRechecker(recheckInterval, mode, wmi, () => DateTime.Now, eventLogger.Log, logger);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var events = reader.GetNewEvents();
                if (events.Count > 0)
                {
                    var approvals = new Dictionary<string, IReadOnlyList<ApprovalRecord>?>(StringComparer.OrdinalIgnoreCase);
                    if (useExment)
                    {
                        foreach (var target in events.Select(e => e.TargetMachine).Where(t => t.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
                            approvals[target] = await FetchApprovals(target, ct);
                    }
                    // まだ読んでいない PC（Block で、その人のほかの接続を見るとき）は null（判定しない＝承認があるものとみなし、まとめては切らない）
                    var findings = handler.Handle(events, t => approvals.GetValueOrDefault(t));
                    if (useExment) await Send(GatewayPayload.Connections(events, Environment.MachineName).Concat(GatewayPayload.Findings(findings, Environment.MachineName)), ct);
                }

                // 定期の見直し（既定はしない。しないときは WMI も Exment も呼ばない）
                if (rechecker.Enabled)
                {
                    var rechecked = await rechecker.TickAsync(FetchApprovals, ct);
                    if (rechecked.Count > 0) await Send(GatewayPayload.Findings(rechecked, Environment.MachineName), ct);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogError(ex, "ゲートウェイの役の見回りでエラー");
            }
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(1, options.PollIntervalSeconds)), ct);
        }
    }

    private async Task<IReadOnlyList<ApprovalRecord>?> FetchApprovals(string target, CancellationToken ct)
    {
        try
        {
            var client = ExmentEvents.CreateClient(httpFactory, options);
            using var response = await client.GetAsync(ExmentEvents.ApprovalsUrl(options.ExmentApiUrl, target), ct);
            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning("Exment から {Target} の承認を読めませんでした: {Status}（判定しません）", target, (int)response.StatusCode);
                return null;
            }
            return await response.Content.ReadFromJsonAsync<List<ApprovalRecord>>(ExmentJson.Options, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Exment から {Target} の承認を読めませんでした（判定しません）", target);
            return null;
        }
    }

    private async Task Send(IEnumerable<object> payload, CancellationToken ct)
    {
        try
        {
            var result = await ExmentEvents.PostAsync(ExmentEvents.CreateClient(httpFactory, options), $"{options.ExmentApiUrl}/zrg/events", payload, ct);
            if (!result.IsSuccessStatusCode) logger.LogWarning("Exment へのゲートウェイの記録の送信に失敗: {Status}", (int)result.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Exment へのゲートウェイの記録の送信に失敗");
        }
    }
}
