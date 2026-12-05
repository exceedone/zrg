using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ZRGAgent;

/// <summary>Exment の API とやりとりする JSON の形（snake_case）。</summary>
internal static class ExmentJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

/// <summary>Exment の <c>/zrg/approvals</c> の 1 件。</summary>
internal sealed class ApprovalRecord
{
    public string Action { get; set; } = "";
    public string UserName { get; set; } = "";
    public string RemoteAddress { get; set; } = "";

    /// <summary>
    /// 承認の期限（Exment の <c>expires_at</c>。ISO 8601）。null・空は期限なし。
    /// 字のまま受け、<see cref="ApprovalExpiry.TryParse"/> で読む（読めない値で一覧ぜんぶが読めなくならないように。数なども字にして受ける）。
    /// </summary>
    [JsonPropertyName("expires_at")]
    [JsonConverter(typeof(AnyTokenAsStringConverter))]
    public string? ExpiresAt { get; set; }

    /// <summary>
    /// 開始期限（Exment の <c>start_by</c>。Z-12 の「いまつなぐ」）。この時までにその IP（ゲートウェイの IP の承認ではその利用者）からログオンがなければ、
    /// <c>expires_at</c> の前でも許可を外す。null・空は開始期限なし（今までと同じ）。読み方は <see cref="ExpiresAt"/> と同じ。
    /// </summary>
    [JsonPropertyName("start_by")]
    [JsonConverter(typeof(AnyTokenAsStringConverter))]
    public string? StartBy { get; set; }
}

/// <summary>JSON の値を、字でなくても（数・true など）そのままの字として受ける。null は null。</summary>
internal sealed class AnyTokenAsStringConverter : JsonConverter<string?>
{
    public override bool HandleNull => true;

    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null) return null;
        if (reader.TokenType == JsonTokenType.String) return reader.GetString();
        using var doc = JsonDocument.ParseValue(ref reader);
        return doc.RootElement.GetRawText();
    }

    public override void Write(Utf8JsonWriter writer, string? value, JsonSerializerOptions options)
    {
        if (value == null) writer.WriteNullValue();
        else writer.WriteStringValue(value);
    }
}

/// <summary>承認の期限（Z-08 の ApprovalExpired）の読み取り。</summary>
public static class ApprovalExpiry
{
    /// <summary>
    /// <c>expires_at</c> を、その PC の時刻（DateTime.Now と同じ Local）にする。null・空白は期限なし（<paramref name="expiresAt"/> が null で true）。
    /// 時差のない時刻（<c>2026-11-30T23:59:00</c>）はその PC の時刻とみなす。日付だけ（<c>2026-11-30</c>）はその日の 23:59:59。
    /// 読めなければ false。
    /// </summary>
    public static bool TryParse(string? text, out DateTime? expiresAt)
    {
        expiresAt = null;
        if (string.IsNullOrWhiteSpace(text)) return true;
        var t = text.Trim();
        if (DateTime.TryParseExact(t, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
        {
            expiresAt = DateTime.SpecifyKind(day.Date.AddDays(1).AddSeconds(-1), DateTimeKind.Local);
            return true;
        }
        // 年から始まり、時刻を含むものだけ（「tomorrow」・数・「11/30」などは断る）
        if (t.Length < 16 || !char.IsAsciiDigit(t[0]) || t[4] != '-' || !t.Contains(':')) return false;
        if (!DateTimeOffset.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var value)) return false;
        expiresAt = value.LocalDateTime;
        return true;
    }

    /// <summary>遅いほう（null は期限なし＝いちばん遅い）。</summary>
    public static DateTime? Later(DateTime? a, DateTime? b) => a == null || b == null ? null : a > b ? a : b;
}

/// <summary>
/// いま有効な承認（allow で、期限が読めて、まだ来ていないもの）。SessionTimeLimiter に渡す。
/// <paramref name="StartBy"/> は開始期限（Z-12。null はなし）。
/// </summary>
public sealed record ApprovalGrant(string UserName, string RemoteAddress, DateTime? ExpiresAt, DateTime? StartBy = null);

/// <summary>開始期限（Z-12）が来て、ログオンがなかったので外した（使わなくした）承認。Exment の <c>ApprovalStartExpired</c> に送る。</summary>
public sealed record ApprovalStartExpiredInfo(string Users, string RemoteAddress, DateTime StartBy, DateTime? ExpiresAt, string Action);

/// <summary>
/// Exment の承認を Firewall に反映する（Z-07）。承認で開けた IP（<c>ZRG-RDP-Allow-&lt;IP&gt;</c>）を覚え、
/// 期限が来たとき（Z-08 の ApprovalExpired）と、一覧から消えたとき（Exment は期限内のものだけを返す）に外す。
/// whitelist にある IP は外さない。
/// <paramref name="gateway"/>（Z-11）の IP・CIDR そのものの承認は、Firewall に触らない（ゲートウェイの規則 <c>ZRG-RDP-Allow-&lt;ゲートウェイ&gt;</c> は
/// 承認の期限・一覧・取消・起動のときの掃除で外さない）。承認は利用者の判定（<see cref="IsUserApproved"/>）には使う。
/// 開始期限（<c>start_by</c>。Z-12）のある承認は、その時までにその IP からのログオン（<see cref="NoteLogons"/>）がなければ外し、
/// そのあとは一覧にあっても使わない（<paramref name="onStartExpired"/> で知らせる）。開始期限のない承認は今までと同じ。
/// <paramref name="requireUser"/>（設定 ApprovalRequiresUser。既定 false）が true のときは、承認の利用者と違う人のログオンを「始めた」と数えない。
/// </summary>
internal sealed class ApprovalHandler(
    FirewallService firewall,
    Func<DateTime> clock,
    Func<string, bool>? isWhitelisted,
    Action<string>? eventLog,
    ILogger logger,
    GatewayList? gateway = null,
    bool requireUser = false,
    Action<ApprovalStartExpiredInfo>? onStartExpired = null)
{
    /// <summary>そのアドレス（正規化したもの）の規則がゲートウェイの規則か（Z-11）。</summary>
    private bool IsGatewayRule(string address) => gateway?.Lists(address) == true;

    /// <summary>いちばん新しい一覧の有効な承認（<see cref="Apply"/> の戻り）。ゲートウェイから来た接続の利用者の判定に使う（Z-11）。</summary>
    private List<ApprovalGrant> _grants = [];

    /// <summary>
    /// その利用者に、いま有効な承認（allow で、期限が読めて、まだ来ていないもの）があるか（Z-11。ゲートウェイから来た接続の判定）。
    /// 承認の remote_address は見ない（本当の接続元はまだ渡ってこない。設計 6 章の 4「それまでは利用者だけで合わせる」）。
    /// 利用者の比べ方は Z-08 と同じ <see cref="SessionTimeLimiter.SameUser"/>。まだ一覧を読めていなければ false。
    /// </summary>
    public bool IsUserApproved(string userName)
    {
        var now = clock();
        return _grants.Any(g => Usable(g, now) && SessionTimeLimiter.SameUser(g.UserName, userName));
    }

    /// <summary>
    /// 直接の接続で、ログオンした人が承認の <c>user_name</c> と合うか（Z-12 の ApprovalRequiresUser。設定が true のときだけ使う）。
    /// 接続元の IP を承認で開けていない（whitelist・ゲートウェイ・承認と関係のない規則）なら null（いままでどおり IP だけで判定する）。
    /// 承認で開けた IP なら、その IP を含む使える承認のどれかの <c>user_name</c> が空（いまの承認との互換。IP だけ）か同じ人なら true。
    /// どれも違う・使える承認が見つからない（前の起動で開け、まだ一覧を読めていないなど）・利用者が分からないなら false（許さない側）。
    /// </summary>
    public bool? CheckApprovalUser(string sourceAddress, string userName)
    {
        if (!IpRange.TryParseSource(sourceAddress, out var ip)) return null;
        if (isWhitelisted?.Invoke(sourceAddress) == true) return null;
        if (!_opened.Keys.Any(a => !IsGatewayRule(a) && IpRange.Contains(a, ip))) return null;
        var now = clock();
        var user = userName.Trim();
        foreach (var g in _grants)
        {
            if (!Usable(g, now) || IsGatewayRule(g.RemoteAddress) || !IpRange.Contains(g.RemoteAddress, ip)) continue;
            if (g.UserName.Trim().Length == 0) return true;
            if (user.Length > 0 && SessionTimeLimiter.SameUser(g.UserName.Trim(), user)) return true;
        }
        return false;
    }

    /// <summary>その承認を、いま使えるか（期限の前で、開始期限がない・まだ来ていない・もうログオンがあった）。</summary>
    private bool Usable(ApprovalGrant g, DateTime now) =>
        (g.ExpiresAt is not { } e || e > now) && StartOk(g, now);

    /// <summary>開始期限の点で使えるか（開始期限がない・まだ来ていない・もうログオンがあった）。</summary>
    private bool StartOk(ApprovalGrant g, DateTime now) =>
        g.StartBy is not { } s || s > now || _started.Contains(StartKey(g.RemoteAddress, g.UserName));

    /// <summary>「始めた」の印の鍵。IP の承認は IP ごと、ゲートウェイの IP の承認は利用者ごと（接続元はみなゲートウェイなので）。</summary>
    private string StartKey(string address, string userName) => IsGatewayRule(address) ? $"{address}\t{userName.Trim()}" : address;

    /// <summary>開始期限のある承認で、もうログオンがあったもの（<see cref="StartKey"/>）。許可を外したときに忘れる。</summary>
    private readonly HashSet<string> _started = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// RDP のログオン（4624 の種類 10・LocalSessionManager の 21・25）を見て、開始期限のある承認を「始めた」にする（Z-12）。
    /// 開始期限の時刻までのログオンだけを数える。<c>requireUser</c> のときは承認の利用者と同じ人（<c>user_name</c> が空の承認は誰でも）だけ。
    /// 始めた IP の規則の説明を <c>; started</c> にする（起動し直しても外さないため）。ポーリングごとに、期限で外す前に呼ぶ。
    /// </summary>
    public void NoteLogons(IEnumerable<RdpSessionEvent> events)
    {
        var now = clock();
        foreach (var ev in events)
        {
            if (ev.EventType is not ("LogonSuccess_RDP" or "SessionLogon" or "SessionReconnect")) continue;
            if (!IpRange.TryParseSource(ev.SourceAddress, out var ip)) continue;
            var at = ev.Timestamp == default ? now : ev.Timestamp;
            var user = ConnectionGuard.UserOf(ev);

            // ゲートウェイから来た接続（Z-11）: 接続元はゲートウェイなので、ゲートウェイの IP の承認を利用者で合わせる
            if (gateway?.Contains(ev.SourceAddress) == true)
            {
                foreach (var g in _grants)
                {
                    if (g.StartBy is not { } s || at > s || !IsGatewayRule(g.RemoteAddress) || !IpRange.Contains(g.RemoteAddress, ip)) continue;
                    if (user.Length == 0 || !SessionTimeLimiter.SameUser(g.UserName, user)) continue;
                    if (_started.Add(StartKey(g.RemoteAddress, g.UserName)))
                        eventLog?.Invoke($"開始: {g.UserName} ({g.RemoteAddress}、ゲートウェイ経由) のログオンがあったので、承認の期限まで使えます");
                }
                continue;
            }

            foreach (var (address, o) in _opened)
            {
                if (o.StartBy is not { } s || at > s || _started.Contains(address) || IsGatewayRule(address) || !IpRange.Contains(address, ip)) continue;
                if (requireUser && !_grants.Any(g => g.RemoteAddress == address
                        && (g.UserName.Trim().Length == 0 || (user.Length > 0 && SessionTimeLimiter.SameUser(g.UserName.Trim(), user)))))
                    continue;
                _started.Add(address);
                if (isWhitelisted?.Invoke(address) != true)
                    firewall.AllowRdpForAddress(address, RuleDescription(o.ExpiresAt, o.StartBy, started: true));
                eventLog?.Invoke($"開始: {o.Users} ({address}) から {user} のログオンがあったので、承認の期限まで開けておきます");
                logger.LogInformation("開始: {Users} ({Addr}) から {User} のログオンがあったので、承認の期限まで開けておきます", o.Users, address, user);
            }
        }
    }

    private sealed class Opened
    {
        public DateTime? ExpiresAt { get; set; }
        /// <summary>開始期限（Z-12。null はなし）。同じ IP に承認がいくつかあるときは遅いほう（なしがあればなし）。</summary>
        public DateTime? StartBy { get; set; }
        public string Users { get; set; } = "";
    }

    /// <summary>承認で開けた IP（正規化したもの）と、その期限（いちばん遅いもの。null は期限なし）。</summary>
    private readonly Dictionary<string, Opened> _opened = [];
    /// <summary>同じ知らせを 1 度だけ出すため（読めない期限・取り消し）。</summary>
    private readonly HashSet<string> _noticed = [];

    /// <summary>承認で開けている IP（テスト・ログ用）。</summary>
    public IReadOnlyCollection<string> OpenedAddresses => _opened.Keys;

    /// <summary>承認で足した規則の説明の印。この印のない <c>ZRG-RDP-Allow-*</c>（whitelist・前の版・手で作ったもの）は、承認の期限・一覧では外さない。</summary>
    public const string RuleMark = "ZRG approval";

    /// <summary>
    /// 規則の説明（例 <c>ZRG approval; expires=2026-11-30T23:59:59+09:00</c>、期限なしは <c>expires=none</c>）。
    /// 開始期限（Z-12）があれば、<c>; startby=…</c> を、ログオンがあったらさらに <c>; started</c> を足す（netsh に渡せる字だけにするため _ を使わない）（起動し直したときに読む）。
    /// 開始期限がなければ今までと同じ形。
    /// </summary>
    public static string RuleDescription(DateTime? expiresAt, DateTime? startBy = null, bool started = false) =>
        $"{RuleMark}; expires={(expiresAt is { } e ? Iso(e) : "none")}{(startBy is { } s ? $"; startby={Iso(s)}{(started ? "; started" : "")}" : "")}";

    private static string Iso(DateTime t) =>
        new DateTimeOffset(DateTime.SpecifyKind(t, DateTimeKind.Local)).ToString("yyyy-MM-ddTHH:mm:sszzz", CultureInfo.InvariantCulture);

    /// <summary>説明から、承認の印があるかと期限（null は期限なし）を読む。印がない・期限が読めないなら false。</summary>
    public static bool TryParseRuleDescription(string? description, out DateTime? expiresAt) =>
        TryParseRuleDescription(description, out expiresAt, out _, out _);

    /// <summary>
    /// 説明から、承認の印・期限・開始期限（Z-12。null はなし）・もう始めたか（<c>; started</c>）を読む。
    /// 印がない・期限か開始期限が読めない・知らない続きがあるなら false。
    /// </summary>
    public static bool TryParseRuleDescription(string? description, out DateTime? expiresAt, out DateTime? startBy, out bool started)
    {
        expiresAt = null;
        startBy = null;
        started = false;
        const string prefix = RuleMark + "; expires=";
        if (description == null || !description.StartsWith(prefix, StringComparison.Ordinal)) return false;
        var parts = description[prefix.Length..].Split(';');
        var value = parts[0].Trim();
        if (value != "none" && !(ApprovalExpiry.TryParse(value, out expiresAt) && expiresAt != null)) return false;
        foreach (var raw in parts.Skip(1))
        {
            var part = raw.Trim();
            if (part == "started")
            {
                started = true;
            }
            else if (part.StartsWith("startby=", StringComparison.Ordinal))
            {
                if (!ApprovalExpiry.TryParse(part["startby=".Length..], out startBy) || startBy == null) return false;
            }
            else
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// 起動のとき（はじめの一覧を読む前）に、Firewall にある承認の規則（名前が <c>ZRG-RDP-Allow-&lt;IP&gt;</c> で、説明に <see cref="RuleMark"/> があるもの）を、
    /// 前に開けたものとして覚える。サービスを止めている間に期限が来た・取り消されたものを外すため:
    /// 期限が過ぎたものは <see cref="RemoveExpired"/> で（Exment が読めなくても）、一覧にないものは、はじめて一覧を読めたときに <see cref="Apply"/> で外す。
    /// 期限内・期限なしのものは、許可したものとして数える。印のない規則・whitelist の IP の規則は覚えない（外さない。印のないものは警告を 1 度）。覚えた数を返す。
    /// </summary>
    public int LoadRules(IEnumerable<FirewallRuleInfo> rules)
    {
        var now = clock();
        var prefix = FirewallRules.AllowRuleName("");
        var count = 0;
        var unmarked = new List<string>();
        foreach (var rule in rules)
        {
            if (!rule.Name.StartsWith(prefix, StringComparison.Ordinal)) continue;
            var raw = rule.Name[prefix.Length..];
            if (!IpRange.TryNormalize(raw, out var address, out _) || address != raw) continue; // ZRG が足した形でない
            if (isWhitelisted?.Invoke(address) == true || _opened.ContainsKey(address)) continue;
            // ゲートウェイの規則（いまの一覧にあるもの・ゲートウェイの印のもの）は承認の掃除で外さない（Z-11）
            if (IsGatewayRule(address) || rule.Description == GatewayList.RuleMark) continue;
            if (!TryParseRuleDescription(rule.Description, out var expires, out var startBy, out var started))
            {
                unmarked.Add(address);
                continue;
            }
            _opened[address] = new Opened { ExpiresAt = expires, StartBy = startBy, Users = "前回の起動で開けたもの" };
            if (started) _started.Add(address);
            count++;
            // いまある規則を、許可したものとして数える（期限・開始期限が過ぎたものは数えない。RemoveExpired ですぐ外す）
            var startExpired = startBy is { } s && s <= now && !started;
            if ((expires is not { } e || e > now) && !startExpired) firewall.AllowRdpForAddress(address);
        }
        if (unmarked.Count > 0)
        {
            eventLog?.Invoke($"承認の印のない ZRG-RDP-Allow の規則 {unmarked.Count} 件は、承認の期限・一覧では削除しません: {string.Join(", ", unmarked)}");
            logger.LogWarning("承認の印のない ZRG-RDP-Allow の規則 {Count} 件は、承認の期限・一覧では削除しません（以前のバージョン・whitelist・手動で作成したもの。不要なら管理者が削除する。いまの承認にあれば印を付けます）: {List}",
                unmarked.Count, string.Join(", ", unmarked));
        }
        return count;
    }

    /// <summary>
    /// 一覧を反映する。allow で IP があり、期限が読めてまだ来ていないものは開け、revoke は（同じ IP に有効な allow がなければ）閉じる。
    /// 前に開けて、今度の一覧に有効な allow がない IP も閉じる。いま有効な承認を返す。
    /// <c>expires_at</c> が読めない承認は使わない（期限のない許可にしないため。警告は 1 度）。
    /// </summary>
    public List<ApprovalGrant> Apply(IEnumerable<ApprovalRecord> approvals)
    {
        var now = clock();
        var grants = new List<ApprovalGrant>();
        var valid = new Dictionary<string, Opened>();
        var revokes = new List<ApprovalRecord>();
        var startExpired = new List<ApprovalGrant>();

        foreach (var a in approvals)
        {
            if (a.Action == "allow" && !string.IsNullOrEmpty(a.RemoteAddress))
            {
                if (!IpRange.TryNormalize(a.RemoteAddress, out var address, out _))
                {
                    firewall.AllowRdpForAddress(a.RemoteAddress); // 断って理由をログに出す（netsh には渡さない。Z-17）
                    eventLog?.Invoke($"承認を反映できません: {a.UserName} ({a.RemoteAddress})");
                    continue;
                }
                if (!ApprovalExpiry.TryParse(a.ExpiresAt, out var expires))
                {
                    if (_noticed.Add($"bad\t{a.UserName}\t{address}\t{a.ExpiresAt}"))
                    {
                        eventLog?.Invoke($"承認の期限が読めません: {a.UserName} ({address}) expires_at={a.ExpiresAt} → この承認は使いません");
                        logger.LogWarning("承認の期限が読めません: {User} ({Addr}) expires_at={Value}。この承認は使いません", a.UserName, address, a.ExpiresAt);
                    }
                    continue;
                }
                // 開始期限（Z-12）が読めない承認も使わない（開始期限のない許可にしないため）
                if (!ApprovalExpiry.TryParse(a.StartBy, out var startBy))
                {
                    if (_noticed.Add($"badstart\t{a.UserName}\t{address}\t{a.StartBy}"))
                    {
                        eventLog?.Invoke($"承認の開始期限が読めません: {a.UserName} ({address}) start_by={a.StartBy} → この承認は使いません");
                        logger.LogWarning("承認の開始期限が読めません: {User} ({Addr}) start_by={Value}。この承認は使いません", a.UserName, address, a.StartBy);
                    }
                    continue;
                }
                if (expires is { } e && e <= now) continue; // もう期限が来ている（Exment の時計とのずれ）。開けない
                var grant = new ApprovalGrant(a.UserName, address, expires, startBy);
                if (!StartOk(grant, now))
                {
                    // 開始期限までにログオンがなかった: 一覧にあっても使わない（開けていれば下で外す）
                    startExpired.Add(grant);
                    continue;
                }
                grants.Add(grant);
                if (valid.TryGetValue(address, out var v))
                {
                    v.ExpiresAt = ApprovalExpiry.Later(v.ExpiresAt, expires);
                    v.StartBy = ApprovalExpiry.Later(v.StartBy, startBy);
                    v.Users = $"{v.Users}, {a.UserName}";
                }
                else
                {
                    valid[address] = new Opened { ExpiresAt = expires, StartBy = startBy, Users = a.UserName };
                }
            }
            else if (a.Action == "revoke" && !string.IsNullOrEmpty(a.RemoteAddress))
            {
                revokes.Add(a);
            }
        }

        _grants = grants;
        foreach (var (address, v) in valid)
        {
            // ゲートウェイの IP そのものの承認: 規則はゲートウェイのもの（いつも開いている）なので、開け閉めしない。利用者の判定にだけ使う（Z-11）
            if (IsGatewayRule(address))
            {
                if (_noticed.Add($"gateway\t{v.Users}\t{address}"))
                {
                    eventLog?.Invoke($"承認: {v.Users} ({address}) → ゲートウェイの IP なので Firewall は変更せず、利用者で判定します");
                    logger.LogInformation("承認: {User} ({Addr}) はゲートウェイの IP なので Firewall は変更せず、利用者で判定します", v.Users, address);
                }
                continue;
            }
            var known = _opened.TryGetValue(address, out var before);
            // 規則の説明に承認の印と期限を残す（起動し直したとき・Exment が読めないときに、期限で外すため）。whitelist の IP の規則には付けない
            // 開始期限（Z-12）があれば、それも残す（ログオンがあったものは started）
            var description = isWhitelisted?.Invoke(address) == true ? null : RuleDescription(v.ExpiresAt, v.StartBy, _started.Contains(address));
            if (!firewall.AllowRdpForAddress(address, description))
            {
                eventLog?.Invoke($"承認を反映できません: {v.Users} ({address})");
                continue;
            }
            _opened[address] = v;
            _startNotified.Remove(address);
            if (known && before!.ExpiresAt == v.ExpiresAt && before.StartBy == v.StartBy) continue; // 変わらないものは毎回書かない
            var until = (v.ExpiresAt is { } x ? $"（期限 {x:yyyy-MM-dd HH:mm}）" : "")
                + (v.StartBy is { } sb && !_started.Contains(address) ? $"（開始期限 {sb:yyyy-MM-dd HH:mm}）" : "");
            eventLog?.Invoke($"承認: {v.Users} ({address}) → RDP 許可{until}");
            logger.LogInformation("承認: {User} ({Addr}) → RDP 許可{Until}", v.Users, address, until);
        }

        foreach (var a in revokes)
        {
            var normalized = IpRange.TryNormalize(a.RemoteAddress, out var n, out _) ? n : a.RemoteAddress;
            if (valid.ContainsKey(normalized)) continue; // 同じ IP に有効な allow がある（あとの承認）
            var wasOpen = _opened.Remove(normalized);
            if (isWhitelisted?.Invoke(normalized) == true || IsGatewayRule(normalized)) continue;
            if (firewall.RevokeRdpForAddress(a.RemoteAddress))
            {
                // Exment は取り消しを 24 時間返すので、書くのは開けていたときと、はじめて見たときだけ
                if (wasOpen || _noticed.Add($"revoke\t{a.UserName}\t{normalized}"))
                {
                    eventLog?.Invoke($"取消: {a.UserName} ({a.RemoteAddress}) → RDP 許可取消");
                    logger.LogInformation("取消: {User} ({Addr}) → RDP 許可取消", a.UserName, a.RemoteAddress);
                }
            }
            else
            {
                eventLog?.Invoke($"取消を反映できません: {a.UserName} ({a.RemoteAddress})");
            }
        }

        foreach (var address in _opened.Keys.Where(k => !valid.ContainsKey(k)).ToList())
        {
            var o = _opened[address];
            if (o.ExpiresAt is { } e && e <= now) Close(address, o, ExpiredText);
            else if (startExpired.Any(g => g.RemoteAddress == address)) CloseStartExpired(address, o);
            else Close(address, o, "承認が一覧からなくなった");
        }

        // 開けていない（開始期限が来てから、はじめて見た・もう外した）ものは、知らせを 1 度だけ
        foreach (var g in startExpired)
        {
            if (!_noticed.Add($"startexpired\t{g.UserName}\t{g.RemoteAddress}\t{g.StartBy:o}")) continue;
            if (IsGatewayRule(g.RemoteAddress))
            {
                eventLog?.Invoke($"{StartExpiredText}: {g.UserName} ({g.RemoteAddress}、ゲートウェイの IP) → この承認は使いません");
                onStartExpired?.Invoke(new ApprovalStartExpiredInfo(g.UserName, g.RemoteAddress, g.StartBy!.Value, g.ExpiresAt, "この承認は使いません（ゲートウェイの IP なので Firewall は変更しません）"));
            }
            else if (!_startNotified.Contains(g.RemoteAddress))
            {
                eventLog?.Invoke($"{StartExpiredText}: {g.UserName} ({g.RemoteAddress}) → この承認は使いません（RDP 許可は開けません）");
                onStartExpired?.Invoke(new ApprovalStartExpiredInfo(g.UserName, g.RemoteAddress, g.StartBy!.Value, g.ExpiresAt, "この承認は使いません（RDP 許可は開けません）"));
            }
        }
        return grants;
    }

    private const string ExpiredText = "承認の期限が来た";
    private const string StartExpiredText = "承認の開始期限が来た（ログオンがなかった）";

    /// <summary>開始期限で外して、もう知らせた IP（Apply で同じ承認をまた見たときに、2 度知らせないため）。</summary>
    private readonly HashSet<string> _startNotified = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// ポーリングごとに呼ぶ。期限が来た承認の IP を閉じる（Exment につながらないときも、期限で閉じるため）。
    /// 開始期限（Z-12）までにログオンがなかった承認の IP も閉じる。閉じた IP を返す。
    /// </summary>
    public List<string> RemoveExpired()
    {
        var now = clock();
        var expired = _opened.Where(p => p.Value.ExpiresAt is { } e && e <= now).ToList();
        foreach (var (address, o) in expired) Close(address, o, ExpiredText);
        var notStarted = _opened.Where(p => p.Value.StartBy is { } s && s <= now && !_started.Contains(p.Key) && !IsGatewayRule(p.Key)).ToList();
        foreach (var (address, o) in notStarted) CloseStartExpired(address, o);
        return expired.Concat(notStarted).Select(p => p.Key).ToList();
    }

    /// <summary>開始期限までにログオンがなかったので閉じ、知らせる（Z-12 の ApprovalStartExpired）。</summary>
    private void CloseStartExpired(string address, Opened o)
    {
        var result = Close(address, o, StartExpiredText);
        _startNotified.Add(address);
        if (o.StartBy is { } s) onStartExpired?.Invoke(new ApprovalStartExpiredInfo(o.Users, address, s, o.ExpiresAt, result));
    }

    /// <summary>許可を外し（whitelist・ゲートウェイの規則は外さない）、したことの短い文を返す。</summary>
    private string Close(string address, Opened o, string why)
    {
        _opened.Remove(address);
        _started.Remove(address);
        var until = o.ExpiresAt is { } x ? $" 期限 {x:yyyy-MM-dd HH:mm}" : "";
        if (IsGatewayRule(address))
        {
            eventLog?.Invoke($"{why}: {o.Users} ({address}){until} → ゲートウェイの IP なので RDP 許可は削除しません");
            return "RDP 許可は外さない（ゲートウェイの IP）";
        }
        if (isWhitelisted?.Invoke(address) == true)
        {
            eventLog?.Invoke($"{why}: {o.Users} ({address}){until} → whitelist にあるので RDP 許可は削除しません");
            logger.LogInformation("{Why}: {User} ({Addr}){Until}。whitelist にあるので RDP 許可は削除しません", why, o.Users, address, until);
            return "RDP 許可は外さない（whitelist にある）";
        }
        if (firewall.RevokeRdpForAddress(address))
        {
            eventLog?.Invoke($"{why}: {o.Users} ({address}){until} → RDP 許可を削除しました");
            logger.LogInformation("{Why}: {User} ({Addr}){Until}。RDP 許可を削除しました", why, o.Users, address, until);
            return "RDP 許可を削除した";
        }
        else
        {
            eventLog?.Invoke($"{why}: {o.Users} ({address}){until} → RDP 許可を削除できません");
            return "RDP 許可を削除できなかった";
        }
    }
}
