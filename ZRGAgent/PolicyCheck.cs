using System.Globalization;
using Microsoft.Win32;

namespace ZRGAgent;

/// <summary>Firewall の受信の規則 1 つ（読むだけ）。</summary>
public sealed record FirewallRuleInfo(
    string Name,
    bool Enabled,
    bool Allow,
    int Protocol,
    string LocalPorts,
    string RemoteAddresses,
    int Profiles,
    string ApplicationName = "",
    string ServiceName = "",
    string AppPackageId = "",
    string Description = "");

/// <summary>この PC の RDP の設定（読んだもの）。読めなかったものは null で、理由は <see cref="ReadErrors"/>。</summary>
public sealed record RdpPolicySnapshot(
    bool? RdpEnabled,
    bool? NlaRequired,
    int? RdpPort,
    IReadOnlyList<FirewallRuleInfo>? InboundRules,
    IReadOnlyDictionary<string, bool>? FirewallEnabledByProfile,
    IReadOnlyList<string> ReadErrors,
    bool? DriveRedirectionAllowed = null);

/// <summary>見つけた違反と、直し方の文。</summary>
public sealed record PolicyViolation(string Id, string Severity, string Title, string Detail, string Remedy);

/// <summary>レジストリを読む部分（読むだけ）。テストでは差しかえる。</summary>
public interface IRegistryReader
{
    /// <summary>HKLM の下の <paramref name="keyPath"/> の <paramref name="name"/>。ないときは null。</summary>
    object? GetValue(string keyPath, string name);
}

/// <summary>Firewall を読む部分（読むだけ）。テストでは差しかえる。</summary>
public interface IFirewallReader
{
    IReadOnlyList<FirewallRuleInfo> ReadInboundRules();

    /// <summary>プロファイル（Domain・Private・Public）ごとに Firewall が有効か。</summary>
    IReadOnlyDictionary<string, bool> ReadProfiles();
}

/// <summary>本物: HKLM を読むだけで開く（書かない）。</summary>
public sealed class WindowsRegistryReader : IRegistryReader
{
    public object? GetValue(string keyPath, string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(keyPath, writable: false);
        return key?.GetValue(name);
    }
}

/// <summary>本物: Windows Firewall の COM（HNetCfg.FwPolicy2）を読むだけ（規則は変えない）。</summary>
public sealed class WindowsFirewallReader : IFirewallReader
{
    private const int NET_FW_RULE_DIR_IN = 1;
    private const int NET_FW_ACTION_ALLOW = 1;

    private static dynamic Policy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    public IReadOnlyList<FirewallRuleInfo> ReadInboundRules()
    {
        var list = new List<FirewallRuleInfo>();
        var policy = Policy();
        foreach (var rule in policy.Rules)
        {
            if ((int)rule.Direction != NET_FW_RULE_DIR_IN) continue;
            list.Add(new FirewallRuleInfo(
                (string?)rule.Name ?? "",
                (bool)rule.Enabled,
                (int)rule.Action == NET_FW_ACTION_ALLOW,
                (int)rule.Protocol,
                (string?)rule.LocalPorts ?? "",
                (string?)rule.RemoteAddresses ?? "",
                (int)rule.Profiles,
                (string?)rule.ApplicationName ?? "",
                (string?)rule.ServiceName ?? "",
                AppPackageId(rule),
                (string?)rule.Description ?? ""));
        }
        return list;
    }

    /// <summary>UWP のアプリの規則のパッケージ（INetFwRule3。ないときは空）。</summary>
    private static string AppPackageId(dynamic rule)
    {
        try
        {
            return (string?)rule.LocalAppPackageId ?? "";
        }
        catch
        {
            return "";
        }
    }

    public IReadOnlyDictionary<string, bool> ReadProfiles()
    {
        var policy = Policy();
        return new Dictionary<string, bool>
        {
            ["Domain"] = (bool)policy.FirewallEnabled[1],
            ["Private"] = (bool)policy.FirewallEnabled[2],
            ["Public"] = (bool)policy.FirewallEnabled[4],
        };
    }
}

/// <summary>レジストリと Firewall から <see cref="RdpPolicySnapshot"/> を作る。グループ ポリシーの値があればそれを使う。</summary>
public sealed class RdpPolicySource(IRegistryReader registry, IFirewallReader firewall)
{
    public const string TerminalServerKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    public const string RdpTcpKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    public const string PolicyKey = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";

    public RdpPolicySnapshot Read()
    {
        var errors = new List<string>();

        bool? rdpEnabled = null, nla = null, driveRedirection = null;
        int? port = null;
        try
        {
            // fDenyTSConnections: 0 = RDP を受ける。グループ ポリシーにあればそちらが勝つ
            var deny = ToInt(registry.GetValue(PolicyKey, "fDenyTSConnections")) ?? ToInt(registry.GetValue(TerminalServerKey, "fDenyTSConnections"));
            rdpEnabled = deny is { } d ? d == 0 : null;
            if (deny == null) errors.Add("fDenyTSConnections が読めない");

            // UserAuthentication: 1 = NLA が要る
            var ua = ToInt(registry.GetValue(PolicyKey, "UserAuthentication")) ?? ToInt(registry.GetValue(RdpTcpKey, "UserAuthentication"));
            nla = ua is { } u ? u != 0 : null;
            if (ua == null) errors.Add("UserAuthentication が読めない");

            port = ToInt(registry.GetValue(RdpTcpKey, "PortNumber"));
            if (port == null) errors.Add("PortNumber が読めない");

            // fDisableCdm: 1 = ドライブのリダイレクトを許さない（Z-09）。値がなければ Windows の既定（許す）
            var cdm = ToInt(registry.GetValue(PolicyKey, "fDisableCdm")) ?? ToInt(registry.GetValue(RdpTcpKey, "fDisableCdm"));
            driveRedirection = cdm is not { } c || c == 0;
        }
        catch (Exception ex)
        {
            errors.Add($"レジストリが読めない（{ex.GetType().Name}）");
        }

        IReadOnlyList<FirewallRuleInfo>? rules = null;
        IReadOnlyDictionary<string, bool>? profiles = null;
        try
        {
            rules = firewall.ReadInboundRules();
            profiles = firewall.ReadProfiles();
        }
        catch (Exception ex)
        {
            errors.Add($"Firewall が読めない（{ex.GetType().Name}）");
        }

        return new RdpPolicySnapshot(rdpEnabled, nla, port, rules, profiles, errors, driveRedirection);
    }

    private static int? ToInt(object? value) => value switch
    {
        int i => i,
        long l => (int)l,
        string s when int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) => v,
        _ => null,
    };
}

/// <summary>この PC の RDP のポリシー違反を見つける（純粋な関数。Z-06）。読むだけで、直さない。</summary>
public static class PolicyChecker
{
    public const int DefaultRdpPort = 3389;
    private const int ProtocolTcp = 6;
    private const int ProtocolAny = 256;

    /// <summary>
    /// 違反を見つける。<paramref name="gateway"/>（Z-11。GatewayAddresses）が空でなければ、P-07（ゲートウェイ以外にも RDP が開いている）も見る。
    /// 空・null なら P-07 は出さない（今のまま）。
    /// </summary>
    public static List<PolicyViolation> Check(RdpPolicySnapshot s, int zrgRdpPort, GatewayList? gateway = null)
    {
        var list = new List<PolicyViolation>();
        // RDP を受けないなら、ほかは問わない
        if (s.RdpEnabled != true) return list;

        if (s.NlaRequired == false)
        {
            list.Add(new("P-01", "高", "NLA（ネットワーク レベル認証）が切れている",
                "UserAuthentication が 0。サインインの前に RDP の画面まで接続できるので、総当たり・脆弱性を突かれやすい",
                "システムのプロパティ → [リモート] で「ネットワーク レベル認証でリモート デスクトップを実行しているコンピューターからのみ接続を許可する」に印を付ける。" +
                "またはグループ ポリシーの「コンピューターの構成 > 管理用テンプレート > Windows コンポーネント > リモート デスクトップ サービス > リモート デスクトップ セッション ホスト > セキュリティ > " +
                "ネットワーク レベル認証を使用したリモート接続にユーザー認証を必要とする」を有効にする"));
        }

        var port = s.RdpPort ?? DefaultRdpPort;
        if (s.InboundRules is { } rules)
        {
            var anyAllow = rules.Where(r => r.Enabled && r.Allow && MatchesRdp(r, port) && IsAnyRemote(r.RemoteAddresses)).ToList();
            // すべてのアドレスを止める規則（ZRG の AutoBlockOnStart の ZRG-RDP-Block など）があれば、block が勝つので開いていない
            var anyBlock = rules.Any(r => r.Enabled && !r.Allow && MatchesRdp(r, port) && IsAnyRemote(r.RemoteAddresses));
            if (anyAllow.Count > 0 && !anyBlock)
            {
                list.Add(new("P-02", "高", "Firewall で RDP がすべてのアドレスに開いている",
                    $"ポート {port} の受信を、リモートのアドレスが Any（すべて）で許可する規則: " +
                    string.Join("、", anyAllow.Take(5).Select(r => $"「{r.Name}」（{ProfileText(r.Profiles)}）"))
                    + (anyAllow.Count > 5 ? $"、ほか {anyAllow.Count - 5} 件" : ""),
                    "セキュリティが強化された Windows Defender ファイアウォール → [受信の規則] → その規則 → [スコープ] で、リモート IP を使うアドレス・範囲だけにする。" +
                    "または、その規則を無効にし、ZRG の whitelist・承認で IP ごとに開ける（受信の既定は「ブロック」なので、規則のない IP は入れない）。" +
                    "Windows の「リモート デスクトップ」の規則なら、appsettings の AutoBlockOnStart を true にすると ZRG が無効にする（サービスを停止すると元に戻す）"));
            }

            // P-07（Z-11）: ゲートウェイを決めているのに、ゲートウェイ以外の IP にも RDP が開いている（Any の規則も含む）
            if (gateway is { IsEmpty: false } && !anyBlock)
            {
                var outside = rules.Where(r => r.Enabled && r.Allow && MatchesRdp(r, port) && !gateway.CoversRemoteAddresses(r.RemoteAddresses)).ToList();
                if (outside.Count > 0)
                {
                    var hasAny = outside.Any(r => IsAnyRemote(r.RemoteAddresses));
                    list.Add(new("P-07", hasAny ? "高" : "中", "ゲートウェイ以外にも RDP が開いている",
                        $"GatewayAddresses（{string.Join("・", gateway.Ranges)}）を決めているが、ポート {port} の受信を、ゲートウェイ以外のアドレスにも許可する規則がある: " +
                        string.Join("、", outside.Take(5).Select(r => $"「{r.Name}」（{(IsAnyRemote(r.RemoteAddresses) ? "すべてのアドレス" : r.RemoteAddresses)}・{ProfileText(r.Profiles)}）"))
                        + (outside.Count > 5 ? $"、ほか {outside.Count - 5} 件" : "")
                        + "。ゲートウェイを通らずに RDP で接続できる（ゲートウェイの前の確認・記録を通らない）",
                        "社外からはゲートウェイだけを通すなら、その規則を無効にするか、[スコープ] のリモート IP をゲートウェイの IP だけにする。" +
                        "Windows の「リモート デスクトップ」の規則なら、appsettings の AutoBlockOnStart を true にすると ZRG が無効にする（サービスを停止すると元に戻す。ゲートウェイの IP には ZRG が開ける）。" +
                        "whitelist・承認で直接接続する IP を開けているときは、その規則（ZRG-RDP-Allow-<IP>）もここに出る。意図したものならそのままでよい（ZRG はどの規則も変更しない）"));
                }
            }
        }

        if (s.FirewallEnabledByProfile is { } profiles && profiles.Where(p => !p.Value).Select(p => p.Key).ToList() is { Count: > 0 } off)
        {
            list.Add(new("P-03", "高", "Firewall が切れているプロファイルがある",
                $"Firewall が無効: {string.Join("・", off)}。そのネットワークでは、規則にかかわらず RDP が誰にでも開く",
                "コントロール パネル → Windows Defender ファイアウォール → [Windows Defender ファイアウォールの有効化または無効化] で、すべてのプロファイルを有効にする"));
        }

        if (port == DefaultRdpPort)
        {
            list.Add(new("P-04", "低", "RDP のポートが 3389 のまま",
                "3389 は総当たりの的になりやすい（ポートを変更しても防御にはならないので、NLA・Firewall の絞り込みと一緒に）",
                $@"HKLM\{RdpPolicySource.RdpTcpKey} の PortNumber を変更し、受信の規則・ZRG の appsettings の RdpPort もそろえてから、PC を再起動する"));
        }

        if (s.RdpPort is { } actual && actual != zrgRdpPort)
        {
            list.Add(new("P-05", "中", "ZRG の RdpPort と RDP のポートが違う",
                $"RDP は {actual} で受けているが、ZRG の RdpPort は {zrgRdpPort}。ZRG の Firewall の規則（閉じる・開ける）が効かない",
                $"appsettings の RdpPort を {actual} にして Restart-Service ZRGAgent"));
        }

        if (s.DriveRedirectionAllowed == true)
        {
            list.Add(new("P-06", "中", "ドライブのリダイレクトが許されている",
                "fDisableCdm が 0（または決まっていない。Windows の既定は許す）。手元の PC のドライブ（\\\\tsclient\\C など）を接続すると、" +
                "そこを通るファイルのコピーは記録されない（ZRG が残すのは、接続したときに見えるドライブの一覧だけ。Z-09）",
                "使わないなら、グループ ポリシーの「コンピューターの構成 > 管理用テンプレート > Windows コンポーネント > リモート デスクトップ サービス > " +
                "リモート デスクトップ セッション ホスト > デバイスとリソースのリダイレクト > ドライブのリダイレクトを許可しない」を有効にする（新しい接続から効く。ZRG は設定を変更しない）"));
        }

        return list;
    }

    /// <summary>
    /// 規則が RDP の受け口（TCP の RDP のポート）にかかるか。LocalPorts は "*"・"3389"・"3389,3390"・"3000-4000" の形。
    /// UWP のアプリにだけ効く規則は除く。プログラムを決めた規則は、svchost.exe（RDP は TermService が svchost の中で受ける）のときだけ。サービスを決めた規則は TermService のときだけ。
    /// </summary>
    public static bool MatchesRdp(FirewallRuleInfo rule, int port)
    {
        if (rule.Protocol is not (ProtocolTcp or ProtocolAny)) return false;
        // UWP のアプリ（パッケージ）にだけ効く規則は RDP にかからない
        if (rule.AppPackageId.Trim().Length > 0) return false;
        var app = rule.ApplicationName.Trim();
        if (app.Length > 0 && !Path.GetFileName(app).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)) return false;
        var service = rule.ServiceName.Trim();
        if (service.Length > 0 && service != "*" && !service.Equals("TermService", StringComparison.OrdinalIgnoreCase)) return false;
        var ports = rule.LocalPorts.Trim();
        if (ports.Length == 0 || ports == "*") return true;
        foreach (var token in ports.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (token == "*") return true;
            var dash = token.IndexOf('-');
            if (dash > 0
                && int.TryParse(token[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out var lo)
                && int.TryParse(token[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var hi))
            {
                if (port >= lo && port <= hi) return true;
            }
            else if (int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p == port)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>リモートのアドレスが「すべて」か（"*"・空・"Any"）。</summary>
    public static bool IsAnyRemote(string remoteAddresses)
    {
        var r = remoteAddresses.Trim();
        return r.Length == 0 || r == "*" || r.Equals("Any", StringComparison.OrdinalIgnoreCase)
            || r.Split(',', StringSplitOptions.TrimEntries).Any(t => t == "*");
    }

    public static string ProfileText(int profiles)
    {
        if ((profiles & 0x7) == 0x7) return "すべてのプロファイル";
        var names = new List<string>();
        if ((profiles & 1) != 0) names.Add("Domain");
        if ((profiles & 2) != 0) names.Add("Private");
        if ((profiles & 4) != 0) names.Add("Public");
        return names.Count == 0 ? "プロファイルなし" : string.Join("・", names);
    }
}

/// <summary>起動のときと一定の間隔で、ポリシー違反を調べて記録する（Z-06）。読むだけで、直さない。</summary>
public sealed class PolicyMonitor(Func<RdpPolicySnapshot> read, int zrgRdpPort, Action<string>? eventLog, ILogger logger, GatewayList? gateway = null)
{
    public PolicyMonitor(RdpPolicySource source, int zrgRdpPort, Action<string>? eventLog, ILogger logger, GatewayList? gateway = null)
        : this(source.Read, zrgRdpPort, eventLog, logger, gateway)
    {
    }

    public DateTime? LastRun { get; private set; }

    /// <summary>前に調べてから <paramref name="intervalMinutes"/> 分たったか。0 以下なら起動のときだけ。</summary>
    public static bool IsDue(DateTime? lastRun, DateTime now, int intervalMinutes) =>
        lastRun == null || (intervalMinutes > 0 && now - lastRun.Value >= TimeSpan.FromMinutes(intervalMinutes));

    public List<PolicyViolation> RunOnce(DateTime now)
    {
        LastRun = now;
        var snapshot = read();
        foreach (var error in snapshot.ReadErrors)
        {
            logger.LogWarning("ポリシーの確認: {Error}", error);
            eventLog?.Invoke($"ポリシーの確認: {error}");
        }

        var violations = PolicyChecker.Check(snapshot, zrgRdpPort, gateway);
        var state = snapshot.RdpEnabled switch { true => "RDP は有効", false => "RDP は無効", null => "RDP が有効か読めない" };
        if (violations.Count == 0)
        {
            logger.LogInformation("ポリシーの確認: 違反なし（{State}）", state);
            eventLog?.Invoke($"ポリシーの確認: 違反なし（{state}）");
        }
        foreach (var v in violations)
        {
            logger.LogWarning("ポリシー違反 {Id}（{Severity}）: {Title}。{Detail}。対処: {Remedy}", v.Id, v.Severity, v.Title, v.Detail, v.Remedy);
            eventLog?.Invoke($"ポリシー違反 {v.Id}（{v.Severity}）: {v.Title}。{v.Detail}。対処: {v.Remedy}");
        }
        return violations;
    }
}
