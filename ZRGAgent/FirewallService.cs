using System.Diagnostics;
using Microsoft.Extensions.Options;

namespace ZRGAgent;

/// <summary>netsh を動かす部分。テストでは差しかえる（Windows の Firewall に触らない）。</summary>
public interface INetshRunner
{
    (int ExitCode, string Output) Run(string arguments);
}

/// <summary>本物の netsh を起動する。</summary>
public sealed class NetshRunner : INetshRunner
{
    public (int ExitCode, string Output) Run(string arguments)
    {
        using var p = new Process();
        p.StartInfo = new ProcessStartInfo
        {
            FileName = "netsh",
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        p.Start();
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit(10_000);
        return (p.ExitCode, output);
    }
}

/// <summary>Firewall の規則の名前と netsh の引数の組み立て（純粋な関数）。</summary>
public static class FirewallRules
{
    /// <summary>
    /// 前の版の AutoBlockOnStart が足していた「すべてのアドレスを block」の規則（Z-19）。block は allow より強く、
    /// ZRG-RDP-Allow-&lt;IP&gt; も効かなくなるので、いまは足さず、起動のときに見つけたら消す。
    /// </summary>
    public const string LegacyBlockRuleName = "ZRG-RDP-Block";

    public static string AllowRuleName(string remoteAddress) => $"ZRG-RDP-Allow-{remoteAddress}";

    public static string ShowRule(string ruleName) =>
        $"advfirewall firewall show rule name=\"{ruleName}\"";

    /// <summary>remoteAddress は <see cref="IpRange.TryNormalize"/> を通したものを渡す。</summary>
    public static string AddAllowRule(string remoteAddress, int port) =>
        $"advfirewall firewall add rule name=\"{AllowRuleName(remoteAddress)}\" dir=in action=allow protocol=TCP localport={port} remoteip={remoteAddress}";

    /// <summary>説明（Description）つき。説明は <see cref="IsSafeDescription"/> を通ったものだけ（承認の印。Z-08）。</summary>
    public static string AddAllowRule(string remoteAddress, int port, string description) =>
        $"{AddAllowRule(remoteAddress, port)} description=\"{RequireSafe(description)}\"";

    /// <summary>許可の規則の説明を書きかえる（承認の期限が変わったとき・印のない規則に印を付けるとき）。</summary>
    public static string SetAllowRuleDescription(string remoteAddress, string description) =>
        $"advfirewall firewall set rule name=\"{AllowRuleName(remoteAddress)}\" new description=\"{RequireSafe(description)}\"";

    /// <summary>netsh に渡してよい説明か（英数字・空白・<c>:+-=.;</c> だけ。引用符などでほかの引数が入らないように）。</summary>
    public static bool IsSafeDescription(string description) =>
        description.Length is > 0 and <= 200 && description.All(c => char.IsAsciiLetterOrDigit(c) || c is ' ' or ':' or '+' or '-' or '=' or '.' or ';');

    private static string RequireSafe(string description) =>
        IsSafeDescription(description) ? description : throw new ArgumentException($"netsh に渡せない説明です: {description}", nameof(description));

    /// <summary>許可していない接続の IP を閉じる規則の名前（Z-05。Mode が Block のとき）。</summary>
    public static string BlockAddressRuleName(string remoteAddress) => $"ZRG-RDP-Block-{remoteAddress}";

    /// <summary>remoteAddress は <see cref="IpRange.TryNormalize"/> を通したものを渡す。</summary>
    public static string AddBlockRuleForAddress(string remoteAddress, int port) =>
        $"advfirewall firewall add rule name=\"{BlockAddressRuleName(remoteAddress)}\" dir=in action=block protocol=TCP localport={port} remoteip={remoteAddress}";

    public static string DeleteRule(string ruleName) =>
        $"advfirewall firewall delete rule name=\"{ruleName}\"";
}

public sealed class FirewallService(ILogger<FirewallService> logger, IOptions<ZrgOptions> options, INetshRunner netsh)
{
    private readonly int _port = options.Value.RdpPort;
    private readonly HashSet<string> _allowed = [];
    private readonly HashSet<string> _blockedAddresses = [];
    /// <summary>許可の規則に付けた説明（承認の印と期限。Z-08）。</summary>
    private readonly Dictionary<string, string> _descriptions = [];

    /// <summary>
    /// 接続元の IP が、いま許可しているもの（whitelist・Exment の承認。CIDR も）に入るか（Z-05）。
    /// IP として読めないものは false。
    /// </summary>
    public bool IsAllowed(string sourceAddress)
    {
        if (!IpRange.TryParseSource(sourceAddress, out var ip)) return false;
        lock (_allowed)
        {
            return _allowed.Any(range => IpRange.Contains(range, ip));
        }
    }

    /// <summary>いま許可している IP の数（Z-05。Block のときの注意に使う）。</summary>
    public int AllowedCount
    {
        get { lock (_allowed) return _allowed.Count; }
    }

    /// <summary>
    /// 許可していない接続の IP を閉じる（Z-05。Mode が Block のとき）。IP ごとの block の規則は allow の規則より強い。
    /// 閉じた・もう閉じていたら true。
    /// </summary>
    public bool BlockRdpForAddress(string sourceAddress)
    {
        if (!IpRange.TryParseSource(sourceAddress, out var ip)
            || !IpRange.TryNormalize(ip.ToString(), out var address, out var reason))
        {
            logger.LogWarning("RDP の IP ごとの遮断を断りました: {Address}（IP ではありません）", sourceAddress);
            return false;
        }

        lock (_allowed)
        {
            if (_blockedAddresses.Contains(address)) return true;

            var ruleName = FirewallRules.BlockAddressRuleName(address);
            var (showCode, output) = netsh.Run(FirewallRules.ShowRule(ruleName));
            if (showCode == 0 && output.Contains(ruleName))
            {
                _blockedAddresses.Add(address);
                return true;
            }

            var (exitCode, _) = netsh.Run(FirewallRules.AddBlockRuleForAddress(address, _port));
            if (exitCode != 0)
            {
                logger.LogError("RDP の {Address} 遮断の追加に失敗しました (exit {Code})", address, exitCode);
                return false;
            }
            _blockedAddresses.Add(address);
            logger.LogWarning("RDP を {Address} から遮断しました", address);
            return true;
        }
    }

    /// <summary>前の版の「すべてのアドレスを block」の規則（<see cref="FirewallRules.LegacyBlockRuleName"/>）があるか。</summary>
    public bool LegacyBlockRuleExists()
    {
        var (exitCode, output) = netsh.Run(FirewallRules.ShowRule(FirewallRules.LegacyBlockRuleName));
        return exitCode == 0 && output.Contains(FirewallRules.LegacyBlockRuleName);
    }

    /// <summary>前の版の「すべてのアドレスを block」の規則があれば消す（Z-19）。消したら true。</summary>
    public bool RemoveLegacyBlockRule()
    {
        if (!LegacyBlockRuleExists()) return false;
        var (exitCode, _) = netsh.Run(FirewallRules.DeleteRule(FirewallRules.LegacyBlockRuleName));
        if (exitCode == 0) return true;
        logger.LogError("以前のバージョンの {Rule} の削除に失敗しました (exit {Code})", FirewallRules.LegacyBlockRuleName, exitCode);
        return false;
    }

    /// <summary>
    /// IP（CIDR も）ごとに開ける。正しい形のものだけを正規化して netsh に渡す（Z-17）。
    /// 同じ IP の規則はもうあれば足さない（覚えているもの、なければ netsh で見る）。開けた・もう開いていたら true。
    /// <paramref name="description"/> を渡したら、規則の説明をそれにする（足すときに付け、もうある規則は、覚えている説明と違えば書きかえる。承認の印と期限。Z-08）。
    /// </summary>
    public bool AllowRdpForAddress(string remoteAddress, string? description = null)
    {
        if (!IpRange.TryNormalize(remoteAddress, out var address, out var reason))
        {
            logger.LogWarning("RDP の許可を断りました: {Address}（{Reason}）", remoteAddress, reason);
            return false;
        }

        lock (_allowed)
        {
            if (_allowed.Contains(address))
            {
                if (description != null) SetDescription(address, description);
                return true;
            }

            // この動いている間に遮断した IP を許可するときは、遮断の規則を消す（block は allow より強いので）
            if (_blockedAddresses.Remove(address))
            {
                netsh.Run(FirewallRules.DeleteRule(FirewallRules.BlockAddressRuleName(address)));
                logger.LogInformation("RDP の {Address} 遮断を削除しました（許可したため）", address);
            }

            var ruleName = FirewallRules.AllowRuleName(address);
            var (showCode, output) = netsh.Run(FirewallRules.ShowRule(ruleName));
            if (showCode == 0 && output.Contains(ruleName))
            {
                _allowed.Add(address);
                logger.LogInformation("RDP の {Address} 許可はもうあります", address);
                if (description != null) SetDescription(address, description);
                return true;
            }

            var (exitCode, _) = netsh.Run(description == null
                ? FirewallRules.AddAllowRule(address, _port)
                : FirewallRules.AddAllowRule(address, _port, description));
            if (exitCode != 0)
            {
                logger.LogError("RDP の {Address} 許可の追加に失敗しました (exit {Code})", address, exitCode);
                return false;
            }
            _allowed.Add(address);
            if (description != null) _descriptions[address] = description;
            logger.LogInformation("RDP を {Address} に許可しました", address);
            return true;
        }
    }

    /// <summary>許可の規則の説明を書きかえる（覚えている説明と同じなら何もしない）。_allowed の lock の中で呼ぶ。</summary>
    private void SetDescription(string address, string description)
    {
        if (_descriptions.TryGetValue(address, out var current) && current == description) return;
        var (exitCode, _) = netsh.Run(FirewallRules.SetAllowRuleDescription(address, description));
        if (exitCode == 0) _descriptions[address] = description;
        else logger.LogWarning("RDP の {Address} 許可の規則の説明を書きかえられませんでした (exit {Code})", address, exitCode);
    }

    /// <summary>IP ごとの許可を取り消し、覚えていたものを忘れる。正しい形でないものは断る（netsh に渡さない）。</summary>
    public bool RevokeRdpForAddress(string remoteAddress)
    {
        if (!IpRange.TryNormalize(remoteAddress, out var address, out var reason))
        {
            logger.LogWarning("RDP の許可の取り消しを断りました: {Address}（{Reason}）", remoteAddress, reason);
            return false;
        }

        lock (_allowed)
        {
            netsh.Run(FirewallRules.DeleteRule(FirewallRules.AllowRuleName(address)));
            _allowed.Remove(address);
            _descriptions.Remove(address);
        }
        logger.LogInformation("RDP の {Address} 許可を取り消しました", address);
        return true;
    }
}
