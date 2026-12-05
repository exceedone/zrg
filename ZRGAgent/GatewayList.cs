using System.Net;
using System.Net.Sockets;

namespace ZRGAgent;

/// <summary>
/// RDP のゲートウェイ（RD Gateway など）の IP・CIDR の一覧（Z-11。appsettings の <c>GatewayAddresses</c>）。
/// ゲートウェイを通ると、この PC から見た接続元はすべてゲートウェイの IP になるので、ここから来た接続は IP でなく利用者で判定する
/// （ゲートウェイの IP を許すと全員を許すことになるため。設計メモ の 5.1）。
/// 書き方は IP か CIDR（<see cref="IpRange.TryNormalize"/> で確かめる。/0 は断る）を <c>,</c>・<c>;</c>・空白で区切る。空なら何もしない（今のまま）。
/// </summary>
public sealed class GatewayList
{
    /// <summary>ゲートウェイの IP に開ける規則（<c>ZRG-RDP-Allow-&lt;IP&gt;</c>）の説明の印。whitelist・承認の規則と分け、承認の掃除では外さない。</summary>
    public const string RuleMark = "ZRG gateway";

    public static readonly GatewayList Empty = new([]);

    private readonly List<string> _ranges;

    private GatewayList(List<string> ranges) => _ranges = ranges;

    /// <summary>正規化したゲートウェイの IP・CIDR。</summary>
    public IReadOnlyList<string> Ranges => _ranges;

    public bool IsEmpty => _ranges.Count == 0;

    /// <summary>設定の字から作る。読めないものは <paramref name="rejected"/>（「字（理由）」）に入れて使わない。</summary>
    public static GatewayList Parse(string? text, out List<string> rejected)
    {
        rejected = [];
        var ranges = new List<string>();
        foreach (var item in (text ?? "").Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (IpRange.TryNormalize(item, out var normalized, out var reason))
            {
                if (!ranges.Contains(normalized)) ranges.Add(normalized);
            }
            else
            {
                rejected.Add($"{item}（{reason}）");
            }
        }
        return ranges.Count == 0 ? Empty : new GatewayList(ranges);
    }

    /// <summary>接続元（イベントの IpAddress・Address）がゲートウェイの IP・CIDR に入るか。IP でなければ false。</summary>
    public bool Contains(string? sourceAddress) =>
        !IsEmpty && IpRange.TryParseSource(sourceAddress, out var ip) && _ranges.Any(r => IpRange.Contains(r, ip));

    /// <summary>その IP・CIDR（正規化したもの）がそのまま一覧にあるか（規則 <c>ZRG-RDP-Allow-&lt;それ&gt;</c> がゲートウェイの規則か）。</summary>
    public bool Lists(string address) =>
        !IsEmpty && IpRange.TryNormalize(address, out var n, out _) && _ranges.Contains(n);

    /// <summary>
    /// Firewall の規則のリモートのアドレス（COM の RemoteAddresses。<c>192.0.2.10/255.255.255.255</c>・<c>10.0.0.0/255.255.255.0</c>・
    /// <c>192.0.2.1-192.0.2.9</c>・<c>2001:db8::/64</c> を <c>,</c> で並べたもの）が、すべてゲートウェイの中か（P-07）。
    /// 「*」・空（すべて）・LocalSubnet などの言葉・読めないものは、ゲートウェイの外とみなす（知らせる側）。
    /// </summary>
    public bool CoversRemoteAddresses(string remoteAddresses)
    {
        if (IsEmpty) return false;
        var tokens = remoteAddresses.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return tokens.Length > 0 && tokens.All(CoversRemoteToken);
    }

    private bool CoversRemoteToken(string token)
    {
        if (!TryParseRemoteToken(token, out var first, out var last)) return false;
        return _ranges.Any(r => IpRange.Contains(r, first) && IpRange.Contains(r, last));
    }

    /// <summary>RemoteAddresses の 1 つを、はじめと終わりの IP にする。読めなければ false。</summary>
    internal static bool TryParseRemoteToken(string token, out IPAddress first, out IPAddress last)
    {
        first = last = IPAddress.None;
        var t = token.Trim();
        if (t.Length == 0 || t == "*") return false;

        var dash = t.IndexOf('-');
        if (dash > 0)
        {
            if (!TryParseIp(t[..dash], out first) || !TryParseIp(t[(dash + 1)..], out last)) return false;
            return first.AddressFamily == last.AddressFamily;
        }

        var slash = t.IndexOf('/');
        if (slash < 0)
        {
            if (!TryParseIp(t, out first)) return false;
            last = first;
            return true;
        }

        if (!TryParseIp(t[..slash], out var address)) return false;
        var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var maskText = t[(slash + 1)..];
        int prefix;
        if (maskText.Length > 0 && maskText.All(char.IsAsciiDigit))
        {
            if (!int.TryParse(maskText, out prefix) || prefix > maxPrefix) return false;
        }
        else if (!TryParseIp(maskText, out var mask) || mask.AddressFamily != address.AddressFamily || !TryMaskToPrefix(mask, out prefix))
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        var low = new byte[bytes.Length];
        var high = new byte[bytes.Length];
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(prefix - i * 8, 0, 8);
            var m = (byte)(0xFF << (8 - bits));
            low[i] = (byte)(bytes[i] & m);
            high[i] = (byte)(bytes[i] | ~m);
        }
        first = new IPAddress(low);
        last = new IPAddress(high);
        return true;
    }

    private static bool TryParseIp(string text, out IPAddress address)
    {
        address = IPAddress.None;
        var t = text.Trim();
        if (t.Length == 0 || !(t.Contains('.') || t.Contains(':'))) return false; // 「LocalSubnet」・数だけ などは IP にしない
        if (!IPAddress.TryParse(t, out var parsed)) return false;
        if (parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return false;
        address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
        return true;
    }

    /// <summary>
    /// ゲートウェイの IP に RDP を開ける（Z-11。<c>ZRG-RDP-Allow-&lt;ゲートウェイ&gt;</c>、説明は <see cref="RuleMark"/>）。開けられなかったものを返す。
    /// 開けるのはゲートウェイの IP だけで、ほかの規則は変えない（ゲートウェイ以外を閉じるのは AutoBlockOnStart。勝手に直さないので P-07 で知らせる）。
    /// </summary>
    public List<string> OpenRules(FirewallService firewall) =>
        _ranges.Where(r => !firewall.AllowRdpForAddress(r, RuleMark)).ToList();

    /// <summary>
    /// 前にゲートウェイとして開けた規則（説明が <see cref="RuleMark"/> の <c>ZRG-RDP-Allow-&lt;IP&gt;</c>）で、いまの一覧にないものを外す
    /// （GatewayAddresses から消したゲートウェイに開いたままにしない）。whitelist にあるもの（<paramref name="isWhitelisted"/>）は外さない。外したものを返す。
    /// </summary>
    public List<string> RemoveStaleRules(IEnumerable<FirewallRuleInfo> rules, FirewallService firewall, Func<string, bool>? isWhitelisted)
    {
        var removed = new List<string>();
        var prefix = FirewallRules.AllowRuleName("");
        foreach (var rule in rules)
        {
            if (rule.Description != RuleMark || !rule.Name.StartsWith(prefix, StringComparison.Ordinal)) continue;
            var raw = rule.Name[prefix.Length..];
            if (!IpRange.TryNormalize(raw, out var address, out _) || address != raw) continue; // ZRG が足した形でない
            if (Lists(address) || isWhitelisted?.Invoke(address) == true || removed.Contains(address)) continue;
            if (firewall.RevokeRdpForAddress(address)) removed.Add(address);
        }
        return removed;
    }

    /// <summary>255.255.255.0 のようなマスクを長さにする。1 の続きでないマスクは false。</summary>
    private static bool TryMaskToPrefix(IPAddress mask, out int prefix)
    {
        prefix = 0;
        var zero = false;
        foreach (var b in mask.GetAddressBytes())
        {
            for (var bit = 7; bit >= 0; bit--)
            {
                var one = (b >> bit & 1) == 1;
                if (one && zero) return false;
                if (one) prefix++;
                else zero = true;
            }
        }
        return true;
    }
}
