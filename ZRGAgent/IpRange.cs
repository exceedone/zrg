using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace ZRGAgent;

/// <summary>
/// netsh の remoteip に渡す IP・CIDR を確かめて正規化する（Z-17）。
/// ここを通ったものだけを netsh に渡す（any・空白・カンマ・引用符などで、ほかの引数が入ったり誰にでも開いたりしないように）。
/// </summary>
public static partial class IpRange
{
    [GeneratedRegex(@"^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$")]
    private static partial Regex Ipv4Dotted();

    [GeneratedRegex(@"^[0-9A-Fa-f:.]+$")]
    private static partial Regex Ipv6Chars();

    [GeneratedRegex(@"^[0-9]{1,3}$")]
    private static partial Regex PrefixDigits();

    /// <summary>
    /// 正しい IPv4・IPv6・CIDR（IPv4 は /1〜32、IPv6 は /1〜128）なら正規化した字を返す。
    /// CIDR はネットワークのアドレスにそろえ、/32・/128 は IP だけにする。/0（全部に開く）は断る。
    /// </summary>
    public static bool TryNormalize(string? input, out string normalized, out string reason)
    {
        normalized = "";
        if (string.IsNullOrEmpty(input))
        {
            reason = "空です";
            return false;
        }
        if (input.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            reason = "空白が入っています";
            return false;
        }
        if (input.IndexOfAny([',', '"', '\'', '=', ';', '%']) >= 0)
        {
            reason = "使えない字（, \" ' = ; %）が入っています";
            return false;
        }

        var slash = input.IndexOf('/');
        var addressPart = slash < 0 ? input : input[..slash];
        int? prefix = null;
        if (slash >= 0)
        {
            var prefixPart = input[(slash + 1)..];
            if (!PrefixDigits().IsMatch(prefixPart))
            {
                reason = "CIDR の / のあとが数ではありません";
                return false;
            }
            prefix = int.Parse(prefixPart);
        }

        if (!TryParseStrict(addressPart, out var address))
        {
            reason = "IP アドレスの形ではありません";
            return false;
        }

        var maxPrefix = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix is { } p)
        {
            if (p == 0)
            {
                reason = "/0 は全部に開くので断ります";
                return false;
            }
            if (p > maxPrefix)
            {
                reason = $"CIDR の長さは 1〜{maxPrefix} です";
                return false;
            }
        }

        var length = prefix ?? maxPrefix;
        var network = Mask(address, length);
        normalized = length == maxPrefix ? network.ToString() : $"{network}/{length}";
        reason = "";
        return true;
    }

    /// <summary>
    /// 接続元の IP（イベントの IpAddress・Address）を読む（Z-05）。IPv4 を IPv6 に入れた形（::ffff:192.0.2.10）は IPv4 にし、
    /// IPv6 のスコープ（%n）は落とす。IP でない（空・"-"・"LOCAL" など）なら false。
    /// </summary>
    public static bool TryParseSource(string? text, out IPAddress address)
    {
        address = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var t = text.Trim();
        var percent = t.IndexOf('%');
        if (percent >= 0) t = t[..percent];
        if (!IPAddress.TryParse(t, out var parsed)) return false;
        if (parsed.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)) return false;
        address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
        return true;
    }

    /// <summary>
    /// <paramref name="address"/> が <paramref name="range"/>（IP・CIDR。<see cref="TryNormalize"/> で読めるもの）に入るか（Z-05）。
    /// IPv4 と IPv6 は混ぜない（::ffff: の形の IPv4 は IPv4 として比べる）。
    /// </summary>
    public static bool Contains(string range, IPAddress address)
    {
        if (!TryNormalize(range, out var normalized, out _)) return false;
        var slash = normalized.IndexOf('/');
        var network = IPAddress.Parse(slash < 0 ? normalized : normalized[..slash]);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (network.AddressFamily != address.AddressFamily) return false;
        var maxPrefix = network.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = slash < 0 ? maxPrefix : int.Parse(normalized[(slash + 1)..]);
        return Mask(address, prefix).Equals(network);
    }

    private static bool TryParseStrict(string text, out IPAddress address)
    {
        address = IPAddress.None;
        if (text.Contains(':'))
        {
            // IPv6（スコープ ID の % は前で断っている）
            if (!Ipv6Chars().IsMatch(text) || !IPAddress.TryParse(text, out var v6)
                || v6.AddressFamily != AddressFamily.InterNetworkV6) return false;
            address = v6;
            return true;
        }

        // IPv4 は 4 つの数の形だけ。前の 0 も断る（"1"・"1.2.3"・8 進数と読まれうる "010" も IPAddress.TryParse は通すので）
        if (!Ipv4Dotted().IsMatch(text) || !IPAddress.TryParse(text, out var v4)
            || v4.AddressFamily != AddressFamily.InterNetwork) return false;
        address = v4;
        return true;
    }

    private static IPAddress Mask(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - bits));
        }
        return new IPAddress(bytes);
    }
}
