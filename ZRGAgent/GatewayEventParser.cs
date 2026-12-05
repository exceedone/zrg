using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace ZRGAgent;

/// <summary>
/// RD Gateway（RDG）の 1 つの出来事（Z-11 の 5.2。ゲートウェイの役の ZRGAgent が読む）。
/// 「だれが（<see cref="UserName"/>）・どこから（<see cref="ClientAddress"/>。本当の接続元）・どの PC に（<see cref="Resource"/>）・いつ・どうなったか
/// （<see cref="Stage"/>・<see cref="Reason"/>）」。量・時間は、切れたときのイベントにだけある。
/// </summary>
public sealed record GatewayConnectionEvent
{
    /// <summary>Exment の <c>/zrg/events</c> の event_type。</summary>
    public const string ExmentEventType = "GatewayConnection";

    public DateTime Timestamp { get; init; }

    /// <summary>RDG のイベント ID（200〜311）。</summary>
    public int EventId { get; init; }

    /// <summary>
    /// どの段か: <c>CapAuthorized</c>（200）・<c>CapDenied</c>（201・204・305）・<c>Rejected</c>（203・306）・<c>RapAuthorized</c>（300）・
    /// <c>RapDenied</c>（301・308）・<c>Connected</c>（302）・<c>Disconnected</c>（202・303・307・309）・<c>ConnectFailed</c>（304・311）・
    /// <c>Reauthorized</c>（310）。
    /// </summary>
    public string Stage { get; init; } = "";

    /// <summary>
    /// 理由（切れた理由・断られた理由）。切れた: <c>UserDisconnected</c>（303）・<c>AdminDisconnected</c>（202）・<c>SessionTimeout</c>（307）・
    /// <c>ReauthorizationFailed</c>（309）。断られた: <c>CapPolicy</c>（201）・<c>MaxConnections</c>（203）・<c>NapPolicy</c>（204）・
    /// <c>RapPolicy</c>（301）・<c>ResourceRequirements</c>（308）・<c>ConnectError</c>（304）・<c>AuthMethodNotSupported</c>（305）・
    /// <c>TunnelFailed</c>（306）・<c>DeviceRedirectionNotSupported</c>（311）。ほかは空。
    /// </summary>
    public string Reason { get; init; } = "";

    /// <summary>RDG に入った人（イベントのまま。<c>DOMAIN\user</c> が多い。UPN も来うる）。</summary>
    public string UserName { get; init; } = "";

    /// <summary>本当の接続元（クライアントの IP。正規化したもの。<c>::ffff:</c> の IPv4 は IPv4 に）。IP でなければイベントのまま。</summary>
    public string ClientAddress { get; init; } = "";

    /// <summary><see cref="ClientAddress"/> が IP として読めたか。</summary>
    public bool ClientAddressIsIp { get; init; }

    /// <summary>つなぐ先（イベントのまま。NetBIOS の名前・FQDN・IP）。ない出来事（200 など）は空。</summary>
    public string Resource { get; init; } = "";

    /// <summary>
    /// つなぐ先の PC の名前（Exment の machine_name と合わせる形。<see cref="GatewayEventParser.TargetMachineName"/>）。
    /// FQDN は最初のラベル、大文字にする。IP・空なら空（名前が分からない）。
    /// </summary>
    public string TargetMachine { get; init; } = "";

    /// <summary>認証の方法（200・201 などの %3。NTLM・Cookie など）。</summary>
    public string AuthType { get; init; } = "";

    /// <summary>プロトコル（HTTP・UDP など。XML にあるときだけ）。</summary>
    public string Protocol { get; init; } = "";

    /// <summary>クライアントが送った（RDG が受けた）バイト数。切れたときだけ。</summary>
    public long? BytesTransferred { get; init; }

    /// <summary>クライアントが受けた（RDG が送った）バイト数。切れたときだけ。</summary>
    public long? BytesReceived { get; init; }

    /// <summary>つないでいた秒数。切れたときだけ。</summary>
    public long? DurationSeconds { get; init; }

    /// <summary>CAP の session timeout（分。307・310）。</summary>
    public int? SessionTimeoutMinutes { get; init; }

    /// <summary>エラー（201・301・304 などの %5。XML の ErrorCode）。</summary>
    public string Error { get; init; } = "";

    /// <summary>切れた出来事か。</summary>
    public bool IsDisconnect => Stage == GatewayStages.Disconnected;
}

/// <summary><see cref="GatewayConnectionEvent.Stage"/> の値。</summary>
public static class GatewayStages
{
    public const string CapAuthorized = "CapAuthorized";
    public const string CapDenied = "CapDenied";
    public const string Rejected = "Rejected";
    public const string RapAuthorized = "RapAuthorized";
    public const string RapDenied = "RapDenied";
    public const string Connected = "Connected";
    public const string Disconnected = "Disconnected";
    public const string ConnectFailed = "ConnectFailed";
    public const string Reauthorized = "Reauthorized";
}

/// <summary>
/// RD Gateway の <c>Microsoft-Windows-TerminalServices-Gateway/Operational</c> のイベントの XML（<c>EventRecord.ToXml()</c>）を
/// <see cref="GatewayConnectionEvent"/> にする（純粋な関数。Z-11 の 5.2。Z-16 と同じく本文でなく XML で読む）。
/// <para>
/// 形の根拠: Microsoft の「RD Gateway Server Connections」（Windows Server 2008 R2）の各イベントの文
/// （例 303「The user "%1", on client computer "%2", disconnected from the following network resource: "%4". Before the user disconnected,
/// the client transferred %6 bytes and received %5 bytes. The client session duration was %7 seconds.」）。
/// XML の項目の名前は Microsoft の文書に載っていない。よく見かける名前（UserData の下の要素 Username・IpAddress・AuthType・Resource・
/// BytesReceived・BytesTransfered・SessionDuration・ConnectionProtocol・ErrorCode）で読み、名前が 1 つも合わなければ、文の %1〜%7 の
/// 並び（要素・Data の順）で読む。**いまの版の実物で確かめて直す**（設計メモ の 7 章）。
/// </para>
/// </summary>
public static class GatewayEventParser
{
    public const string LogName = "Microsoft-Windows-TerminalServices-Gateway/Operational";

    /// <summary>読む ID（EventLogReader の XPath に使う）。</summary>
    public static readonly int[] EventIds = [200, 201, 202, 203, 204, 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 310, 311];

    /// <summary>
    /// ID ごとの段・理由と、文の %n の位置（1 から。0 はない）: 利用者・接続元はどれも %1・%2。認証の方法は、文に出ないものも %3 とする
    /// （名前つきの形で AuthType が 3 つ目にあるため）。307・310 だけは %3 がつなぐ先なので、認証の方法はない。
    /// </summary>
    private sealed record Shape(string Stage, string Reason, int Auth = 3, int Resource = 0, int Received = 0, int Transferred = 0,
        int Duration = 0, int Error = 0, int Timeout = 0);

    private static readonly Dictionary<int, Shape> s_shapes = new()
    {
        [200] = new(GatewayStages.CapAuthorized, ""),
        [201] = new(GatewayStages.CapDenied, "CapPolicy", Error: 5),
        [202] = new(GatewayStages.Disconnected, "AdminDisconnected", Resource: 4, Received: 5, Transferred: 6, Duration: 7),
        [203] = new(GatewayStages.Rejected, "MaxConnections"),
        [204] = new(GatewayStages.CapDenied, "NapPolicy", Error: 5),
        [300] = new(GatewayStages.RapAuthorized, "", Resource: 4),
        [301] = new(GatewayStages.RapDenied, "RapPolicy", Resource: 4, Error: 5),
        [302] = new(GatewayStages.Connected, "", Resource: 4),
        [303] = new(GatewayStages.Disconnected, "UserDisconnected", Resource: 4, Received: 5, Transferred: 6, Duration: 7),
        [304] = new(GatewayStages.ConnectFailed, "ConnectError", Resource: 4, Error: 5),
        [305] = new(GatewayStages.CapDenied, "AuthMethodNotSupported", Error: 5),
        [306] = new(GatewayStages.Rejected, "TunnelFailed", Error: 5),
        // 307 の文だけ並びが違う（"%3" が接続先、"%4" 分、送った %5・受けた %6）
        [307] = new(GatewayStages.Disconnected, "SessionTimeout", Auth: 0, Resource: 3, Timeout: 4, Transferred: 5, Received: 6, Duration: 7),
        [308] = new(GatewayStages.RapDenied, "ResourceRequirements", Resource: 5),
        [309] = new(GatewayStages.Disconnected, "ReauthorizationFailed", Resource: 4, Received: 5, Transferred: 6, Duration: 7),
        [310] = new(GatewayStages.Reauthorized, "", Auth: 0, Resource: 3, Timeout: 4),
        [311] = new(GatewayStages.ConnectFailed, "DeviceRedirectionNotSupported", Resource: 4),
    };

    // 名前で読むときの候補（大文字小文字は問わない）。はじめの名前がよく見かけるもの
    private static readonly string[] s_userNames = ["Username", "UserName", "User"];
    private static readonly string[] s_addressNames = ["IpAddress", "ClientAddress", "ClientIpAddress", "ClientIP"];
    private static readonly string[] s_authNames = ["AuthType", "AuthenticationMethod"];
    private static readonly string[] s_resourceNames = ["Resource", "ResourceName", "ConnectedResource"];
    private static readonly string[] s_receivedNames = ["BytesReceived"];
    private static readonly string[] s_transferredNames = ["BytesTransfered", "BytesTransferred", "BytesSent"];
    private static readonly string[] s_durationNames = ["SessionDuration", "Duration"];
    private static readonly string[] s_errorNames = ["ErrorCode", "Error"];
    private static readonly string[] s_timeoutNames = ["SessionTimeout", "Timeout", "TimeoutMinutes"];
    private static readonly string[] s_protocolNames = ["ConnectionProtocol", "Protocol", "ProtocolName"];

    /// <summary>読む XML の上限（字）。RDG の 1 つのイベントは数 KB。これより大きいものは読まない（null）。</summary>
    public const int MaxXmlChars = 64 * 1024;

    /// <summary>1 つの項目の値の上限（字）。長いものは切りつめる（RDG に入る前の利用者の名前など、外から来る字があるため）。</summary>
    public const int MaxValueChars = 512;

    private static readonly XNamespace s_event = "http://schemas.microsoft.com/win/2004/08/events/event";

    /// <summary>XML を読む。RDG の知っている ID でない・壊れている・大きすぎる・利用者も接続元もないものは null。</summary>
    public static GatewayConnectionEvent? Parse(string? xml)
    {
        var root = ParseXml(xml);
        if (root == null) return null;
        var id = RdpEventParser.EventId(root);
        if (!s_shapes.TryGetValue(id, out var shape)) return null;

        var fields = ReadFields(root);
        var byName = fields.Any(f => f.Name != null && Known(f.Name));

        string Get(string[] names, int position)
        {
            if (byName)
            {
                foreach (var n in names)
                {
                    var hit = fields.FirstOrDefault(f => string.Equals(f.Name, n, StringComparison.OrdinalIgnoreCase));
                    if (hit.Name != null) return hit.Value;
                }
                return "";
            }
            return position > 0 && position <= fields.Count ? fields[position - 1].Value : "";
        }

        var user = Get(s_userNames, 1);
        var rawAddress = Get(s_addressNames, 2);
        if (user.Length == 0 && rawAddress.Length == 0) return null;

        var isIp = IpRange.TryParseSource(rawAddress, out var ip);
        var resource = Get(s_resourceNames, shape.Resource);
        return new GatewayConnectionEvent
        {
            Timestamp = RdpEventParser.TimeCreated(root),
            EventId = id,
            Stage = shape.Stage,
            Reason = shape.Reason,
            UserName = user,
            ClientAddress = isIp ? ip.ToString() : rawAddress,
            ClientAddressIsIp = isIp,
            Resource = resource,
            TargetMachine = TargetMachineName(resource),
            AuthType = Get(s_authNames, shape.Auth),
            Protocol = Get(s_protocolNames, 0),
            BytesReceived = Number(Get(s_receivedNames, shape.Received)),
            BytesTransferred = Number(Get(s_transferredNames, shape.Transferred)),
            DurationSeconds = Number(Get(s_durationNames, shape.Duration)),
            SessionTimeoutMinutes = Number(Get(s_timeoutNames, shape.Timeout)) is { } t && t <= int.MaxValue ? (int)t : null,
            Error = Get(s_errorNames, shape.Error),
        };
    }

    /// <summary>
    /// つなぐ先（RDG の Resource）を、Exment の machine_name（ZRG の PC の <c>Environment.MachineName</c>）と合わせる形にする。
    /// <c>pc01.corp.example</c> → <c>PC01</c>、<c>PC01</c> → <c>PC01</c>、<c>pc01:3389</c> → <c>PC01</c>。IP（v4・v6）・空は空（名前が分からない）。
    /// </summary>
    public static string TargetMachineName(string? resource)
    {
        var t = (resource ?? "").Trim();
        if (t.Length == 0) return "";
        if (t.StartsWith('[')) return ""; // [IPv6]:port
        if (IpRange.TryParseSource(t, out _)) return "";
        var colon = t.IndexOf(':');
        if (colon >= 0)
        {
            if (t.IndexOf(':', colon + 1) >= 0) return ""; // IPv6 らしい
            t = t[..colon];
            if (IpRange.TryParseSource(t, out _)) return "";
        }
        t = t.TrimEnd('.');
        var dot = t.IndexOf('.');
        if (dot == 0) return "";
        if (dot > 0) t = t[..dot];
        return t.ToUpperInvariant();
    }

    /// <summary>
    /// イベントの XML を読む（Endpoint の <see cref="RdpEventParser"/> は変えず、ゲートウェイの役ではこちら）。
    /// 大きすぎるもの・DTD のあるもの（実物のイベントにはない。実体の展開で大きくなる）・壊れたものは null。
    /// </summary>
    internal static XElement? ParseXml(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml) || xml.Length > MaxXmlChars) return null;
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaxXmlChars,
        };
        try
        {
            using var text = new StringReader(xml);
            using var reader = XmlReader.Create(text, settings);
            var root = XElement.Load(reader);
            return root.Name == s_event + "Event" ? root : null;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    private static string Clip(string value) => value.Length <= MaxValueChars ? value : value[..MaxValueChars];

    private static bool Known(string name) =>
        new[] { s_userNames, s_addressNames, s_resourceNames, s_authNames, s_receivedNames, s_transferredNames, s_durationNames }
            .Any(list => list.Contains(name, StringComparer.OrdinalIgnoreCase));

    /// <summary>
    /// 値の並び。UserData の下の要素（EventInfo など。名前空間は見ない）の子、なければ EventData の Data（Name があればその名前）。
    /// </summary>
    private static List<(string? Name, string Value)> ReadFields(XElement root)
    {
        var ns = root.Name.Namespace;
        var userData = root.Element(ns + "UserData")?.Elements().FirstOrDefault();
        if (userData != null)
            return userData.Elements().Select(e => ((string?)e.Name.LocalName, Clip(e.Value.Trim()))).ToList();
        var data = root.Element(ns + "EventData")?.Elements(ns + "Data");
        return data?.Select(d => ((string?)d.Attribute("Name")?.Value, Clip(d.Value.Trim()))).ToList() ?? [];
    }

    private static long? Number(string text) =>
        long.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
}
