using System.Globalization;
using System.Xml.Linq;

namespace ZRGAgent;

/// <summary>
/// イベントの XML（EventRecord.ToXml）から <see cref="RdpSessionEvent"/> を作る（純粋な関数。Z-16）。
/// 本文（表示の言語・タブの数）ではなく、EventData・UserData の名前で読む。
/// </summary>
public static class RdpEventParser
{
    private static readonly XNamespace s_event = "http://schemas.microsoft.com/win/2004/08/events/event";

    /// <summary>
    /// セキュリティの 4624（ログオン成功）・4625（ログオン失敗）。ログオンの種類 2（ローカル）・10（RDP）のほかは null。
    /// ユーザーはログオンした人（TargetUserName・TargetDomainName）、接続元は IpAddress。
    /// </summary>
    public static RdpSessionEvent? ParseSecurityLogon(string? xml)
    {
        var root = Parse(xml);
        if (root == null) return null;
        var id = EventId(root);
        if (id is not (4624 or 4625)) return null;

        var data = root.Element(s_event + "EventData")?.Elements(s_event + "Data")
            .Where(d => d.Attribute("Name") != null)
            .GroupBy(d => (string)d.Attribute("Name")!)
            .ToDictionary(g => g.Key, g => g.First().Value.Trim()) ?? [];

        var logonType = data.GetValueOrDefault("LogonType") switch
        {
            "2" => "Local",
            "10" => "RDP",
            _ => null,
        };
        if (logonType == null) return null;

        var result = id == 4624 ? "Success" : "Failed";
        return new RdpSessionEvent
        {
            Timestamp = TimeCreated(root),
            EventType = $"Logon{result}_{logonType}",
            UserName = data.GetValueOrDefault("TargetUserName") ?? "",
            UserDomain = data.GetValueOrDefault("TargetDomainName") ?? "",
            SourceAddress = data.GetValueOrDefault("IpAddress") ?? "",
            EventId = id,
        };
    }

    /// <summary>
    /// TerminalServices-LocalSessionManager/Operational の 21・23・24・25。ほかは null。
    /// UserData の User・SessionID・Address を読む（23 には Address がない）。
    /// </summary>
    public static RdpSessionEvent? ParseLocalSessionManager(string? xml)
    {
        var root = Parse(xml);
        if (root == null) return null;
        var id = EventId(root);
        var type = id switch
        {
            21 => "SessionLogon",
            23 => "SessionLogoff",
            24 => "SessionDisconnect",
            25 => "SessionReconnect",
            _ => null,
        };
        if (type == null) return null;

        // UserData の下の要素（EventXML）は名前空間が "Event_NS" なので、名前空間を見ずにローカル名で探す
        var fields = root.Element(s_event + "UserData")?.Elements().FirstOrDefault()?.Elements()
            .GroupBy(e => e.Name.LocalName)
            .ToDictionary(g => g.Key, g => g.First().Value.Trim()) ?? [];

        return new RdpSessionEvent
        {
            Timestamp = TimeCreated(root),
            EventType = type,
            UserName = fields.GetValueOrDefault("User") ?? "",
            SourceAddress = fields.GetValueOrDefault("Address") ?? "",
            SessionId = int.TryParse(fields.GetValueOrDefault("SessionID"), NumberStyles.None, CultureInfo.InvariantCulture, out var sid) ? sid : 0,
            EventId = id,
        };
    }

    private static XElement? Parse(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) return null;
        try
        {
            var root = XElement.Parse(xml);
            return root.Name == s_event + "Event" ? root : null;
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }
    }

    internal static int EventId(XElement root) =>
        int.TryParse(root.Element(s_event + "System")?.Element(s_event + "EventID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? id
            : -1;

    /// <summary>System/TimeCreated の SystemTime（UTC）を、この PC の時刻にする（前の TimeGenerated と同じ）。</summary>
    internal static DateTime TimeCreated(XElement root)
    {
        var text = (string?)root.Element(s_event + "System")?.Element(s_event + "TimeCreated")?.Attribute("SystemTime");
        return DateTime.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var utc)
            ? DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime()
            : default;
    }
}
