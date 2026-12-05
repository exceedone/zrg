using System.Diagnostics.Eventing.Reader;
using System.Globalization;

namespace ZRGAgent;

public sealed class RdpSessionEvent
{
    public DateTime Timestamp { get; init; }
    public string EventType { get; init; } = "";
    public string UserName { get; init; } = "";
    /// <summary>ログオンした人のドメイン（4624・4625 の TargetDomainName）。Exment には送っていない。</summary>
    public string UserDomain { get; init; } = "";
    public string SourceAddress { get; init; } = "";
    public int SessionId { get; init; }
    public int EventId { get; init; }
}

public sealed class RdpSessionMonitor(ILogger<RdpSessionMonitor> logger)
{
    private const string LocalSessionManagerLog = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

    private DateTime _lastCheck = DateTime.UtcNow;

    public List<RdpSessionEvent> GetNewEvents()
    {
        var events = new List<RdpSessionEvent>();
        var since = _lastCheck;
        _lastCheck = DateTime.UtcNow;

        // 4624=ログオン成功, 4625=ログオン失敗
        Read(events, "Security", "EventID=4624 or EventID=4625", since, RdpEventParser.ParseSecurityLogon, "Security");
        Read(events, LocalSessionManagerLog, "EventID=21 or EventID=23 or EventID=24 or EventID=25", since,
            RdpEventParser.ParseLocalSessionManager, "TerminalServices");
        return events;
    }

    /// <summary>
    /// ログから since より新しいイベントを、新しい順に読む（Z-16。本文ではなく XML で読む）。
    /// 前の作り（classic の EventLog）は LocalSessionManager のチャネルを開けなかった。
    /// </summary>
    private void Read(List<RdpSessionEvent> events, string logName, string idFilter, DateTime since,
        Func<string, RdpSessionEvent?> parse, string label)
    {
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, XPath(idFilter, since)) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            for (var record = reader.ReadEvent(); record != null; record = reader.ReadEvent())
            {
                using (record)
                {
                    var ev = parse(record.ToXml());
                    if (ev != null) events.Add(ev);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "{Label} ログの読み取りに失敗", label);
        }
    }

    internal static string XPath(string idFilter, DateTime sinceUtc) =>
        $"*[System[({idFilter}) and TimeCreated[@SystemTime>'{sinceUtc.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture)}']]]";
}
