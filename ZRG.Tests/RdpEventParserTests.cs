using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// イベントの XML（EventRecord.ToXml の形）の例で試す（Z-16）。
/// 例の値（PC 名・ユーザー名・IP）は意味のない固定の字（IP は文書用の 192.0.2.0/24・2001:db8::/32）。
/// </summary>
public class RdpEventParserTests
{
    private const string SystemTime = "2026-11-30T00:00:00.1234567Z";
    private static readonly DateTime s_local = new DateTime(2026, 11, 30, 0, 0, 0, DateTimeKind.Utc).AddTicks(1234567).ToLocalTime();

    /// <summary>本文（RenderingInfo）の例。OS の言語で変わるが、読むのは EventData だけ。</summary>
    private const string JaRendering = """
          <RenderingInfo Culture="ja-JP">
            <Message>アカウントが正常にログオンしました。&#13;&#10;&#13;&#10;サブジェクト:&#13;&#10;&#9;アカウント名:&#9;&#9;PC01$&#13;&#10;ログオン情報:&#13;&#10;&#9;ログオン タイプ:&#9;&#9;3</Message>
            <Level>情報</Level>
          </RenderingInfo>
        """;

    private const string EnRendering = """
          <RenderingInfo Culture="en-US">
            <Message>An account was successfully logged on.&#13;&#10;&#13;&#10;Subject:&#13;&#10;&#9;Account Name:&#9;&#9;PC01$&#13;&#10;Logon Information:&#13;&#10;&#9;Logon Type:&#9;&#9;&#9;3</Message>
            <Level>Information</Level>
          </RenderingInfo>
        """;

    private static string Security(int eventId, string logonType, string ipAddress, string rendering = "", string targetUser = "user01") => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{"{54849625-5478-4994-a5ba-3e3b0328c30d}"}" />
            <EventID>{eventId}</EventID>
            <Version>2</Version>
            <Level>0</Level>
            <Task>12544</Task>
            <Keywords>0x8020000000000000</Keywords>
            <TimeCreated SystemTime="{SystemTime}" />
            <EventRecordID>1000</EventRecordID>
            <Channel>Security</Channel>
            <Computer>PC01</Computer>
          </System>
          <EventData>
            <Data Name="SubjectUserSid">S-1-5-18</Data>
            <Data Name="SubjectUserName">PC01$</Data>
            <Data Name="SubjectDomainName">WORKGROUP</Data>
            <Data Name="SubjectLogonId">0x3e7</Data>
            <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
            <Data Name="TargetUserName">{targetUser}</Data>
            <Data Name="TargetDomainName">PC01</Data>
            <Data Name="TargetLogonId">0x1234</Data>
            <Data Name="LogonType">{logonType}</Data>
            <Data Name="LogonProcessName">User32 </Data>
            <Data Name="AuthenticationPackageName">Negotiate</Data>
            <Data Name="WorkstationName">CLIENT01</Data>
            <Data Name="IpAddress">{ipAddress}</Data>
            <Data Name="IpPort">50123</Data>
          </EventData>
        {rendering}
        </Event>
        """;

    private static string LocalSessionManager(int eventId, string userDataInner) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-TerminalServices-LocalSessionManager" Guid="{"{5d896912-022d-40aa-a3a8-4fa5515c76d7}"}" />
            <EventID>{eventId}</EventID>
            <TimeCreated SystemTime="{SystemTime}" />
            <Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel>
            <Computer>PC01</Computer>
          </System>
          <UserData>
            <EventXML xmlns="Event_NS">
              {userDataInner}
            </EventXML>
          </UserData>
        </Event>
        """;

    [Fact]
    public void 成功_RDP()
    {
        var ev = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10"));

        Assert.NotNull(ev);
        Assert.Equal("LogonSuccess_RDP", ev.EventType);
        Assert.Equal("192.0.2.10", ev.SourceAddress);
        Assert.Equal(4624, ev.EventId);
        Assert.Equal(s_local, ev.Timestamp);
        Assert.Equal(DateTimeKind.Local, ev.Timestamp.Kind);
        Assert.Equal(0, ev.SessionId);
    }

    [Fact]
    public void 成功_ローカル()
    {
        var ev = RdpEventParser.ParseSecurityLogon(Security(4624, "2", "127.0.0.1"));

        Assert.NotNull(ev);
        Assert.Equal("LogonSuccess_Local", ev.EventType);
        Assert.Equal("127.0.0.1", ev.SourceAddress);
    }

    [Fact]
    public void 失敗_RDP_IPv6()
    {
        var ev = RdpEventParser.ParseSecurityLogon(Security(4625, "10", "2001:db8::10"));

        Assert.NotNull(ev);
        Assert.Equal("LogonFailed_RDP", ev.EventType);
        Assert.Equal("2001:db8::10", ev.SourceAddress);
        Assert.Equal(4625, ev.EventId);
    }

    [Fact]
    public void ユーザー名はログオンした人()
    {
        // 前の作り（本文で最初の「アカウント名」）はサブジェクトの PC01$ を取っていた。
        var ev = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10"));

        Assert.NotNull(ev);
        Assert.Equal("user01", ev.UserName);
        Assert.Equal("PC01", ev.UserDomain);
    }

    [Fact]
    public void ユーザー名_日本語の名前()
    {
        var ev = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10", targetUser: "利用者一"));

        Assert.NotNull(ev);
        Assert.Equal("利用者一", ev.UserName);
    }

    [Fact]
    public void 日本語と英語のOSの本文のちがいに左右されない()
    {
        var plain = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10"));
        var ja = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10", JaRendering));
        var en = RdpEventParser.ParseSecurityLogon(Security(4624, "10", "192.0.2.10", EnRendering));

        Assert.NotNull(plain);
        foreach (var ev in new[] { ja, en })
        {
            Assert.NotNull(ev);
            Assert.Equal(plain.EventType, ev.EventType);
            Assert.Equal(plain.UserName, ev.UserName);
            Assert.Equal(plain.SourceAddress, ev.SourceAddress);
            Assert.Equal(plain.Timestamp, ev.Timestamp);
        }
    }

    [Theory]
    [InlineData("3")]   // ネットワーク
    [InlineData("5")]   // サービス
    [InlineData("7")]   // ロック解除
    [InlineData("11")]  // キャッシュ
    [InlineData("")]
    public void ほかのログオンの種類は読まない(string logonType)
    {
        Assert.Null(RdpEventParser.ParseSecurityLogon(Security(4624, logonType, "192.0.2.10")));
    }

    [Theory]
    [InlineData(4634)]
    [InlineData(4648)]
    [InlineData(21)]
    public void ほかのイベントIDは読まない(int id)
    {
        Assert.Null(RdpEventParser.ParseSecurityLogon(Security(id, "10", "192.0.2.10")));
    }

    [Fact]
    public void 接続元がないときはそのまま()
    {
        var ev = RdpEventParser.ParseSecurityLogon(Security(4624, "2", "-"));

        Assert.NotNull(ev);
        Assert.Equal("-", ev.SourceAddress);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("<Event")]
    [InlineData("<NotEvent />")]
    [InlineData("<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\" />")]
    public void 壊れたXMLでも落ちない(string? xml)
    {
        Assert.Null(RdpEventParser.ParseSecurityLogon(xml));
        Assert.Null(RdpEventParser.ParseLocalSessionManager(xml));
    }

    [Theory]
    [InlineData(21, "SessionLogon")]
    [InlineData(24, "SessionDisconnect")]
    [InlineData(25, "SessionReconnect")]
    public void セッションのイベント(int id, string type)
    {
        var ev = RdpEventParser.ParseLocalSessionManager(LocalSessionManager(id,
            @"<User>PC01\user01</User><SessionID>3</SessionID><Address>192.0.2.10</Address>"));

        Assert.NotNull(ev);
        Assert.Equal(type, ev.EventType);
        Assert.Equal(@"PC01\user01", ev.UserName);
        Assert.Equal(3, ev.SessionId);
        Assert.Equal("192.0.2.10", ev.SourceAddress);
        Assert.Equal(id, ev.EventId);
        Assert.Equal(s_local, ev.Timestamp);
    }

    [Fact]
    public void セッションのログオフ_接続元がない()
    {
        var ev = RdpEventParser.ParseLocalSessionManager(LocalSessionManager(23, @"<User>PC01\user01</User><SessionID>3</SessionID>"));

        Assert.NotNull(ev);
        Assert.Equal("SessionLogoff", ev.EventType);
        Assert.Equal(3, ev.SessionId);
        Assert.Equal("", ev.SourceAddress);
    }

    [Fact]
    public void セッションのイベント_ローカルの接続元()
    {
        // ローカルのログオンでは Address が「ローカル」（OS の言語の字）。そのまま入れる。
        var ev = RdpEventParser.ParseLocalSessionManager(LocalSessionManager(21,
            @"<User>PC01\user01</User><SessionID>1</SessionID><Address>ローカル</Address>"));

        Assert.NotNull(ev);
        Assert.Equal("ローカル", ev.SourceAddress);
    }

    [Fact]
    public void セッションのイベント_セッションIDが数でない()
    {
        var ev = RdpEventParser.ParseLocalSessionManager(LocalSessionManager(21, "<User>user01</User><SessionID>x</SessionID>"));

        Assert.NotNull(ev);
        Assert.Equal(0, ev.SessionId);
    }

    [Fact]
    public void セッションのほかのイベントは読まない()
    {
        Assert.Null(RdpEventParser.ParseLocalSessionManager(LocalSessionManager(22, "<User>user01</User><SessionID>3</SessionID>")));
    }

    [Fact]
    public void 読むときの条件_時刻はUTCのミリ秒まで()
    {
        var since = new DateTime(2026, 11, 30, 9, 8, 7, 654, DateTimeKind.Utc);

        Assert.Equal(
            "*[System[(EventID=4624 or EventID=4625) and TimeCreated[@SystemTime>'2026-11-30T09:08:07.654Z']]]",
            RdpSessionMonitor.XPath("EventID=4624 or EventID=4625", since));
    }
}
