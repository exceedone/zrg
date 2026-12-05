using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// 2026-12-04 試しの VM（Server 2016、RD ゲートウェイ）で、ゲートウェイ経由でつないだときの本物の接続のイベント（<c>EventRecord.ToXml()</c>）。
/// 利用者・接続元・つなぐ先・コンピューターの名前は置きかえてある（CORP\user1、198.51.100.7、PC01）。200・201・202・300・301・302・303・307 を 1 件ずつ。
/// 確かめること: パーサーが名前（UserData の下の Username・IpAddress・Resource・BytesReceived・BytesTransfered〈Windows の綴り〉・SessionDuration・
/// SessionTimeout・ConnectionProtocol・ErrorCode）で読み、段・理由・数が本文（Message）と合う。202・303 の本文は「送った → 受けた」の順で、
/// %n の並び（受けた %5・送った %6）と逆なので、名前で読めていることを数で確かめる（202 の本文「transferred 156697 bytes and received 1001198 bytes」）。
/// </summary>
public class GatewayRealConnectionEventsTests
{
    private static readonly string[] s_events =
    [
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>200</EventID><Version>0</Version><Level>4</Level><Task>2</Task><Opcode>30</Opcode><Keywords>0x4020000001000000</Keywords><TimeCreated SystemTime='2026-12-03T19:03:13.214455100Z'/><EventRecordID>32</EventRecordID><Correlation ActivityID='{F86A0257-BB23-4AFF-9DFC-CB52485A0000}'/><Execution ProcessID='3484' ThreadID='5152'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType>NTLM</AuthType><Resource></Resource><ConnectionProtocol>HTTP</ConnectionProtocol><ErrorCode>0</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>201</EventID><Version>0</Version><Level>2</Level><Task>2</Task><Opcode>30</Opcode><Keywords>0x4010000001000000</Keywords><TimeCreated SystemTime='2026-12-03T17:30:08.817704500Z'/><EventRecordID>27</EventRecordID><Correlation ActivityID='{3F7D995B-530F-43DE-AB22-4484E7EF0000}'/><Execution ProcessID='3484' ThreadID='6460'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType>NTLM</AuthType><Resource></Resource><ConnectionProtocol>HTTP</ConnectionProtocol><ErrorCode>23003</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>202</EventID><Version>0</Version><Level>4</Level><Task>3</Task><Opcode>43</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T17:27:10.950700100Z'/><EventRecordID>25</EventRecordID><Correlation/><Execution ProcessID='3484' ThreadID='6460'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType></AuthType><Resource>PC01</Resource><BytesReceived>1001198</BytesReceived><BytesTransfered>156697</BytesTransfered><SessionDuration>34</SessionDuration><ConnectionProtocol></ConnectionProtocol><ErrorCode>1236</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>300</EventID><Version>0</Version><Level>4</Level><Task>5</Task><Opcode>30</Opcode><Keywords>0x4020000001000000</Keywords><TimeCreated SystemTime='2026-12-03T19:03:17.833932200Z'/><EventRecordID>39</EventRecordID><Correlation ActivityID='{F86A0257-BB23-4AFF-9DFC-CB52485A0000}'/><Execution ProcessID='3484' ThreadID='804'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType></AuthType><Resource>PC01</Resource><ConnectionProtocol></ConnectionProtocol><ErrorCode>0</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>301</EventID><Version>0</Version><Level>2</Level><Task>5</Task><Opcode>30</Opcode><Keywords>0x4010000001000000</Keywords><TimeCreated SystemTime='2026-12-03T17:52:28.364486800Z'/><EventRecordID>30</EventRecordID><Correlation ActivityID='{3F7D995B-530F-43DE-AB22-4484E7EF0100}'/><Execution ProcessID='3484' ThreadID='6012'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType></AuthType><Resource>PC01</Resource><ConnectionProtocol></ConnectionProtocol><ErrorCode>23002</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>302</EventID><Version>0</Version><Level>4</Level><Task>3</Task><Opcode>30</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T19:03:17.886462400Z'/><EventRecordID>41</EventRecordID><Correlation ActivityID='{F86A0257-BB23-4AFF-9DFC-CB52485A0000}'/><Execution ProcessID='3484' ThreadID='5152'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType></AuthType><Resource>PC01</Resource><ConnectionProtocol>UDP</ConnectionProtocol><ErrorCode>0</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>303</EventID><Version>0</Version><Level>4</Level><Task>3</Task><Opcode>44</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T19:04:17.631862100Z'/><EventRecordID>44</EventRecordID><Correlation ActivityID='{F86A0257-BB23-4AFF-9DFC-CB52485A0000}'/><Execution ProcessID='3484' ThreadID='5152'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType></AuthType><Resource>PC01</Resource><BytesReceived>474188</BytesReceived><BytesTransfered>106006</BytesTransfered><SessionDuration>59</SessionDuration><ConnectionProtocol>UDP</ConnectionProtocol><ErrorCode>1226</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>307</EventID><Version>0</Version><Level>4</Level><Task>3</Task><Opcode>45</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T19:04:17.606669800Z'/><EventRecordID>43</EventRecordID><Correlation ActivityID='{F4A00000-0000-0000-0000-000000000000}'/><Execution ProcessID='3484' ThreadID='5132'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>PC01</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><Resource>PC01</Resource><SessionTimeout>1</SessionTimeout><BytesTransfered>21538</BytesTransfered><BytesReceived>16418</BytesReceived><SessionDuration>59</SessionDuration><ConnectionProtocol>HTTP</ConnectionProtocol></EventInfo></UserData></Event>
        """
    ];

    private static GatewayConnectionEvent Ev(int id)
    {
        var xml = s_events.Single(x => x.Contains($"<EventID>{id}</EventID>"));
        var ev = GatewayEventParser.Parse(xml);
        Assert.NotNull(ev);
        Assert.Equal(id, ev!.EventId);
        Assert.Equal(@"CORP\user1", ev.UserName);
        Assert.Equal("198.51.100.7", ev.ClientAddress);
        Assert.True(ev.ClientAddressIsIp);
        return ev;
    }

    [Fact]
    public void All_eight_are_read_ids()
    {
        Assert.Equal(8, s_events.Length);
        foreach (var id in new[] { 200, 201, 202, 300, 301, 302, 303, 307 })
            Assert.Contains(id, GatewayEventParser.EventIds);
    }

    [Fact]
    public void Cap_authorized_and_denied()
    {
        var ok = Ev(200);
        Assert.Equal(GatewayStages.CapAuthorized, ok.Stage);
        Assert.Equal("NTLM", ok.AuthType);
        Assert.Equal("HTTP", ok.Protocol);
        var ng = Ev(201);
        Assert.Equal(GatewayStages.CapDenied, ng.Stage);
        Assert.Equal("CapPolicy", ng.Reason);
        Assert.Equal("23003", ng.Error);
    }

    [Fact]
    public void Rap_authorized_denied_and_connected()
    {
        var rap = Ev(300);
        Assert.Equal(GatewayStages.RapAuthorized, rap.Stage);
        Assert.Equal("PC01", rap.Resource);
        Assert.Equal("PC01", rap.TargetMachine);
        var deny = Ev(301);
        Assert.Equal(GatewayStages.RapDenied, deny.Stage);
        Assert.Equal("RapPolicy", deny.Reason);
        Assert.Equal("23002", deny.Error);
        var con = Ev(302);
        Assert.Equal(GatewayStages.Connected, con.Stage);
        Assert.Equal("PC01", con.Resource);
        Assert.Equal("UDP", con.Protocol);
    }

    [Fact]
    public void Admin_disconnect_reads_bytes_by_name()
    {
        var e = Ev(202);
        Assert.Equal(GatewayStages.Disconnected, e.Stage);
        Assert.Equal("AdminDisconnected", e.Reason);
        Assert.Equal("PC01", e.Resource);
        Assert.Equal(156697, e.BytesTransferred);
        Assert.Equal(1001198, e.BytesReceived);
        Assert.Equal(34, e.DurationSeconds);
    }

    [Fact]
    public void User_disconnect_reads_bytes_by_name()
    {
        var e = Ev(303);
        Assert.Equal(GatewayStages.Disconnected, e.Stage);
        Assert.Equal("UserDisconnected", e.Reason);
        Assert.Equal(106006, e.BytesTransferred);
        Assert.Equal(474188, e.BytesReceived);
        Assert.Equal(59, e.DurationSeconds);
        Assert.Equal("UDP", e.Protocol);
    }

    [Fact]
    public void Session_timeout()
    {
        var e = Ev(307);
        Assert.Equal(GatewayStages.Disconnected, e.Stage);
        Assert.Equal("SessionTimeout", e.Reason);
        Assert.Equal("PC01", e.Resource);
        Assert.Equal(1, e.SessionTimeoutMinutes);
        Assert.Equal(21538, e.BytesTransferred);
        Assert.Equal(16418, e.BytesReceived);
        Assert.Equal(59, e.DurationSeconds);
        Assert.Equal("", e.AuthType);
    }
}
