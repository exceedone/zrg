using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// 2026-12-03 試しの VM（Server 2016、RD ゲートウェイの役割を入れた直後）の Microsoft-Windows-TerminalServices-Gateway/Operational から取った
/// 本物のイベント（Computer の名前だけ GW-TEST に替えた）。役割を入れたときのもの（101・102・104・105・400・402・404）で、接続のイベントではない。
/// 確かめること: 接続のイベントでないものは読まない（null）・落ちない。本物の形（UserData の下の EventInfo xmlns='aag'、属性は ' で囲む）を
/// 302 に替えると、利用者と接続元が読める（名前空間を見ない作りが本物の形に合う）。接続のイベント（302・303 など）は、ゲートウェイ経由でつないだあとに足す。
/// </summary>
public class GatewayRealEventsTests
{
    private static readonly string[] s_installEvents =
    [
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>402</EventID><Version>0</Version><Level>3</Level><Task>3</Task><Opcode>17</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:38:39.272696000Z'/><EventRecordID>1</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5196'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>102</EventID><Version>0</Version><Level>3</Level><Task>1</Task><Opcode>12</Opcode><Keywords>0x4000000003000000</Keywords><TimeCreated SystemTime='2026-12-03T06:38:39.284926900Z'/><EventRecordID>2</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5196'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><UserData><EventInfo xmlns='aag'><Name></Name><ErrorCode>259</ErrorCode></EventInfo></UserData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4d5ae6a1-c7c8-4e6d-b840-4d8080b42e1b}'/><EventID>104</EventID><Version>0</Version><Level>4</Level><Task>2</Task><Opcode>12</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:38:40.296176100Z'/><EventRecordID>3</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5196'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><ProcessingErrorData><ErrorCode>15005</ErrorCode><DataItemName>name</DataItemName><EventPayload></EventPayload></ProcessingErrorData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>101</EventID><Version>0</Version><Level>4</Level><Task>1</Task><Opcode>10</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:38:40.318975800Z'/><EventRecordID>4</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5196'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>400</EventID><Version>0</Version><Level>3</Level><Task>3</Task><Opcode>15</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.234256700Z'/><EventRecordID>5</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5196'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4d5ae6a1-c7c8-4e6d-b840-4d8080b42e1b}'/><EventID>105</EventID><Version>0</Version><Level>4</Level><Task>2</Task><Opcode>15</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.236515900Z'/><EventRecordID>6</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='6800'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><ProcessingErrorData><ErrorCode>15005</ErrorCode><DataItemName>name</DataItemName><EventPayload></EventPayload></ProcessingErrorData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>404</EventID><Version>0</Version><Level>3</Level><Task>3</Task><Opcode>19</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.241172600Z'/><EventRecordID>7</EventRecordID><Correlation/><Execution ProcessID='3824' ThreadID='5140'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>402</EventID><Version>0</Version><Level>3</Level><Task>3</Task><Opcode>17</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.516129900Z'/><EventRecordID>8</EventRecordID><Correlation/><Execution ProcessID='3484' ThreadID='6812'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4d5ae6a1-c7c8-4e6d-b840-4d8080b42e1b}'/><EventID>104</EventID><Version>0</Version><Level>4</Level><Task>2</Task><Opcode>12</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.541208600Z'/><EventRecordID>9</EventRecordID><Correlation/><Execution ProcessID='3484' ThreadID='6812'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><ProcessingErrorData><ErrorCode>15005</ErrorCode><DataItemName>name</DataItemName><EventPayload></EventPayload></ProcessingErrorData></Event>
        """,
        """
        <Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-Gateway' Guid='{4D5AE6A1-C7C8-4E6D-B840-4D8080B42E1B}'/><EventID>101</EventID><Version>0</Version><Level>4</Level><Task>1</Task><Opcode>10</Opcode><Keywords>0x4000000001000000</Keywords><TimeCreated SystemTime='2026-12-03T06:39:08.551281200Z'/><EventRecordID>10</EventRecordID><Correlation/><Execution ProcessID='3484' ThreadID='6812'/><Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel><Computer>GW-TEST</Computer><Security UserID='S-1-5-20'/></System><EventData></EventData></Event>
        """,
    ];

    [Fact]
    public void RealInstallEvents_AreNotConnectionEvents_AndDoNotThrow()
    {
        Assert.Equal(10, s_installEvents.Length);
        foreach (var xml in s_installEvents)
            Assert.Null(GatewayEventParser.Parse(xml));
    }

    [Fact]
    public void RealInstallEvents_IdsAreOutsideTheWatchedIds()
    {
        foreach (var xml in s_installEvents)
        {
            var id = int.Parse(System.Text.RegularExpressions.Regex.Match(xml, @"<EventID>(\d+)</EventID>").Groups[1].Value);
            Assert.DoesNotContain(id, GatewayEventParser.EventIds);
        }
    }

    [Fact]
    public void RealShape_With302_ReadsUserAndAddress()
    {
        var real = s_installEvents.First(x => x.Contains("<EventID>102</EventID>"));
        var xml = real.Replace("<EventID>102</EventID>", "<EventID>302</EventID>")
            .Replace("<Name></Name><ErrorCode>259</ErrorCode>",
                     @"<Username>CORP\user1</Username><IpAddress>198.51.100.7</IpAddress><AuthType>NTLM</AuthType><Resource>PC01</Resource><ConnectionProtocol>HTTP</ConnectionProtocol>");
        Assert.NotEqual(real, xml);
        var ev = GatewayEventParser.Parse(xml);
        Assert.NotNull(ev);
        Assert.Equal(302, ev!.EventId);
        Assert.Equal(@"CORP\user1", ev.UserName);
        Assert.Equal("198.51.100.7", ev.ClientAddress);
    }
}
