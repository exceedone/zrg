using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-11 5.2: 作った値の RDG の接続のイベント（Fixtures/Gateway/*.xml）を、読んで → Exment に送る形（GatewayPayload.Connections）にして、
/// 決まった答え（Fixtures/Gateway/payload.json）と比べる。同じ payload.json を exment-plugin/tests/GatewayIngestTest.php が ZrgStore::save に通す。
/// XML の包みは 試しの VM（Server 2016）で取った本物のイベントと同じ形（属性は '、UserData の下の EventInfo xmlns='aag'）。
/// 中の項目は Microsoft の「RD Gateway Server Connections」の文の %1〜%7 の並びと、よく見かける名前で作った値（名前・IP は意味のない固定の字。
/// IP は文書用の 198.51.100.0/24・203.0.113.0/24・2001:db8::/32）。**実機の 302・303 などの項目の名前は、ゲートウェイを通してつないだときに本物で確かめる。**
/// payload.json を作り直すときは、環境変数 ZRG_UPDATE_FIXTURES=1 で流す（そのときもテストは比べずに通る）。
/// </summary>
public class GatewaySyntheticFlowTests
{
    private static string FixtureDir()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var path = Path.Combine(dir.FullName, "ZRG.Tests", "Fixtures", "Gateway");
            if (Directory.Exists(path)) return path;
        }
        throw new DirectoryNotFoundException("ZRG.Tests/Fixtures/Gateway が見つからない");
    }

    private static GatewayConnectionEvent Read(string name) =>
        GatewayEventParser.Parse(File.ReadAllText(Path.Combine(FixtureDir(), name + ".xml")))
        ?? throw new InvalidOperationException($"{name} を読めない");

    /// <summary>送る順（イベントの時刻の順）。</summary>
    private static readonly string[] s_names =
        ["200-cap-ok", "201-cap-denied", "300-rap-ok", "302-connected", "304-connect-failed", "303-disconnected", "307-timeout"];

    [Theory]
    [InlineData("200-cap-ok", 200, "CapAuthorized", "", @"CORP\user1", "198.51.100.7", "")]
    [InlineData("201-cap-denied", 201, "CapDenied", "CapPolicy", @"CORP\user1", "203.0.113.9", "")]
    [InlineData("300-rap-ok", 300, "RapAuthorized", "", @"CORP\user1", "198.51.100.7", "PC01.corp.example")]
    [InlineData("302-connected", 302, "Connected", "", @"CORP\user1", "198.51.100.7", "PC01.corp.example")]
    [InlineData("304-connect-failed", 304, "ConnectFailed", "ConnectError", @"CORP\user1", "198.51.100.7", "PC09.corp.example")]
    [InlineData("303-disconnected", 303, "Disconnected", "UserDisconnected", @"CORP\user1", "198.51.100.7", "PC01.corp.example")]
    [InlineData("307-timeout", 307, "Disconnected", "SessionTimeout", @"CORP\user1", "2001:db8::7", "PC02.corp.example")]
    public void 作った値のイベントを読む(string name, int id, string stage, string reason, string user, string address, string resource)
    {
        var ev = Read(name);
        Assert.Equal(id, ev.EventId);
        Assert.Equal(stage, ev.Stage);
        Assert.Equal(reason, ev.Reason);
        Assert.Equal(user, ev.UserName);
        Assert.Equal(address, ev.ClientAddress);
        Assert.Equal(resource, ev.Resource);
    }

    [Fact]
    public void 量と時間と待ちの分()
    {
        var d = Read("303-disconnected");
        Assert.Equal(123456, d.BytesReceived);
        Assert.Equal(7890, d.BytesTransferred);
        Assert.Equal(600, d.DurationSeconds);
        var t = Read("307-timeout");
        Assert.Equal(120, t.SessionTimeoutMinutes);
        Assert.Equal(100, t.BytesTransferred);
        Assert.Equal(200, t.BytesReceived);
        Assert.Equal(7200, t.DurationSeconds);
        Assert.Equal("23003", Read("201-cap-denied").Error);
        Assert.Equal("1717", Read("304-connect-failed").Error);
    }

    [Fact]
    public void Exmentに送る形が決まった答えと同じ()
    {
        var events = s_names.Select(Read).ToList();
        var payload = JsonSerializer.SerializeToNode(GatewayPayload.Connections(events, "GW-TEST").ToList())!.AsArray();
        // 時刻はこの PC のタイムゾーンの書き方になるので、UTC にそろえて比べる
        foreach (var item in payload)
        {
            var o = item!.AsObject();
            o["timestamp"] = DateTimeOffset.Parse((string)o["timestamp"]!, CultureInfo.InvariantCulture).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
        }
        var json = payload.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping })
            .Replace("\r\n", "\n") + "\n";
        var path = Path.Combine(FixtureDir(), "payload.json");
        if (Environment.GetEnvironmentVariable("ZRG_UPDATE_FIXTURES") == "1")
        {
            File.WriteAllText(path, json);
            return;
        }
        Assert.Equal(File.ReadAllText(path).Replace("\r\n", "\n"), json);
    }
}
