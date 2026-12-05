using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-11 の 5.2: RD Gateway のサーバーの ZRGAgent（ゲートウェイの役）。
/// イベントは Microsoft の「RD Gateway Server Connections」の文（%1〜%7）から作った XML。実物の形は試しの VM で確かめて直す
/// （設計メモ の 7 章）。WMI は差しかえ（本物の Win32_TSGatewayConnection を呼ばない）。
/// 例の値（名前・IP）は意味のない固定の字（IP は文書用の 192.0.2.0/24・198.51.100.0/24・2001:db8::/32）。
/// </summary>
public class GatewayRoleTests
{
    private const string SystemTime = "2026-12-03T01:02:03.0000000Z";
    private static readonly DateTime s_local = new DateTime(2026, 12, 3, 1, 2, 3, DateTimeKind.Utc).ToLocalTime();

    private static string Header(int id) => $"""
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="Microsoft-Windows-TerminalServices-Gateway" Guid="{"{4d5ae6a1-c7c8-4e6d-b840-4d8080b42e1b}"}" />
            <EventID>{id}</EventID>
            <Version>0</Version>
            <Level>4</Level>
            <Task>2</Task>
            <TimeCreated SystemTime="{SystemTime}" />
            <EventRecordID>42</EventRecordID>
            <Channel>Microsoft-Windows-TerminalServices-Gateway/Operational</Channel>
            <Computer>RDG01.corp.example</Computer>
            <Security UserID="S-1-5-20" />
          </System>
        """;

    /// <summary>名前つきの形（UserData の下の EventInfo。よく見かける項目の名前。並びは文の %1〜%7 と同じ）。</summary>
    private static string Named(int id, string user = @"CORP\user1", string ip = "198.51.100.7", string resource = "PC01",
        string received = "0", string transferred = "0", string duration = "0", string error = "0", string auth = "NTLM", string protocol = "HTTP") =>
        Header(id) + $"""
          <UserData>
            <EventInfo xmlns="aag">
              <Username>{user}</Username>
              <IpAddress>{ip}</IpAddress>
              <AuthType>{auth}</AuthType>
              <Resource>{resource}</Resource>
              <BytesReceived>{received}</BytesReceived>
              <BytesTransfered>{transferred}</BytesTransfered>
              <SessionDuration>{duration}</SessionDuration>
              <ConnectionProtocol>{protocol}</ConnectionProtocol>
              <ErrorCode>{error}</ErrorCode>
            </EventInfo>
          </UserData>
        </Event>
        """;

    /// <summary>名前の合わない形（文の %1〜%7 の並びだけ。項目の名前が実物で違ったときの読み方を試す）。</summary>
    private static string Positional(int id, params string[] values) =>
        Header(id) + "<EventData>" + string.Concat(values.Select((v, i) => $"<Data Name=\"param{i + 1}\">{v}</Data>")) + "</EventData></Event>";

    // ---- 1. イベントの読み取り ----

    [Fact]
    public void 読む_302_つないだ_利用者と本当の接続元とつなぐ先()
    {
        var ev = GatewayEventParser.Parse(Named(302, resource: "PC01.corp.example"))!;
        Assert.Equal(302, ev.EventId);
        Assert.Equal(GatewayStages.Connected, ev.Stage);
        Assert.Equal("", ev.Reason);
        Assert.Equal(@"CORP\user1", ev.UserName);
        Assert.Equal("198.51.100.7", ev.ClientAddress);
        Assert.True(ev.ClientAddressIsIp);
        Assert.Equal("PC01.corp.example", ev.Resource);
        Assert.Equal("PC01", ev.TargetMachine);
        Assert.Equal("HTTP", ev.Protocol);
        Assert.Equal(s_local, ev.Timestamp);
        Assert.False(ev.IsDisconnect);
    }

    [Fact]
    public void 読む_303_切れた_量と時間()
    {
        // 303: "the client transferred %6 bytes and received %5 bytes. The client session duration was %7 seconds."
        var ev = GatewayEventParser.Parse(Named(303, received: "123456", transferred: "7890", duration: "600"))!;
        Assert.Equal(GatewayStages.Disconnected, ev.Stage);
        Assert.Equal("UserDisconnected", ev.Reason);
        Assert.Equal(123456, ev.BytesReceived);
        Assert.Equal(7890, ev.BytesTransferred);
        Assert.Equal(600, ev.DurationSeconds);
        Assert.True(ev.IsDisconnect);
    }

    [Theory]
    [InlineData(202, "AdminDisconnected")]
    [InlineData(303, "UserDisconnected")]
    [InlineData(307, "SessionTimeout")]
    [InlineData(309, "ReauthorizationFailed")]
    public void 読む_切れた理由の違い(int id, string reason)
    {
        var ev = GatewayEventParser.Parse(Named(id))!;
        Assert.Equal(GatewayStages.Disconnected, ev.Stage);
        Assert.Equal(reason, ev.Reason);
    }

    [Theory]
    [InlineData(200, "CapAuthorized", "")]
    [InlineData(201, "CapDenied", "CapPolicy")]
    [InlineData(203, "Rejected", "MaxConnections")]
    [InlineData(204, "CapDenied", "NapPolicy")]
    [InlineData(300, "RapAuthorized", "")]
    [InlineData(301, "RapDenied", "RapPolicy")]
    [InlineData(304, "ConnectFailed", "ConnectError")]
    [InlineData(305, "CapDenied", "AuthMethodNotSupported")]
    [InlineData(306, "Rejected", "TunnelFailed")]
    [InlineData(308, "RapDenied", "ResourceRequirements")]
    [InlineData(310, "Reauthorized", "")]
    [InlineData(311, "ConnectFailed", "DeviceRedirectionNotSupported")]
    public void 読む_ほかのIDの段と理由(int id, string stage, string reason)
    {
        var ev = GatewayEventParser.Parse(Named(id, error: "1717"))!;
        Assert.Equal(stage, ev.Stage);
        Assert.Equal(reason, ev.Reason);
    }

    [Fact]
    public void 読む_201_断られた_認証の方法とエラー()
    {
        var ev = GatewayEventParser.Parse(Named(201, auth: "Cookie", error: "23003", resource: ""))!;
        Assert.Equal("Cookie", ev.AuthType);
        Assert.Equal("23003", ev.Error);
        Assert.Equal("", ev.TargetMachine);
    }

    [Theory]
    [InlineData(@"CORP\user1")]
    [InlineData("user1@corp.example")]
    [InlineData("user1")]
    public void 読む_利用者の名前の形はそのまま(string user)
    {
        Assert.Equal(user, GatewayEventParser.Parse(Named(302, user: user))!.UserName);
    }

    [Theory]
    [InlineData("198.51.100.7", "198.51.100.7", true)]
    [InlineData("2001:db8::7", "2001:db8::7", true)]
    [InlineData("2001:DB8:0:0::7", "2001:db8::7", true)]
    [InlineData("::ffff:198.51.100.7", "198.51.100.7", true)]
    [InlineData("fe80::1%12", "fe80::1", true)]
    [InlineData("CLIENT01", "CLIENT01", false)]
    public void 読む_接続元はIPv4とIPv6を正規化(string raw, string expected, bool isIp)
    {
        var ev = GatewayEventParser.Parse(Named(302, ip: raw))!;
        Assert.Equal(expected, ev.ClientAddress);
        Assert.Equal(isIp, ev.ClientAddressIsIp);
    }

    [Theory]
    [InlineData("PC01", "PC01")]
    [InlineData("pc01", "PC01")]
    [InlineData("pc01.corp.example", "PC01")]
    [InlineData("pc01.corp.example.", "PC01")]
    [InlineData("pc01:3389", "PC01")]
    [InlineData("pc01.corp.example:3390", "PC01")]
    [InlineData("192.0.2.10", "")]
    [InlineData("192.0.2.10:3389", "")]
    [InlineData("2001:db8::10", "")]
    [InlineData("[2001:db8::10]:3389", "")]
    [InlineData("", "")]
    [InlineData(".corp", "")]
    public void つなぐ先の名前_NetBIOSとFQDN(string resource, string expected)
    {
        Assert.Equal(expected, GatewayEventParser.TargetMachineName(resource));
        Assert.Equal(expected, GatewayEventParser.Parse(Named(302, resource: resource))!.TargetMachine);
    }

    [Fact]
    public void 読む_名前が合わなければ文の並びで読む_303()
    {
        // %1 利用者・%2 接続元・%3 認証・%4 つなぐ先・%5 受けた・%6 送った・%7 秒
        var ev = GatewayEventParser.Parse(Positional(303, @"CORP\user2", "2001:db8::2", "NTLM", "pc02.corp.example", "100", "200", "30"))!;
        Assert.Equal(@"CORP\user2", ev.UserName);
        Assert.Equal("2001:db8::2", ev.ClientAddress);
        Assert.Equal("NTLM", ev.AuthType);
        Assert.Equal("PC02", ev.TargetMachine);
        Assert.Equal(100, ev.BytesReceived);
        Assert.Equal(200, ev.BytesTransferred);
        Assert.Equal(30, ev.DurationSeconds);
    }

    [Fact]
    public void 読む_名前が合わなければ文の並びで読む_307は並びが違う()
    {
        // 307: "network resource: "%3" ... timeout limit of "%4" minutes ... Client transferred: %5 bytes Client received:%6 bytes ... %7 seconds"
        var ev = GatewayEventParser.Parse(Positional(307, @"CORP\user3", "198.51.100.9", "PC03", "120", "500", "600", "7200"))!;
        Assert.Equal("SessionTimeout", ev.Reason);
        Assert.Equal("PC03", ev.TargetMachine);
        Assert.Equal(120, ev.SessionTimeoutMinutes);
        Assert.Equal(500, ev.BytesTransferred);
        Assert.Equal(600, ev.BytesReceived);
        Assert.Equal(7200, ev.DurationSeconds);
    }

    [Fact]
    public void 読む_名前が合わなければ文の並びで読む_302()
    {
        var ev = GatewayEventParser.Parse(Positional(302, "user4@corp.example", "198.51.100.4", "NTLM", "PC04"))!;
        Assert.Equal("user4@corp.example", ev.UserName);
        Assert.Equal("PC04", ev.TargetMachine);
        Assert.Null(ev.BytesReceived);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("<Event")]
    [InlineData("<Other />")]
    public void 読む_壊れたものはnull(string? xml) => Assert.Null(GatewayEventParser.Parse(xml));

    [Fact]
    public void 読む_途中で切れた_後ろにごみのあるXMLはnull()
    {
        var xml = Named(302);
        Assert.Null(GatewayEventParser.Parse(xml[..(xml.Length / 2)]));
        Assert.Null(GatewayEventParser.Parse(xml + "<x/>"));
        Assert.Null(GatewayEventParser.Parse(xml.Replace("<EventID>302</EventID>", "<EventID>302<EventID>")));
    }

    [Fact]
    public void 読む_大きすぎるXMLは読まない()
    {
        var big = Named(302, user: @"CORP\" + new string('a', GatewayEventParser.MaxXmlChars));
        Assert.Null(GatewayEventParser.Parse(big));
    }

    [Fact]
    public void 読む_DTDのあるXMLは読まない_実体の展開をしない()
    {
        const string bomb = """
            <?xml version="1.0"?>
            <!DOCTYPE Event [
              <!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
              <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
              <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
              <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
            ]>
            """;
        Assert.Null(GatewayEventParser.Parse(bomb + Named(302, user: "&d;")));
    }

    [Fact]
    public void 読む_項目がなければnull()
    {
        Assert.Null(GatewayEventParser.Parse(Header(302) + "</Event>"));
        Assert.Null(GatewayEventParser.Parse(Header(302) + "<UserData><EventInfo xmlns=\"aag\" /></UserData></Event>"));
        Assert.Null(GatewayEventParser.Parse(Header(302) + "<EventData></EventData></Event>"));
        Assert.Null(GatewayEventParser.Parse(Header(302).Replace("<EventID>302</EventID>", "") + "<EventData><Data>u</Data><Data>192.0.2.1</Data></EventData></Event>"));
    }

    [Fact]
    public void 読む_長すぎる値は切りつめる()
    {
        var ev = GatewayEventParser.Parse(Named(201, user: @"CORP\" + new string('u', 5000)))!;
        Assert.Equal(GatewayEventParser.MaxValueChars, ev.UserName.Length);
    }

    [Fact]
    public void 利用者の名前が読めなければ判定せず_Blockでも切らない()
    {
        var ev = GatewayEventParser.Parse(Named(302, user: ""))!;
        Assert.Equal("198.51.100.7", ev.ClientAddress);
        Assert.Equal(GatewayVerdict.Unknown, GatewayJudge.Judge(ev, [], s_now));
        var wmi = new FakeConnections(Live("1:1"));
        Assert.Empty(Handler(ProtectionMode.Block, wmi).Handle([ev], _ => []));
        Assert.Empty(wmi.Calls);
    }

    [Theory]
    [InlineData(100)]
    [InlineData(1001)]
    [InlineData(4624)]
    public void 読む_知らないIDはnull(int id) => Assert.Null(GatewayEventParser.Parse(Named(id)));

    [Fact]
    public void 読む_利用者も接続元もなければnull() => Assert.Null(GatewayEventParser.Parse(Named(302, user: "", ip: "")));

    [Fact]
    public void 読む_数でない量はnull()
    {
        var ev = GatewayEventParser.Parse(Named(303, received: "-", transferred: "1e3", duration: ""))!;
        Assert.Null(ev.BytesReceived);
        Assert.Null(ev.BytesTransferred);
        Assert.Null(ev.DurationSeconds);
    }

    [Fact]
    public void 読む_IDの一覧はすべて読める()
    {
        foreach (var id in GatewayEventParser.EventIds) Assert.NotNull(GatewayEventParser.Parse(Named(id)));
    }

    // ---- 4. 設定（Role） ----

    [Fact]
    public void Role_既定はEndpoint()
    {
        Assert.Equal("Endpoint", new ZrgOptions().Role);
        Assert.Equal(AgentRole.Endpoint, AgentRoles.Parse(new ZrgOptions().Role, out var valid));
        Assert.True(valid);
    }

    [Theory]
    [InlineData(null, AgentRole.Endpoint, true)]
    [InlineData("", AgentRole.Endpoint, true)]
    [InlineData("endpoint", AgentRole.Endpoint, true)]
    [InlineData(" Gateway ", AgentRole.Gateway, true)]
    [InlineData("gateway", AgentRole.Gateway, true)]
    [InlineData("RDG", AgentRole.Endpoint, false)]
    public void Role_読み方(string? text, AgentRole expected, bool valid)
    {
        Assert.Equal(expected, AgentRoles.Parse(text, out var v));
        Assert.Equal(valid, v);
    }

    [Fact]
    public void Role_appsettingsの既定はEndpoint()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal("Endpoint", doc.RootElement.GetProperty("ZRG").GetProperty("Role").GetString());
    }

    // ---- 判定 ----

    private static readonly DateTime s_now = new(2026, 12, 3, 10, 0, 0, DateTimeKind.Local);

    private static ApprovalRecord Allow(string user, string address = "198.51.100.7", string? expires = "2026-12-03T18:00:00", string action = "allow") =>
        new() { Action = action, UserName = user, RemoteAddress = address, ExpiresAt = expires };

    private static GatewayConnectionEvent Connected(string user = @"CORP\user1", string ip = "198.51.100.7", string resource = "PC01") =>
        GatewayEventParser.Parse(Named(302, user: user, ip: ip, resource: resource))!;

    [Fact]
    public void 判定_利用者とIPが合えばApproved() =>
        Assert.Equal(GatewayVerdict.Approved, GatewayJudge.Judge(Connected(), [Allow(@"CORP\user1")], s_now));

    [Fact]
    public void 判定_IPがCIDRに入ればApproved() =>
        Assert.Equal(GatewayVerdict.Approved, GatewayJudge.Judge(Connected(), [Allow("user1", "198.51.100.0/24")], s_now));

    [Fact]
    public void 判定_利用者だけ合えばApprovedUserOnly() =>
        Assert.Equal(GatewayVerdict.ApprovedUserOnly, GatewayJudge.Judge(Connected(), [Allow("user1", "192.0.2.50")], s_now));

    [Fact]
    public void 判定_UPNの承認もDOMAIN形式と合う() =>
        Assert.Equal(GatewayVerdict.Approved, GatewayJudge.Judge(Connected(), [Allow("user1@corp.example")], s_now));

    [Fact]
    public void 判定_ほかの人の承認ならUnauthorized() =>
        Assert.Equal(GatewayVerdict.Unauthorized, GatewayJudge.Judge(Connected(), [Allow(@"CORP\user9")], s_now));

    [Fact]
    public void 判定_期限が来た承認_読めない期限_revokeは使わない()
    {
        Assert.Equal(GatewayVerdict.Unauthorized, GatewayJudge.Judge(Connected(), [Allow("user1", expires: "2026-12-03T09:59:00")], s_now));
        Assert.Equal(GatewayVerdict.Unauthorized, GatewayJudge.Judge(Connected(), [Allow("user1", expires: "tomorrow")], s_now));
        Assert.Equal(GatewayVerdict.Unauthorized, GatewayJudge.Judge(Connected(), [Allow("user1", action: "revoke")], s_now));
        Assert.Equal(GatewayVerdict.Approved, GatewayJudge.Judge(Connected(), [Allow("user1", expires: null)], s_now));
    }

    [Fact]
    public void 判定_承認がない_読めない_つなぐ先がIPならUnknown()
    {
        Assert.Equal(GatewayVerdict.Unauthorized, GatewayJudge.Judge(Connected(), [], s_now));
        Assert.Equal(GatewayVerdict.Unknown, GatewayJudge.Judge(Connected(), null, s_now));
        Assert.Equal(GatewayVerdict.Unknown, GatewayJudge.Judge(Connected(resource: "192.0.2.10"), [], s_now));
    }

    [Fact]
    public void 判定_つないだ出来事でなければUnknown()
    {
        var ev = GatewayEventParser.Parse(Named(303))!;
        Assert.Equal(GatewayVerdict.Unknown, GatewayJudge.Judge(ev, [], s_now));
    }

    // ---- 3. Block（WMI の差しかえ） ----

    private sealed class FakeConnections(params GatewayLiveConnection[] live) : IGatewayConnections
    {
        public List<string> Calls { get; } = [];
        public uint Result { get; set; }
        public bool Throw { get; set; }

        /// <summary>いまの接続（定期の見直しのテストで入れかえる）。</summary>
        public GatewayLiveConnection[] Current { get; set; } = live;

        public IReadOnlyList<GatewayLiveConnection> List()
        {
            Calls.Add("List");
            if (Throw) throw new InvalidOperationException("WMI");
            return Current;
        }

        public uint Disconnect(string connectionKey)
        {
            Calls.Add($"Disconnect {connectionKey}");
            return Result;
        }

        public uint DisconnectUser(string userName)
        {
            Calls.Add($"DisconnectUser {userName}");
            return Result;
        }
    }

    private static GatewayLiveConnection Live(string key, string user = @"CORP\user1", string ip = "198.51.100.7", string resource = "PC01") =>
        new(key, user, ip, resource);

    private static GatewayRoleHandler Handler(ProtectionMode mode, IGatewayConnections wmi, List<string>? log = null) =>
        new(mode, wmi, () => s_now, msg => log?.Add(msg), NullLogger.Instance);

    [Fact]
    public void Block_その人の接続がすべて承認なしならDisconnectUser()
    {
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "pc02.corp.example"), Live("2:1", user: @"CORP\other"));
        var findings = Handler(ProtectionMode.Block, wmi).Handle([Connected()], _ => []);
        Assert.Equal(["List", @"DisconnectUser CORP\user1"], wmi.Calls);
        var f = Assert.Single(findings);
        Assert.Equal(@"CORP\user1", f.DisconnectedUser);
        Assert.True(f.Disconnected);
    }

    [Fact]
    public void Block_ほかのPCに承認のある接続があれば_その接続だけDisconnect()
    {
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "PC02"));
        var findings = Handler(ProtectionMode.Block, wmi).Handle([Connected()],
            t => t == "PC02" ? [Allow("user1")] : []);
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
        Assert.Equal(["1:1"], Assert.Single(findings).DisconnectedKeys);
    }

    [Fact]
    public void Block_ほかのPCの承認が読めなければまとめて切らない()
    {
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "PC02"));
        Handler(ProtectionMode.Block, wmi).Handle([Connected()], t => t == "PC01" ? [] : null);
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
    }

    [Fact]
    public void Block_FQDNとNetBIOSを合わせ_別の場所からの接続は切らない()
    {
        var wmi = new FakeConnections(Live("1:1", resource: "pc01.corp.example"), Live("1:3", ip: "203.0.113.5"), Live("1:4", resource: "PC02"));
        Handler(ProtectionMode.Block, wmi).Handle([Connected()], t => t == "PC02" ? [Allow("user1")] : []);
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
    }

    [Fact]
    public void Block_IPv6の接続元も合わせる()
    {
        var wmi = new FakeConnections(Live("1:1", ip: "2001:DB8::7"), Live("1:2", resource: "PC02"));
        Handler(ProtectionMode.Block, wmi).Handle([Connected(ip: "2001:db8::7")], t => t == "PC02" ? [Allow("user1")] : []);
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
    }

    [Fact]
    public void Block_切る接続が見つからなければ何も呼ばない()
    {
        var wmi = new FakeConnections(Live("2:1", user: @"CORP\other"));
        var f = Assert.Single(Handler(ProtectionMode.Block, wmi).Handle([Connected()], _ => []));
        Assert.Equal(["List"], wmi.Calls);
        Assert.False(f.Disconnected);
        Assert.Contains("見つからなかった", f.ActionText);
    }

    [Fact]
    public void Block_WMIが0でなければ失敗として残す()
    {
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "PC02")) { Result = 5 };
        var f = Assert.Single(Handler(ProtectionMode.Block, wmi).Handle([Connected()], t => t == "PC02" ? [Allow("user1")] : []));
        Assert.False(f.Disconnected);
        Assert.Equal(["Disconnect 1:1: 5"], f.Failed);
    }

    [Fact]
    public void Block_WMIが例外でも止まらない()
    {
        var wmi = new FakeConnections(Live("1:1")) { Throw = true };
        var f = Assert.Single(Handler(ProtectionMode.Block, wmi).Handle([Connected()], _ => []));
        Assert.False(f.Disconnected);
        Assert.Equal(["InvalidOperationException"], f.Failed);
    }

    [Fact]
    public void Detect_知らせるだけでWMIを呼ばない()
    {
        var wmi = new FakeConnections(Live("1:1"));
        var f = Assert.Single(Handler(ProtectionMode.Detect, wmi).Handle([Connected()], _ => []));
        Assert.Empty(wmi.Calls);
        Assert.Equal("知らせただけ（Detect）", f.ActionText);
    }

    [Fact]
    public void 承認のある接続_判定できない接続_切れた出来事は切らない()
    {
        var wmi = new FakeConnections(Live("1:1"));
        var log = new List<string>();
        var findings = Handler(ProtectionMode.Block, wmi, log).Handle(
            [Connected(), Connected(resource: "PC09"), Connected(resource: "192.0.2.10"), GatewayEventParser.Parse(Named(303))!],
            t => t switch { "PC01" => [Allow("user1")], _ => null });
        Assert.Empty(findings);
        Assert.Empty(wmi.Calls);
        Assert.Equal(4, log.Count(l => l.StartsWith("GatewayConnection\t", StringComparison.Ordinal) && !l.Contains("ApprovedUserOnly")));
    }

    [Fact]
    public void 利用者だけ合う接続は許して記録に残す()
    {
        var wmi = new FakeConnections(Live("1:1"));
        var log = new List<string>();
        var findings = Handler(ProtectionMode.Block, wmi, log).Handle([Connected()], _ => [Allow("user1", "192.0.2.50")]);
        Assert.Empty(findings);
        Assert.Empty(wmi.Calls);
        Assert.Contains(log, l => l.Contains("ApprovedUserOnly"));
    }

    [Fact]
    public void Planner_DOMAINのない名前ではDisconnectUserにしない()
    {
        var ev = Connected(user: "user1");
        var plan = GatewayBlockPlanner.Plan(ev, [Live("1:1", user: "user1")], _ => false);
        Assert.Null(plan.UserName);
        Assert.Equal(["1:1"], plan.ConnectionKeys);
    }

    [Theory]
    [InlineData("12:3", true)]
    [InlineData("12", false)]
    [InlineData("1:2:3", false)]
    [InlineData("a:1", false)]
    [InlineData("1:\"", false)]
    public void Wmiの接続の鍵の形(string key, bool ok) => Assert.Equal(ok, WmiGatewayConnections.IsConnectionKey(key));

    [Fact]
    public void Wmiの名前空間とクラス()
    {
        Assert.Equal(@"root\CIMV2\TerminalServices", WmiGatewayConnections.Namespace);
        Assert.Equal("Win32_TSGatewayConnection", WmiGatewayConnections.ClassName);
    }

    // ---- 2. Exment に送る形 ----

    [Fact]
    public void 送る形_GatewayConnection_本当の接続元とつなぐ先()
    {
        var ev = GatewayEventParser.Parse(Named(303, user: "user1@corp.example", ip: "2001:db8::7", resource: "pc01.corp.example",
            received: "10", transferred: "20", duration: "30"))!;
        var json = JsonSerializer.Serialize(GatewayPayload.Connections([ev], "RDG01"), ExmentJson.Options);
        using var doc = JsonDocument.Parse(json);
        var e = Assert.Single(doc.RootElement.EnumerateArray().ToList());
        Assert.Equal("GatewayConnection", e.GetProperty("event_type").GetString());
        Assert.Equal(303, e.GetProperty("gateway_event_id").GetInt32());
        Assert.Equal("Disconnected", e.GetProperty("stage").GetString());
        Assert.Equal("UserDisconnected", e.GetProperty("reason").GetString());
        Assert.Equal("user1@corp.example", e.GetProperty("user_name").GetString());
        Assert.Equal("2001:db8::7", e.GetProperty("source_address").GetString());
        Assert.Equal("pc01.corp.example", e.GetProperty("resource").GetString());
        Assert.Equal("PC01", e.GetProperty("target_machine").GetString());
        Assert.Equal(20, e.GetProperty("bytes_transferred").GetInt64());
        Assert.Equal(10, e.GetProperty("bytes_received").GetInt64());
        Assert.Equal(30, e.GetProperty("duration_seconds").GetInt64());
        Assert.Equal("RDG01", e.GetProperty("machine_name").GetString());
        Assert.True(e.GetProperty("gateway").GetBoolean());
        Assert.Equal(s_local, e.GetProperty("timestamp").GetDateTime());
        Assert.False(e.TryGetProperty("session_timeout_minutes", out _)); // null は送らない
    }

    [Fact]
    public void 送る形_理由のない段は段を理由にする()
    {
        var json = JsonSerializer.Serialize(GatewayPayload.Connections([Connected()], "RDG01"), ExmentJson.Options);
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("Connected", doc.RootElement[0].GetProperty("reason").GetString());
    }

    [Fact]
    public void 送る形_承認のない接続はUnauthorizedConnectionにvia_gateway()
    {
        var wmi = new FakeConnections(Live("1:1"));
        var findings = Handler(ProtectionMode.Block, wmi).Handle([Connected()], _ => []);
        var json = JsonSerializer.Serialize(GatewayPayload.Findings(findings, "RDG01"), ExmentJson.Options);
        using var doc = JsonDocument.Parse(json);
        var e = doc.RootElement[0];
        Assert.Equal("UnauthorizedConnection", e.GetProperty("event_type").GetString());
        Assert.Equal("GatewayNoApproval", e.GetProperty("reason").GetString());
        Assert.Equal("Connected", e.GetProperty("kind").GetString());
        Assert.Equal("Block", e.GetProperty("mode").GetString());
        Assert.True(e.GetProperty("session_disconnected").GetBoolean());
        Assert.True(e.GetProperty("via_gateway").GetBoolean());
        Assert.Equal("198.51.100.7", e.GetProperty("source_address").GetString());
        Assert.Equal("PC01", e.GetProperty("target_machine").GetString());
        Assert.Equal("RDG01", e.GetProperty("machine_name").GetString());
    }

    [Fact]
    public void events_logの行()
    {
        var ev = GatewayEventParser.Parse(Named(303, received: "10", transferred: "20", duration: "30"))!;
        Assert.Equal("GatewayConnection\tDisconnected\tUserDisconnected\tid=303\tuser=CORP\\user1\tfrom=198.51.100.7\tto=PC01\tseconds=30\tsent=20\treceived=10\terror=0",
            GatewayPayload.EventLine(ev));
    }

    // ---- 5. 定期の見直し（GatewayRecheckMinutes。既定はしない） ----

    /// <summary>偽の時計（進められる）。</summary>
    private sealed class FakeClock(DateTime start)
    {
        public DateTime Now { get; set; } = start;
        public void Advance(double minutes) => Now = Now.AddMinutes(minutes);
    }

    /// <summary>承認の読み取りの差しかえ（つなぐ先ごとの一覧。null は読めない）。読みに来た PC を覚える。</summary>
    private sealed class FakeApprovals(Func<string, IReadOnlyList<ApprovalRecord>?> lookup)
    {
        public List<string> Asked { get; } = [];

        public Task<IReadOnlyList<ApprovalRecord>?> Fetch(string target, CancellationToken ct)
        {
            Asked.Add(target);
            return Task.FromResult(lookup(target));
        }
    }

    private const string Past = "2026-12-03T09:00:00"; // s_now（10:00）より前＝期限切れ

    private static GatewayRechecker Rechecker(FakeClock clock, IGatewayConnections wmi, ProtectionMode mode = ProtectionMode.Block,
        double minutes = 5, List<string>? log = null, int max = GatewayRecheckSettings.MaxPerPass) =>
        new(TimeSpan.FromMinutes(minutes), mode, wmi, () => clock.Now, msg => log?.Add(msg), NullLogger.Instance, max);

    /// <summary>作ってから 1 間隔のあとに 1 回見直す（最初の呼び出しで時刻を決め、間隔を進めてもう一度呼ぶ）。</summary>
    private static async Task<List<GatewayFinding>> RecheckOnce(GatewayRechecker r, FakeClock clock, FakeApprovals approvals, double minutes = 5)
    {
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        clock.Advance(minutes);
        return await r.TickAsync(approvals.Fetch, CancellationToken.None);
    }

    [Fact]
    public void 見直し_設定の既定は0でしない()
    {
        Assert.Equal("0", new ZrgOptions().GatewayRecheckMinutes);
        Assert.Equal(TimeSpan.Zero, GatewayRecheckSettings.Parse(new ZrgOptions().GatewayRecheckMinutes, out var valid));
        Assert.True(valid);
        var path = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        Assert.Equal("0", doc.RootElement.GetProperty("ZRG").GetProperty("GatewayRecheckMinutes").GetString());
    }

    [Theory]
    [InlineData(null, 0, true)]
    [InlineData("", 0, true)]
    [InlineData("0", 0, true)]
    [InlineData(" 5 ", 5, true)]
    [InlineData("1.5", 1.5, true)]
    [InlineData("0.5", 1, true)]     // 1 分未満は 1 分
    [InlineData("0.001", 1, true)]
    [InlineData("99999", 1440, true)] // 上限は 1 日
    [InlineData("abc", 0, false)]     // 読めない値はしない
    [InlineData("-5", 0, false)]
    [InlineData("NaN", 0, false)]
    [InlineData("Infinity", 0, false)]
    [InlineData("5分", 0, false)]
    public void 見直し_間隔の読み方(string? text, double minutes, bool valid)
    {
        Assert.Equal(TimeSpan.FromMinutes(minutes), GatewayRecheckSettings.Parse(text, out var v));
        Assert.Equal(valid, v);
    }

    [Fact]
    public async Task 見直し_既定の0では走らない_WMIもExmentも呼ばない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"));
        var approvals = new FakeApprovals(_ => []);
        var r = Rechecker(clock, wmi, minutes: 0);
        Assert.False(r.Enabled);
        for (var i = 0; i < 5; i++)
        {
            Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
            clock.Advance(60 * 24);
        }
        Assert.Empty(wmi.Calls);
        Assert.Empty(approvals.Asked);
    }

    [Fact]
    public async Task 見直し_間隔が来るまで走らない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"));
        var approvals = new FakeApprovals(_ => []);
        var r = Rechecker(clock, wmi);
        Assert.True(r.Enabled);
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None)); // 作った直後はしない
        clock.Advance(4.9);
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        Assert.Empty(wmi.Calls);
        clock.Advance(0.1);
        Assert.Single(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
        // 次は 5 分後
        wmi.Calls.Clear();
        clock.Advance(1);
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        Assert.Empty(wmi.Calls);
    }

    [Fact]
    public async Task 見直し_期限切れだけ1つずつ切る_有効な承認の接続は切らない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(
            Live("1:1"),                                                  // user1 → PC01（承認の期限切れ）
            Live("1:2", user: @"CORP\user2", resource: "PC02"),           // user2 → PC02（有効）
            Live("1:4", user: @"CORP\user4", resource: "pc01.corp.example"), // user4 → PC01（有効。FQDN）
            Live("1:5", resource: "PC02", ip: "203.0.113.5"));           // user1 → PC02（有効。接続元が違っても利用者で許す）
        var approvals = new FakeApprovals(t => t switch
        {
            "PC01" => [Allow("user1", expires: Past), Allow("user4")],
            "PC02" => [Allow("user2"), Allow(@"CORP\user1")],
            _ => null,
        });
        var log = new List<string>();
        var f = Assert.Single(await RecheckOnce(Rechecker(clock, wmi, log: log), clock, approvals));
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls); // DisconnectUser は使わない
        Assert.True(f.Recheck);
        Assert.True(f.Disconnected);
        Assert.Equal(["1:1"], f.DisconnectedKeys);
        Assert.Null(f.DisconnectedUser);
        Assert.Equal(ProtectionMode.Block, f.Mode);
        Assert.Equal("PC01", f.Event.TargetMachine);
        Assert.StartsWith("定期の見直し: ゲートウェイで接続を切った（Disconnect 1:1）", f.ActionText);
        Assert.Contains(log, l => l.StartsWith("UnauthorizedConnection\tGatewayNoApproval\tuser=CORP\\user1") && l.Contains("定期の見直し"));
        Assert.Equal(["PC01", "PC02"], approvals.Asked.Order()); // つなぐ先ごとに 1 回
    }

    [Fact]
    public async Task 見直し_取り消された承認とない承認の接続も切る()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"), Live("2:1", user: @"CORP\user2"));
        var approvals = new FakeApprovals(_ => [Allow("user1", action: "revoke")]);
        var findings = await RecheckOnce(Rechecker(clock, wmi), clock, approvals);
        Assert.Equal(2, findings.Count);
        Assert.Equal(["List", "Disconnect 1:1", "Disconnect 2:1"], wmi.Calls);
    }

    [Fact]
    public async Task 見直し_承認が読めない_Exmentに届かないときは切らない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "PC02"));
        var findings = await RecheckOnce(Rechecker(clock, wmi), clock, new FakeApprovals(_ => null));
        Assert.Empty(findings);
        Assert.Equal(["List"], wmi.Calls);
    }

    [Theory]
    [InlineData("", "PC01")]              // 利用者の名前が読めない（Unknown）
    [InlineData("  ", "PC01")]
    [InlineData(@"CORP\user1", "192.0.2.10")]   // つなぐ先が IP
    [InlineData(@"CORP\user1", "192.0.2.10:3389")]
    [InlineData(@"CORP\user1", "")]
    public async Task 見直し_利用者かつなぐ先の名前が分からなければ切らない_承認も読まない(string user, string resource)
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1", user: user, resource: resource));
        var approvals = new FakeApprovals(_ => []);
        Assert.Empty(await RecheckOnce(Rechecker(clock, wmi), clock, approvals));
        Assert.Equal(["List"], wmi.Calls);
        Assert.Empty(approvals.Asked);
    }

    [Fact]
    public async Task 見直し_ほかのPCの承認が読めない人も_まとめては切らず_読めたPCの期限切れだけ()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"), Live("1:2", resource: "PC02"));
        var approvals = new FakeApprovals(t => t == "PC01" ? [Allow("user1", expires: Past)] : null);
        var f = Assert.Single(await RecheckOnce(Rechecker(clock, wmi), clock, approvals));
        Assert.Equal(["List", "Disconnect 1:1"], wmi.Calls);
        Assert.DoesNotContain(wmi.Calls, c => c.StartsWith("DisconnectUser"));
        Assert.Equal("PC01", f.Event.TargetMachine);
    }

    [Fact]
    public async Task 見直し_WMIの一覧が読めなければ何もしない_止まらない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1")) { Throw = true };
        var approvals = new FakeApprovals(_ => []);
        Assert.Empty(await RecheckOnce(Rechecker(clock, wmi), clock, approvals));
        Assert.Equal(["List"], wmi.Calls);
        Assert.Empty(approvals.Asked);
    }

    [Fact]
    public async Task 見直し_Detectは記録だけ_切らない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"));
        var log = new List<string>();
        var f = Assert.Single(await RecheckOnce(Rechecker(clock, wmi, ProtectionMode.Detect, log: log), clock, new FakeApprovals(_ => [Allow("user1", expires: Past)])));
        Assert.Equal(["List"], wmi.Calls);
        Assert.Equal(ProtectionMode.Detect, f.Mode);
        Assert.False(f.Disconnected);
        Assert.Equal("定期の見直し: 知らせただけ（Detect）", f.ActionText);
        Assert.Single(log, l => l.StartsWith("UnauthorizedConnection"));
    }

    [Fact]
    public async Task 見直し_同じ接続は重ねて切らない_記録も重ねない_一覧から消えたら忘れる()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1")) { Result = 5 }; // 切れなかった（一覧に残る）
        var log = new List<string>();
        var r = Rechecker(clock, wmi, log: log);
        var approvals = new FakeApprovals(_ => []);
        var f = Assert.Single(await RecheckOnce(r, clock, approvals));
        Assert.False(f.Disconnected);
        Assert.Equal(["Disconnect 1:1: 5"], f.Failed);
        for (var i = 0; i < 3; i++)
        {
            clock.Advance(5);
            Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        }
        Assert.Single(wmi.Calls, c => c.StartsWith("Disconnect"));
        Assert.Single(log, l => l.StartsWith("UnauthorizedConnection"));

        // 一覧から消えたら忘れ、同じキーの新しい接続はまた見る
        wmi.Current = [];
        clock.Advance(5);
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        wmi.Current = [Live("1:1")];
        wmi.Result = 0;
        clock.Advance(5);
        Assert.Single(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        Assert.Equal(2, wmi.Calls.Count(c => c.StartsWith("Disconnect")));
    }

    [Fact]
    public async Task 見直し_Detectも同じ接続の記録を重ねない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1"));
        var log = new List<string>();
        var r = Rechecker(clock, wmi, ProtectionMode.Detect, log: log);
        var approvals = new FakeApprovals(_ => []);
        Assert.Single(await RecheckOnce(r, clock, approvals));
        clock.Advance(5);
        Assert.Empty(await r.TickAsync(approvals.Fetch, CancellationToken.None));
        Assert.Single(log);
    }

    [Fact]
    public async Task 見直し_1回で切る数に上限_残りは次の見直しで()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Enumerable.Range(1, 13).Select(i => Live($"1:{i}", user: $@"CORP\u{i}")).ToArray());
        var approvals = new FakeApprovals(_ => []);
        var r = Rechecker(clock, wmi);
        Assert.Equal(GatewayRecheckSettings.MaxPerPass, (await RecheckOnce(r, clock, approvals)).Count);
        Assert.Equal(10, wmi.Calls.Count(c => c.StartsWith("Disconnect ")));
        wmi.Current = wmi.Current.Skip(10).ToArray(); // 切れたものは一覧から消える
        clock.Advance(5);
        Assert.Equal(3, (await r.TickAsync(approvals.Fetch, CancellationToken.None)).Count);
        Assert.Equal(13, wmi.Calls.Count(c => c.StartsWith("Disconnect ")));
        Assert.Equal(13, wmi.Calls.Where(c => c.StartsWith("Disconnect ")).Distinct().Count());
    }

    [Fact]
    public async Task 見直し_上限は差しかえられる_承認のある接続は数えない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1", user: @"CORP\ok"), Live("1:2", user: @"CORP\a"), Live("1:3", user: @"CORP\b"));
        var approvals = new FakeApprovals(_ => [Allow("ok")]);
        var f = Assert.Single(await RecheckOnce(Rechecker(clock, wmi, max: 1), clock, approvals));
        Assert.Equal(["1:2"], f.DisconnectedKeys);
    }

    [Fact]
    public async Task 見直し_WMIの例外で切れなくても止まらない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new ThrowingDisconnect(Live("1:1"), Live("1:2", user: @"CORP\user2"));
        var findings = await RecheckOnce(Rechecker(clock, wmi), clock, new FakeApprovals(_ => []));
        Assert.Equal(2, findings.Count);
        Assert.All(findings, f => Assert.Equal(["InvalidOperationException"], f.Failed));
    }

    private sealed class ThrowingDisconnect(params GatewayLiveConnection[] live) : IGatewayConnections
    {
        public IReadOnlyList<GatewayLiveConnection> List() => live;
        public uint Disconnect(string connectionKey) => throw new InvalidOperationException("WMI");
        public uint DisconnectUser(string userName) => throw new InvalidOperationException("WMI");
    }

    [Fact]
    public async Task 見直し_送る形はUnauthorizedConnectionにrecheck_イベントのときはrecheckを送らない()
    {
        var clock = new FakeClock(s_now);
        var wmi = new FakeConnections(Live("1:1", resource: "pc01.corp.example"));
        var findings = await RecheckOnce(Rechecker(clock, wmi), clock, new FakeApprovals(_ => [Allow("user1", expires: Past)]));
        using (var doc = JsonDocument.Parse(JsonSerializer.Serialize(GatewayPayload.Findings(findings, "RDG01"), ExmentJson.Options)))
        {
            var e = doc.RootElement[0];
            Assert.Equal("UnauthorizedConnection", e.GetProperty("event_type").GetString());
            Assert.Equal("GatewayNoApproval", e.GetProperty("reason").GetString());
            Assert.Equal("GatewayConnection.Recheck", e.GetProperty("original_event_type").GetString());
            Assert.True(e.GetProperty("recheck").GetBoolean());
            Assert.True(e.GetProperty("session_disconnected").GetBoolean());
            Assert.True(e.GetProperty("via_gateway").GetBoolean());
            Assert.Equal("PC01", e.GetProperty("target_machine").GetString());
            Assert.Equal("pc01.corp.example", e.GetProperty("resource").GetString());
            Assert.Equal(clock.Now, e.GetProperty("timestamp").GetDateTime()); // 見直した時刻
        }

        var eventFindings = Handler(ProtectionMode.Block, new FakeConnections(Live("1:1"))).Handle([Connected()], _ => []);
        using var doc2 = JsonDocument.Parse(JsonSerializer.Serialize(GatewayPayload.Findings(eventFindings, "RDG01"), ExmentJson.Options));
        Assert.False(doc2.RootElement[0].TryGetProperty("recheck", out _));
        Assert.Equal("GatewayConnection.Connected", doc2.RootElement[0].GetProperty("original_event_type").GetString());
    }

    [Fact]
    public void 見直し_いまの接続を判定の形にする_IPv6を正規化()
    {
        var ev = GatewayRechecker.Probe(Live("1:1", ip: "::ffff:198.51.100.7", resource: "pc01.corp.example:3389"), s_now);
        Assert.Equal(GatewayStages.Connected, ev.Stage);
        Assert.Equal("198.51.100.7", ev.ClientAddress);
        Assert.True(ev.ClientAddressIsIp);
        Assert.Equal("PC01", ev.TargetMachine);
        Assert.Equal(GatewayVerdict.Approved, GatewayJudge.Judge(ev, [Allow("user1")], s_now));
    }
}
