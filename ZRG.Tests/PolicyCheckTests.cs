using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Z-06: この PC の RDP のポリシー違反（レジストリ・Firewall の読み取りは差しかえる）。</summary>
public class PolicyCheckTests
{
    private sealed class FakeRegistry : IRegistryReader
    {
        public Dictionary<(string Key, string Name), object> Values { get; } = [];
        public bool Throw { get; set; }

        public object? GetValue(string keyPath, string name)
        {
            if (Throw) throw new UnauthorizedAccessException();
            return Values.GetValueOrDefault((keyPath, name));
        }

        /// <summary><paramref name="cdm"/> は fDisableCdm（既定 1 = ドライブのリダイレクトを許さない。null なら書かない = Windows の既定で許す）。</summary>
        public static FakeRegistry Rdp(int deny = 0, int nla = 1, int port = 3389, int? cdm = 1)
        {
            var r = new FakeRegistry();
            if (cdm is { } c) r.Values[(RdpPolicySource.RdpTcpKey, "fDisableCdm")] = c;
            r.Values[(RdpPolicySource.TerminalServerKey, "fDenyTSConnections")] = deny;
            r.Values[(RdpPolicySource.RdpTcpKey, "UserAuthentication")] = nla;
            r.Values[(RdpPolicySource.RdpTcpKey, "PortNumber")] = port;
            return r;
        }
    }

    private sealed class FakeFirewall : IFirewallReader
    {
        public List<FirewallRuleInfo> Rules { get; } = [];
        public Dictionary<string, bool> Profiles { get; } = new() { ["Domain"] = true, ["Private"] = true, ["Public"] = true };
        public bool Throw { get; set; }

        public IReadOnlyList<FirewallRuleInfo> ReadInboundRules() => Throw ? throw new InvalidOperationException() : Rules;
        public IReadOnlyDictionary<string, bool> ReadProfiles() => Profiles;
    }

    private const int AllProfiles = 0x7FFFFFFF;

    private static FirewallRuleInfo RdpRule(string remote = "*", bool enabled = true, bool allow = true, string ports = "3389",
        string app = @"%SystemRoot%\system32\svchost.exe", string service = "termservice", string name = "リモート デスクトップ - ユーザー モード (TCP 受信)") =>
        new(name, enabled, allow, 6, ports, remote, AllProfiles, app, service);

    private static RdpPolicySnapshot Snap(FakeRegistry reg, FakeFirewall fw) => new RdpPolicySource(reg, fw).Read();

    private static string[] Ids(IEnumerable<PolicyViolation> v) => v.Select(x => x.Id).ToArray();

    // ---- レジストリの読み取り ----

    [Fact]
    public void Source_ReadsRegistry()
    {
        var s = Snap(FakeRegistry.Rdp(deny: 0, nla: 1, port: 50000), new FakeFirewall());
        Assert.True(s.RdpEnabled);
        Assert.True(s.NlaRequired);
        Assert.Equal(50000, s.RdpPort);
        Assert.Empty(s.ReadErrors);
    }

    [Fact]
    public void Source_PolicyOverridesLocal()
    {
        var reg = FakeRegistry.Rdp(deny: 0, nla: 1);
        reg.Values[(RdpPolicySource.PolicyKey, "fDenyTSConnections")] = 1;
        reg.Values[(RdpPolicySource.PolicyKey, "UserAuthentication")] = 0;
        var s = Snap(reg, new FakeFirewall());
        Assert.False(s.RdpEnabled);
        Assert.False(s.NlaRequired);
    }

    [Fact]
    public void Source_MissingValues_Reported()
    {
        var s = Snap(new FakeRegistry(), new FakeFirewall());
        Assert.Null(s.RdpEnabled);
        Assert.Null(s.NlaRequired);
        Assert.Null(s.RdpPort);
        Assert.Equal(3, s.ReadErrors.Count);
    }

    [Fact]
    public void Source_ReadFailures_DoNotThrow()
    {
        var s = Snap(new FakeRegistry { Throw = true }, new FakeFirewall { Throw = true });
        Assert.Contains(s.ReadErrors, e => e.StartsWith("レジストリが読めない"));
        Assert.Contains(s.ReadErrors, e => e.StartsWith("Firewall が読めない"));
        Assert.Null(s.InboundRules);
    }

    // ---- 違反の判定 ----

    [Fact]
    public void Check_Good_NoViolation()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule(remote: "192.0.2.0/255.255.255.0", ports: "50000"));
        fw.Rules.Add(RdpRule(ports: "3389", name: "前のポートの規則")); // 受けていないポートの Any は問わない
        Assert.Empty(PolicyChecker.Check(Snap(FakeRegistry.Rdp(port: 50000), fw), 50000));
    }

    [Fact]
    public void Check_RdpDisabled_NoViolation()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        fw.Profiles["Public"] = false;
        Assert.Empty(PolicyChecker.Check(Snap(FakeRegistry.Rdp(deny: 1, nla: 0), fw), 3389));
    }

    [Fact]
    public void Check_Defaults_AllFound()
    {
        // NLA なし・Any に開く・Firewall の一部が切れている・3389・ZRG の RdpPort が違う
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        fw.Profiles["Public"] = false;
        var v = PolicyChecker.Check(Snap(FakeRegistry.Rdp(nla: 0, cdm: null), fw), 13389);

        Assert.Equal(["P-01", "P-02", "P-03", "P-04", "P-05", "P-06"], Ids(v));
        Assert.All(v, x => Assert.False(string.IsNullOrWhiteSpace(x.Remedy)));
        Assert.Contains("リモート デスクトップ - ユーザー モード", v.Single(x => x.Id == "P-02").Detail);
        Assert.Contains("Public", v.Single(x => x.Id == "P-03").Detail);
        Assert.Contains("13389", v.Single(x => x.Id == "P-05").Detail);
    }

    [Fact]
    public void Check_NlaOff()
    {
        var v = PolicyChecker.Check(Snap(FakeRegistry.Rdp(nla: 0, port: 50000), new FakeFirewall()), 50000);
        var x = Assert.Single(v);
        Assert.Equal("P-01", x.Id);
        Assert.Equal("高", x.Severity);
    }

    [Theory]
    [InlineData("*", true)]
    [InlineData("", true)]
    [InlineData("Any", true)]
    [InlineData("192.0.2.10,*", true)]
    [InlineData("192.0.2.10", false)]
    [InlineData("LocalSubnet", false)]
    [InlineData("192.0.2.0/255.255.255.0,198.51.100.7", false)]
    public void Check_AnyRemote(string remote, bool violation)
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule(remote: remote));
        var v = PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389);
        Assert.Equal(violation, v.Any(x => x.Id == "P-02"));
    }

    [Theory]
    [InlineData(false, true)]  // 無効の allow
    [InlineData(true, false)]  // block だけ
    public void Check_AnyRule_DisabledOrBlock_NotViolation(bool enabled, bool allow)
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule(enabled: enabled, allow: allow));
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389), x => x.Id == "P-02");
    }

    [Fact]
    public void Check_AnyAllow_WithAnyBlock_NotViolation()
    {
        // ZRG の AutoBlockOnStart（ZRG-RDP-Block: すべてのアドレスを block）があれば、block が勝つので開いていない
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        fw.Rules.Add(new FirewallRuleInfo("ZRG-RDP-Block", true, false, 6, "3389", "*", AllProfiles));
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389), x => x.Id == "P-02");
    }

    [Fact]
    public void Check_ZrgAllowRules_NotViolation()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(new FirewallRuleInfo("ZRG-RDP-Allow-192.0.2.10", true, true, 6, "3389", "192.0.2.10/255.255.255.255", AllProfiles));
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389), x => x.Id == "P-02");
    }

    [Fact]
    public void Check_ManyRules_DetailShortened()
    {
        var fw = new FakeFirewall();
        for (var i = 0; i < 8; i++) fw.Rules.Add(RdpRule(name: $"規則{i}"));
        var x = PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389).Single(v => v.Id == "P-02");
        Assert.Contains("規則4", x.Detail);
        Assert.DoesNotContain("規則5", x.Detail);
        Assert.Contains("ほか 3 件", x.Detail);
    }

    // ---- 規則が RDP にかかるか ----

    [Theory]
    [InlineData(6, "3389", "", "", "", true)]
    [InlineData(6, "*", "", "", "", true)]                 // すべてのポート・すべてのプログラム
    [InlineData(256, "3389", "", "", "", true)]            // すべてのプロトコル
    [InlineData(17, "3389", "", "", "", false)]            // UDP
    [InlineData(6, "3390", "", "", "", false)]
    [InlineData(6, "80,443,3389", "", "", "", true)]
    [InlineData(6, "3000-4000", "", "", "", true)]
    [InlineData(6, "4000-5000", "", "", "", false)]
    [InlineData(6, "RPC", "", "", "", false)]
    [InlineData(6, "3389", @"C:\Windows\System32\svchost.exe", "termservice", "", true)]
    [InlineData(6, "3389", @"%SystemRoot%\system32\svchost.exe", "", "", true)]
    [InlineData(6, "*", @"C:\Program Files\Skype\Skype.exe", "", "", false)]  // そのプログラムにだけ効く
    [InlineData(6, "*", @"%SystemRoot%\system32\RdpSa.exe", "", "", false)]   // シャドウ
    [InlineData(6, "*", @"C:\Windows\System32\svchost.exe", "Dnscache", "", false)]
    [InlineData(6, "", "", "", "S-1-15-2-1", false)]                          // UWP のアプリ
    public void MatchesRdp(int protocol, string ports, string app, string service, string package, bool expected)
    {
        var rule = new FirewallRuleInfo("r", true, true, protocol, ports, "*", AllProfiles, app, service, package);
        Assert.Equal(expected, PolicyChecker.MatchesRdp(rule, 3389));
    }

    [Theory]
    [InlineData(0x7FFFFFFF, "すべてのプロファイル")]
    [InlineData(7, "すべてのプロファイル")]
    [InlineData(1, "Domain")]
    [InlineData(6, "Private・Public")]
    public void ProfileText(int profiles, string expected)
    {
        Assert.Equal(expected, PolicyChecker.ProfileText(profiles));
    }

    // ---- ドライブのリダイレクト（P-06。Z-09） ----

    [Theory]
    [InlineData(null, true)] // 値がない: Windows の既定で許す
    [InlineData(0, true)]
    [InlineData(1, false)]
    public void Source_DriveRedirection_FromRdpTcp(int? cdm, bool allowed)
    {
        var s = Snap(FakeRegistry.Rdp(cdm: cdm), new FakeFirewall());
        Assert.Equal(allowed, s.DriveRedirectionAllowed);
        Assert.Empty(s.ReadErrors); // 値がなくても「読めない」にしない
    }

    [Theory]
    [InlineData(0, 1, false)] // グループ ポリシーで止めている
    [InlineData(1, 0, true)]  // グループ ポリシーで許している
    public void Source_DriveRedirection_PolicyWins(int local, int policy, bool allowed)
    {
        var reg = FakeRegistry.Rdp(cdm: local);
        reg.Values[(RdpPolicySource.PolicyKey, "fDisableCdm")] = policy;
        Assert.Equal(allowed, Snap(reg, new FakeFirewall()).DriveRedirectionAllowed);
    }

    [Fact]
    public void Check_DriveRedirectionAllowed_P06()
    {
        var x = PolicyChecker.Check(Snap(FakeRegistry.Rdp(port: 50000, cdm: 0), new FakeFirewall()), 50000).Single();
        Assert.Equal(("P-06", "中"), (x.Id, x.Severity));
        Assert.Contains("fDisableCdm", x.Detail);
        Assert.Contains(@"\\tsclient\C", x.Detail);
        Assert.Contains("ドライブのリダイレクトを許可しない", x.Remedy);
        Assert.Empty(PolicyChecker.Check(Snap(FakeRegistry.Rdp(port: 50000, cdm: 1), new FakeFirewall()), 50000));
        // RDP が無効なら問わない
        Assert.Empty(PolicyChecker.Check(Snap(FakeRegistry.Rdp(deny: 1, cdm: 0), new FakeFirewall()), 3389));
        // 読めなかった（null）ときは違反にしない
        Assert.Empty(PolicyChecker.Check(new RdpPolicySnapshot(true, true, 50000, [], null, []), 50000));
    }

    // ---- 記録と間隔 ----

    [Fact]
    public void Monitor_LogsViolationsWithRemedy()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        var log = new List<string>();
        var m = new PolicyMonitor(new RdpPolicySource(FakeRegistry.Rdp(nla: 0), fw), 3389, log.Add, NullLogger.Instance);

        var v = m.RunOnce(new DateTime(2026, 11, 30, 10, 0, 0));

        Assert.Equal(["P-01", "P-02", "P-04"], Ids(v));
        Assert.Equal(3, log.Count);
        Assert.All(log, l => Assert.Contains("対処: ", l));
        Assert.Equal(new DateTime(2026, 11, 30, 10, 0, 0), m.LastRun);
    }

    [Fact]
    public void Monitor_NoViolation_LogsOnce()
    {
        var log = new List<string>();
        var m = new PolicyMonitor(new RdpPolicySource(FakeRegistry.Rdp(deny: 1), new FakeFirewall()), 3389, log.Add, NullLogger.Instance);
        Assert.Empty(m.RunOnce(DateTime.Now));
        Assert.Equal(["ポリシーの確認: 違反なし（RDP は無効）"], log);
    }

    [Fact]
    public void Monitor_ReadErrors_Logged()
    {
        var log = new List<string>();
        var m = new PolicyMonitor(new RdpPolicySource(new FakeRegistry(), new FakeFirewall { Throw = true }), 3389, log.Add, NullLogger.Instance);
        m.RunOnce(DateTime.Now);
        Assert.Contains(log, l => l.Contains("Firewall が読めない"));
        Assert.Contains(log, l => l.Contains("RDP が有効か読めない"));
    }

    [Theory]
    [InlineData(null, 0, 60, true)]     // 起動のとき
    [InlineData(null, 0, 0, true)]
    [InlineData(0, 59, 60, false)]
    [InlineData(0, 60, 60, true)]
    [InlineData(0, 600, 0, false)]      // 0 は起動のときだけ
    [InlineData(0, 600, -1, false)]
    public void Monitor_IsDue(int? lastMinute, int nowMinute, int interval, bool expected)
    {
        var t0 = new DateTime(2026, 11, 30, 0, 0, 0);
        DateTime? last = lastMinute is { } m ? t0.AddMinutes(m) : null;
        Assert.Equal(expected, PolicyMonitor.IsDue(last, t0.AddMinutes(nowMinute), interval));
    }

    // ---- P-07（Z-11）: ゲートウェイ以外にも RDP が開いている ----

    private static readonly GatewayList Gateway = GatewayList.Parse("192.0.2.50, 10.1.2.0/24", out _);

    private static FirewallRuleInfo ZrgAllow(string remote, string name = "ZRG-RDP-Allow-x") =>
        new(name, true, true, 6, "3389", remote, AllProfiles);

    [Fact]
    public void P07_GatewayAddressesが空なら出さない()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        fw.Rules.Add(ZrgAllow("198.51.100.7/255.255.255.255"));
        var before = PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389);
        Assert.DoesNotContain(before, x => x.Id == "P-07");
        Assert.Equal(Ids(before), Ids(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, GatewayList.Empty)));
        Assert.Equal(Ids(before), Ids(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, null)));
    }

    [Fact]
    public void P07_ゲートウェイだけに開いていれば出さない()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(ZrgAllow("192.0.2.50/255.255.255.255", "ZRG-RDP-Allow-192.0.2.50"));
        fw.Rules.Add(ZrgAllow("10.1.2.0/255.255.255.0"));
        fw.Rules.Add(ZrgAllow("10.1.2.16/255.255.255.240,192.0.2.50"));
        fw.Rules.Add(ZrgAllow("10.1.2.5-10.1.2.9"));
        fw.Rules.Add(RdpRule(enabled: false));                     // 無効
        fw.Rules.Add(RdpRule(remote: "198.51.100.7", ports: "80")); // RDP でない
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, Gateway), x => x.Id == "P-07");
    }

    [Theory]
    [InlineData("*", "高")]
    [InlineData("", "高")]
    [InlineData("Any", "高")]
    [InlineData("198.51.100.7/255.255.255.255", "中")]
    [InlineData("192.0.2.51", "中")]
    [InlineData("10.1.0.0/255.255.0.0", "中")]         // ゲートウェイの CIDR より広い
    [InlineData("10.1.2.0/255.255.254.0", "中")]
    [InlineData("10.1.2.250-10.1.3.5", "中")]          // 範囲の終わりが外
    [InlineData("192.0.2.50,198.51.100.7", "中")]      // 一部が外
    [InlineData("LocalSubnet", "中")]                  // 言葉は外とみなす
    [InlineData("10.1.2.0/255.0.255.0", "中")]         // 続きでないマスクは読めない＝外
    [InlineData("2001:db8::/64", "中")]
    public void P07_ゲートウェイ以外に開いていれば出す(string remote, string severity)
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(ZrgAllow("192.0.2.50/255.255.255.255", "ZRG-RDP-Allow-192.0.2.50"));
        fw.Rules.Add(ZrgAllow(remote, "外の規則"));
        var v = PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, Gateway).Single(x => x.Id == "P-07");
        Assert.Equal(severity, v.Severity);
        Assert.Contains("「外の規則」", v.Detail);
        Assert.DoesNotContain("ZRG-RDP-Allow-192.0.2.50", v.Detail);
        Assert.Contains("192.0.2.50・10.1.2.0/24", v.Detail);
        Assert.Contains("AutoBlockOnStart", v.Remedy);
    }

    [Fact]
    public void P07_すべてを止める規則があれば出さない_RDPが無効でも出さない()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        fw.Rules.Add(new FirewallRuleInfo("ZRG-RDP-Block", true, false, 6, "3389", "*", AllProfiles));
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, Gateway), x => x.Id == "P-07");

        var fw2 = new FakeFirewall();
        fw2.Rules.Add(RdpRule());
        Assert.Empty(PolicyChecker.Check(Snap(FakeRegistry.Rdp(deny: 1), fw2), 3389, Gateway));
    }

    [Fact]
    public void P07_RDPのポートを見る()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(ZrgAllow("198.51.100.7")); // 3389 の規則
        Assert.DoesNotContain(PolicyChecker.Check(Snap(FakeRegistry.Rdp(port: 50000), fw), 50000, Gateway), x => x.Id == "P-07");
        Assert.Contains(PolicyChecker.Check(Snap(FakeRegistry.Rdp(), fw), 3389, Gateway), x => x.Id == "P-07");
    }

    [Fact]
    public void P07_Monitorはゲートウェイを渡す()
    {
        var fw = new FakeFirewall();
        fw.Rules.Add(RdpRule());
        var log = new List<string>();
        Assert.Contains(new PolicyMonitor(new RdpPolicySource(FakeRegistry.Rdp(), fw), 3389, log.Add, NullLogger.Instance, Gateway).RunOnce(DateTime.Now), x => x.Id == "P-07");
        Assert.Contains(log, l => l.StartsWith("ポリシー違反 P-07"));
        Assert.DoesNotContain(new PolicyMonitor(new RdpPolicySource(FakeRegistry.Rdp(), fw), 3389, null, NullLogger.Instance).RunOnce(DateTime.Now), x => x.Id == "P-07");
    }
}