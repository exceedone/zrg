using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-08・Z-07: 承認で足した規則に印と期限（説明）を残し、サービスを起動し直したあと・Exment が読めないときも、期限の過ぎたものを外す。
/// 一覧にないものは、はじめて一覧を読めたときに外す。印のない規則・whitelist の IP の規則は外さない。
/// </summary>
public class ApprovalRulesRestartTests
{
    private DateTime _now = new(2026, 11, 30, 10, 0, 0);
    private readonly FakeNetsh _netsh = new();
    private readonly List<string> _log = [];
    private readonly HashSet<string> _whitelist = [];

    private (FirewallService Fw, ApprovalHandler Handler) Start()
    {
        var fw = FakeNetsh.CreateService(_netsh);
        return (fw, new ApprovalHandler(fw, () => _now, a => _whitelist.Contains(a), _log.Add, NullLogger.Instance));
    }

    private static ApprovalRecord Allow(string address, string? expires = null, string user = "user01") =>
        new() { Action = "allow", UserName = user, RemoteAddress = address, ExpiresAt = expires };

    private static string Rule(string address) => FirewallRules.AllowRuleName(address);

    /// <summary>前の起動: 期限が 12 時・18 時・なしの 3 つを開けた。</summary>
    private void PreviousRun()
    {
        var (_, h) = Start();
        h.Apply([Allow("192.0.2.10", "2026-11-30T12:00:00"), Allow("192.0.2.11", "2026-11-30T18:00:00"), Allow("192.0.2.12")]);
        _log.Clear();
    }

    [Fact]
    public void 説明に印と期限を残す()
    {
        PreviousRun();
        var noon = new DateTimeOffset(new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Local));
        Assert.Equal($"ZRG approval; expires={noon:yyyy-MM-ddTHH:mm:sszzz}", _netsh.Descriptions[Rule("192.0.2.10")]);
        Assert.Equal("ZRG approval; expires=none", _netsh.Descriptions[Rule("192.0.2.12")]);
        Assert.Contains(_netsh.Calls, c => c.Contains("description=\"ZRG approval; expires=none\""));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("2026-11-30T23:59:59")]
    public void 説明は読み戻せる(string? expires)
    {
        DateTime? e = expires == null ? null : DateTime.Parse(expires);
        Assert.True(ApprovalHandler.TryParseRuleDescription(ApprovalHandler.RuleDescription(e), out var back));
        Assert.Equal(e, back);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ZRG whitelist")]
    [InlineData("ZRG approval")]
    [InlineData("ZRG approval; expires=bad")]
    [InlineData("zrg approval; expires=none")]
    public void 印のない説明は読まない(string description)
    {
        Assert.False(ApprovalHandler.TryParseRuleDescription(description, out _));
    }

    [Theory]
    [InlineData("a\" dir=out")]
    [InlineData("x remoteip=any\"")]
    [InlineData("")]
    public void netshに渡せない説明は断る(string description)
    {
        Assert.False(FirewallRules.IsSafeDescription(description));
        Assert.Throws<ArgumentException>(() => FirewallRules.AddAllowRule("192.0.2.10", 3389, description));
    }

    [Fact]
    public void 起動し直したとき_Exmentが読めなくても_期限の過ぎた規則は外れ_期限内と期限なしは残る()
    {
        PreviousRun();
        _now = new DateTime(2026, 11, 30, 13, 0, 0); // 止めている間に 12 時の期限が来た
        var (fw, h) = Start();
        Assert.Equal(3, h.LoadRules(_netsh.ToRuleInfos()));
        Assert.Equal(["192.0.2.10"], h.RemoveExpired()); // Exment は読めない（Apply を呼ばない）

        Assert.DoesNotContain(Rule("192.0.2.10"), _netsh.ExistingRules);
        Assert.Contains(Rule("192.0.2.11"), _netsh.ExistingRules);
        Assert.Contains(Rule("192.0.2.12"), _netsh.ExistingRules);
        Assert.True(fw.IsAllowed("192.0.2.11")); // 期限内は許可したものとして数える
        Assert.True(fw.IsAllowed("192.0.2.12"));
        Assert.Contains(_log, l => l.StartsWith("承認の期限が来た") && l.Contains("前回の起動で開けたもの"));

        // Exment が読めないまま、ポーリングごとに: 18 時で外れ、期限なしは残る
        _now = new DateTime(2026, 11, 30, 18, 0, 0);
        Assert.Equal(["192.0.2.11"], h.RemoveExpired());
        _now = new DateTime(2026, 12, 3);
        Assert.Empty(h.RemoveExpired());
        Assert.Contains(Rule("192.0.2.12"), _netsh.ExistingRules);
    }

    [Fact]
    public void はじめて一覧を読めたら_一覧にない規則を外し_一覧にあるものは残す()
    {
        PreviousRun();
        var addsBefore = _netsh.AddCount;
        var (_, h) = Start();
        h.LoadRules(_netsh.ToRuleInfos());
        h.RemoveExpired();
        Assert.Equal(3, _netsh.ExistingRules.Count); // 読めるまでは外さない

        h.Apply([Allow("192.0.2.11", "2026-11-30T18:00:00")]); // 192.0.2.10・192.0.2.12 は止めている間に取り消された

        Assert.Equal([Rule("192.0.2.11")], _netsh.ExistingRules);
        Assert.Contains(_log, l => l.StartsWith("承認が一覧からなくなった") && l.Contains("192.0.2.12"));
        Assert.Equal(addsBefore, _netsh.AddCount); // 残したものは足し直さない
    }

    [Fact]
    public void whitelist_印のない規則_手で作った規則は残す()
    {
        PreviousRun();
        _netsh.ExistingRules.Add(Rule("192.0.2.20"));                 // 前の版・whitelist（印なし）
        _netsh.ExistingRules.Add(Rule("192.0.2.21"));
        _netsh.Descriptions[Rule("192.0.2.21")] = "ZRG whitelist";
        _netsh.ExistingRules.Add("Admin RDP from office");             // 管理者が手で作った
        _netsh.ExistingRules.Add(Rule("any"));                          // ZRG が足した形でない
        _netsh.ExistingRules.Add(Rule("192.0.2.22"));                  // whitelist の IP（印あり・期限切れ）
        _netsh.Descriptions[Rule("192.0.2.22")] = ApprovalHandler.RuleDescription(new DateTime(2026, 11, 30, 9, 0, 0));
        _whitelist.Add("192.0.2.22");

        _now = new DateTime(2026, 12, 1);
        var (_, h) = Start();
        Assert.Equal(3, h.LoadRules(_netsh.ToRuleInfos()));
        h.RemoveExpired();
        h.Apply([]);

        Assert.Equal(
            new[] { Rule("192.0.2.20"), Rule("192.0.2.21"), Rule("192.0.2.22"), "Admin RDP from office", Rule("any") }.Order(),
            _netsh.ExistingRules.Order());
        var w = Assert.Single(_log, l => l.StartsWith("承認の印のない"));
        Assert.Contains("2 件", w);
        Assert.Contains("192.0.2.20", w);
    }

    [Fact]
    public void 印のない前の版の規則も_いまの承認にあれば印を付けて扱う()
    {
        _netsh.ExistingRules.Add(Rule("192.0.2.10"));
        var (_, h) = Start();
        Assert.Equal(0, h.LoadRules(_netsh.ToRuleInfos()));
        h.Apply([Allow("192.0.2.10", "2026-11-30T12:00:00")]);

        Assert.True(ApprovalHandler.TryParseRuleDescription(_netsh.Descriptions[Rule("192.0.2.10")], out var e));
        Assert.Equal(new DateTime(2026, 11, 30, 12, 0, 0), e);
        Assert.Equal(0, _netsh.AddCount);
    }

    [Fact]
    public void 期限が延びたら説明を書きかえる_同じなら書かない()
    {
        var (_, h) = Start();
        h.Apply([Allow("192.0.2.10", "2026-11-30T12:00:00")]);
        h.Apply([Allow("192.0.2.10", "2026-11-30T12:00:00")]);
        Assert.DoesNotContain(_netsh.Calls, c => c.StartsWith("advfirewall firewall set rule"));

        h.Apply([Allow("192.0.2.10", "2026-11-30T20:00:00")]);
        Assert.Single(_netsh.Calls, c => c.StartsWith("advfirewall firewall set rule"));
        Assert.True(ApprovalHandler.TryParseRuleDescription(_netsh.Descriptions[Rule("192.0.2.10")], out var e));
        Assert.Equal(new DateTime(2026, 11, 30, 20, 0, 0), e);

        // 起動し直しても、延びた期限で見る
        _now = new DateTime(2026, 11, 30, 13, 0, 0);
        var (_, h2) = Start();
        h2.LoadRules(_netsh.ToRuleInfos());
        Assert.Empty(h2.RemoveExpired());
    }

    [Fact]
    public void whitelistのIPの承認には印を付けない()
    {
        _whitelist.Add("192.0.2.10");
        var (_, h) = Start();
        h.Apply([Allow("192.0.2.10", "2026-11-30T12:00:00")]);
        Assert.False(_netsh.Descriptions.ContainsKey(Rule("192.0.2.10")));
    }
}
