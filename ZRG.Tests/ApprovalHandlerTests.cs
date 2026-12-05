using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

public class ApprovalHandlerTests
{
    // 2026-11-30 10:00
    private DateTime _now = new(2026, 11, 30, 10, 0, 0);
    private readonly FakeNetsh _netsh = new();
    private readonly List<string> _log = [];
    private readonly HashSet<string> _whitelist = [];
    private readonly FirewallService _fw;
    private readonly ApprovalHandler _handler;

    public ApprovalHandlerTests()
    {
        _fw = FakeNetsh.CreateService(_netsh);
        _handler = new ApprovalHandler(_fw, () => _now, a => _whitelist.Contains(a), _log.Add, NullLogger.Instance);
    }

    private (FakeNetsh Netsh, List<string> Log) Apply(params ApprovalRecord[] approvals)
    {
        _handler.Apply(approvals);
        return (_netsh, _log);
    }

    private static readonly string NoExpiry = ApprovalHandler.RuleDescription(null);

    private static ApprovalRecord Allow(string address, string? expires = null, string user = "user01") =>
        new() { Action = "allow", UserName = user, RemoteAddress = address, ExpiresAt = expires };

    [Fact]
    public void allowのIPだけ開ける()
    {
        var (netsh, log) = Apply(new ApprovalRecord { Action = "allow", UserName = "user01", RemoteAddress = "192.0.2.10" });

        Assert.Equal([FirewallRules.ShowRule("ZRG-RDP-Allow-192.0.2.10"), FirewallRules.AddAllowRule("192.0.2.10", 3389, NoExpiry)], netsh.Calls);
        Assert.Equal(["承認: user01 (192.0.2.10) → RDP 許可"], log);
    }

    [Fact]
    public void revokeは閉じる()
    {
        var (netsh, log) = Apply(new ApprovalRecord { Action = "revoke", UserName = "user01", RemoteAddress = "192.0.2.10" });

        Assert.Equal([FirewallRules.DeleteRule(FirewallRules.AllowRuleName("192.0.2.10"))], netsh.Calls);
        Assert.Single(log);
    }

    [Theory]
    [InlineData("deny", "192.0.2.10")]
    [InlineData("", "192.0.2.10")]
    [InlineData("Allow", "192.0.2.10")] // 大文字小文字は区別する
    [InlineData("allow", "")]
    [InlineData("revoke", "")]
    public void ほかは無視する(string action, string address)
    {
        var (netsh, log) = Apply(new ApprovalRecord { Action = action, RemoteAddress = address });

        Assert.Empty(netsh.Calls);
        Assert.Empty(log);
    }

    [Fact]
    public void 同じ承認を3回受けても規則は1回だけ_ログも1回()
    {
        var approval = new ApprovalRecord { Action = "allow", UserName = "user01", RemoteAddress = "192.0.2.10" };
        for (var i = 0; i < 3; i++)
            _handler.Apply([approval]);

        Assert.Equal(1, _netsh.AddCount);
        Assert.Single(_log);
    }

    [Theory]
    [InlineData("any")]
    [InlineData("1.2.3.4 remoteip=any")]
    [InlineData("192.0.2.10 ")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("1.2.3.4\" dir=out")]
    public void 不正なIPの承認はnetshに渡さない(string address)
    {
        var (netsh, log) = Apply(
            new ApprovalRecord { Action = "allow", UserName = "user01", RemoteAddress = address },
            new ApprovalRecord { Action = "revoke", UserName = "user01", RemoteAddress = address });

        Assert.Empty(netsh.Calls);
        Assert.Equal(2, log.Count);
        Assert.All(log, l => Assert.Contains("反映できません", l));
    }

    [Fact]
    public void 混ざっていても順に反映する()
    {
        var (netsh, _) = Apply(
            new ApprovalRecord { Action = "allow", RemoteAddress = "192.0.2.10" },
            new ApprovalRecord { Action = "pending", RemoteAddress = "192.0.2.11" },
            new ApprovalRecord { Action = "allow", RemoteAddress = "2001:db8::1" });

        Assert.Equal(
            [
                FirewallRules.ShowRule("ZRG-RDP-Allow-192.0.2.10"),
                FirewallRules.AddAllowRule("192.0.2.10", 3389, NoExpiry),
                FirewallRules.ShowRule("ZRG-RDP-Allow-2001:db8::1"),
                FirewallRules.AddAllowRule("2001:db8::1", 3389, NoExpiry),
            ],
            netsh.Calls);
    }

    [Fact]
    public void APIのJSONはsnake_caseで読む()
    {
        const string json = """
            [
              {"action":"allow","user_name":"user01","remote_address":"192.0.2.10"},
              {"action":"revoke","user_name":"user02","remote_address":"192.0.2.11","extra":1}
            ]
            """;
        var list = JsonSerializer.Deserialize<List<ApprovalRecord>>(json, ExmentJson.Options);

        Assert.NotNull(list);
        Assert.Equal(2, list.Count);
        Assert.Equal("user01", list[0].UserName);
        Assert.Equal("192.0.2.10", list[0].RemoteAddress);
        Assert.Equal("revoke", list[1].Action);
        Assert.Null(list[0].ExpiresAt);
    }

    // ---- expires_at（Z-08 の ApprovalExpired） ----

    [Fact]
    public void expires_atを読む_ExmentZRGの形()
    {
        // ExmentZRG 0.1.0 は Carbon の toIso8601String（+09:00 つき）。null・数・字でないものがあっても、一覧ぜんぶが読めなくならない
        const string json = """
            [
              {"action":"allow","user_name":"a","remote_address":"192.0.2.10","expires_at":"2026-11-30T23:59:59+09:00"},
              {"action":"allow","user_name":"b","remote_address":"192.0.2.11","expires_at":null},
              {"action":"allow","user_name":"c","remote_address":"192.0.2.12"},
              {"action":"allow","user_name":"d","remote_address":"192.0.2.13","expires_at":12345},
              {"action":"allow","user_name":"e","remote_address":"192.0.2.14","expires_at":{"x":1}}
            ]
            """;
        var list = JsonSerializer.Deserialize<List<ApprovalRecord>>(json, ExmentJson.Options)!;

        Assert.Equal(5, list.Count);
        Assert.Equal("2026-11-30T23:59:59+09:00", list[0].ExpiresAt);
        Assert.Null(list[1].ExpiresAt);
        Assert.Null(list[2].ExpiresAt);
        Assert.Equal("12345", list[3].ExpiresAt);
        Assert.False(ApprovalExpiry.TryParse(list[3].ExpiresAt, out _));
        Assert.False(ApprovalExpiry.TryParse(list[4].ExpiresAt, out _));
    }

    [Fact]
    public void expires_atの読み取り_時差つきはこのPCの時刻にする()
    {
        var offset = new DateTimeOffset(2026, 11, 30, 23, 59, 59, TimeSpan.FromHours(9));
        Assert.True(ApprovalExpiry.TryParse("2026-11-30T23:59:59+09:00", out var e));
        Assert.Equal(offset.LocalDateTime, e);
        Assert.Equal(DateTimeKind.Local, e!.Value.Kind);

        Assert.True(ApprovalExpiry.TryParse("2026-11-30T14:59:59Z", out var utc));
        Assert.Equal(offset.LocalDateTime, utc);
    }

    [Theory]
    [InlineData("2026-11-30T23:59:00", 2026, 11, 30, 23, 59, 0)]   // 時差なしはこの PC の時刻
    [InlineData("2026-11-30 18:00", 2026, 11, 30, 18, 0, 0)]
    [InlineData("2026-11-30", 2026, 11, 30, 23, 59, 59)]          // 日付だけはその日の終わり
    public void expires_atの読み取り_時差なしと日付だけ(string text, int y, int mo, int d, int h, int mi, int s)
    {
        Assert.True(ApprovalExpiry.TryParse(text, out var e));
        Assert.Equal(new DateTime(y, mo, d, h, mi, s), e);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void expires_atがないのは期限なし(string? text)
    {
        Assert.True(ApprovalExpiry.TryParse(text, out var e));
        Assert.Null(e);
    }

    [Theory]
    [InlineData("tomorrow")]
    [InlineData("12345")]
    [InlineData("11/30/2026 23:59")]
    [InlineData("2026-13-01T00:00:00")]
    [InlineData("2026-11-30T25:00:00")]
    [InlineData("2026-11-31")]
    public void expires_atが読めない(string text)
    {
        Assert.False(ApprovalExpiry.TryParse(text, out _));
    }

    [Fact]
    public void 読めない期限の承認は使わない_警告は1度()
    {
        for (var i = 0; i < 3; i++)
            Apply(Allow("192.0.2.10", "tomorrow"));

        Assert.Empty(_netsh.Calls);
        Assert.Empty(_handler.OpenedAddresses);
        var w = Assert.Single(_log);
        Assert.Contains("承認の期限が読めません", w);
        Assert.Contains("使いません", w);
    }

    [Fact]
    public void 読めない期限に変わったら_開けていた許可を外す()
    {
        Apply(Allow("192.0.2.10", "2026-11-30T18:00:00"));
        Assert.Contains("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);

        Apply(Allow("192.0.2.10", "bad"));
        Assert.DoesNotContain("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
        Assert.False(_fw.IsAllowed("192.0.2.10"));
    }

    [Fact]
    public void 期限が来たら許可の規則を外す()
    {
        var grants = _handler.Apply([Allow("192.0.2.10", "2026-11-30T18:00:00")]);
        Assert.Equal(new DateTime(2026, 11, 30, 18, 0, 0), Assert.Single(grants).ExpiresAt);
        Assert.Contains("（期限 2026-11-30 18:00）", _log[0]);
        Assert.True(_fw.IsAllowed("192.0.2.10"));

        _now = new DateTime(2026, 11, 30, 17, 59, 59);
        Assert.Empty(_handler.RemoveExpired());
        _now = new DateTime(2026, 11, 30, 18, 0, 0);
        Assert.Equal(["192.0.2.10"], _handler.RemoveExpired());

        Assert.DoesNotContain("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
        Assert.False(_fw.IsAllowed("192.0.2.10"));
        Assert.Contains(_log, l => l.Contains("承認の期限が来た") && l.Contains("RDP 許可を削除しました"));
        Assert.Empty(_handler.RemoveExpired()); // 2 度は外さない
    }

    [Fact]
    public void 一覧から消えた承認の許可を外す()
    {
        Apply(Allow("192.0.2.10", "2026-11-30T18:00:00"), Allow("192.0.2.11"));
        Apply(Allow("192.0.2.11")); // 192.0.2.10 は返ってこなくなった（取り消し・期限）

        Assert.DoesNotContain("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
        Assert.Contains("ZRG-RDP-Allow-192.0.2.11", _netsh.ExistingRules);
        Assert.Contains(_log, l => l.Contains("承認が一覧からなくなった") && l.Contains("192.0.2.10"));
        Assert.Equal(["192.0.2.11"], _handler.OpenedAddresses);
    }

    [Fact]
    public void 期限が来て一覧から消えたときは_期限が来たと書く()
    {
        Apply(Allow("192.0.2.10", "2026-11-30T18:00:00"));
        _now = new DateTime(2026, 11, 30, 18, 0, 30);
        Apply();
        Assert.Contains(_log, l => l.StartsWith("承認の期限が来た") && l.Contains("192.0.2.10"));
        Assert.DoesNotContain("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
    }

    [Fact]
    public void 期限の過ぎた承認が返ってきても開けない()
    {
        _now = new DateTime(2026, 11, 30, 18, 0, 0);
        Apply(Allow("192.0.2.10", "2026-11-30T18:00:00"));
        Assert.Empty(_netsh.Calls);
        Assert.Empty(_handler.OpenedAddresses);
    }

    [Fact]
    public void whitelistにあるIPは_期限が来ても一覧から消えても外さない()
    {
        _whitelist.Add("192.0.2.10");
        Apply(Allow("192.0.2.10", "2026-11-30T18:00:00"));
        _now = new DateTime(2026, 11, 30, 18, 0, 0);
        _handler.RemoveExpired();
        Assert.Contains("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
        Assert.True(_fw.IsAllowed("192.0.2.10"));
        Assert.Contains(_log, l => l.Contains("whitelist にあるので"));

        _whitelist.Add("192.0.2.11");
        Apply(Allow("192.0.2.11"));
        Apply();
        Assert.Contains("ZRG-RDP-Allow-192.0.2.11", _netsh.ExistingRules);
    }

    [Fact]
    public void 同じIPの承認がいくつもあれば_いちばん遅い期限まで開ける()
    {
        var grants = _handler.Apply([
            Allow("192.0.2.10", "2026-11-30T12:00:00", "a"),
            Allow("192.0.2.10", "2026-11-30T18:00:00", "b"),
        ]);
        Assert.Equal(2, grants.Count);
        _now = new DateTime(2026, 11, 30, 12, 0, 0);
        Assert.Empty(_handler.RemoveExpired());
        _now = new DateTime(2026, 11, 30, 18, 0, 0);
        Assert.Single(_handler.RemoveExpired());
    }

    [Fact]
    public void 期限のない承認と期限つきの承認が同じIPなら_期限で外さない()
    {
        Apply(Allow("192.0.2.10", "2026-11-30T12:00:00", "a"), Allow("192.0.2.10", null, "b"));
        _now = new DateTime(2026, 12, 5);
        Assert.Empty(_handler.RemoveExpired());
        Assert.Contains("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
    }

    [Fact]
    public void 承認が延びたらもう一度書く()
    {
        Apply(Allow("192.0.2.10", "2026-11-30T12:00:00"));
        Apply(Allow("192.0.2.10", "2026-11-30T12:00:00"));
        Apply(Allow("192.0.2.10", "2026-11-30T20:00:00"));
        Assert.Equal(2, _log.Count);
        Assert.Contains("2026-11-30 20:00", _log[1]);
        Assert.Equal(1, _netsh.AddCount);
        _now = new DateTime(2026, 11, 30, 12, 0, 0);
        Assert.Empty(_handler.RemoveExpired());
    }

    [Fact]
    public void 同じIPに有効なallowがあればrevokeで閉じない()
    {
        Apply(Allow("192.0.2.10", null, "b"), new ApprovalRecord { Action = "revoke", UserName = "a", RemoteAddress = "192.0.2.10" });
        Assert.Contains("ZRG-RDP-Allow-192.0.2.10", _netsh.ExistingRules);
    }

    [Fact]
    public void 同じrevokeが続いても書くのは1度()
    {
        var revoke = new ApprovalRecord { Action = "revoke", UserName = "a", RemoteAddress = "192.0.2.10" };
        for (var i = 0; i < 3; i++) Apply(revoke);
        Assert.Single(_log);
    }

    [Fact]
    public void 承認のURLにはPCの名前を付ける()
    {
        Assert.Equal("https://x/zrg/approvals?machine=PC1", ExmentEvents.ApprovalsUrl("https://x", "PC1"));
        Assert.Equal("https://x/zrg/approvals?machine=A%26B%20C", ExmentEvents.ApprovalsUrl("https://x", "A&B C"));
    }
}
