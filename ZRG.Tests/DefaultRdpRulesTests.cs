using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>
/// Z-19: すべてのアドレスを block する規則を足さず、Windows の「リモート デスクトップ」の規則を無効にする。
/// 止めたら戻す。前の版の ZRG-RDP-Block は消す（規則の読み書きは差しかえる。本物の Firewall に触らない）。
/// </summary>
public class DefaultRdpRulesTests
{
    private const string RdpGroup = "@FirewallAPI.dll,-28752";

    private sealed class FakeRuleStore : IDefaultRuleStore
    {
        public List<DefaultRuleInfo> Rules { get; } = [];
        public List<(string Key, bool Enabled)> Changes { get; } = [];
        public bool ThrowOnSet { get; set; }

        public IReadOnlyList<DefaultRuleInfo> ReadInbound() => Rules.ToList();

        public bool SetEnabled(string key, bool enabled)
        {
            if (ThrowOnSet) throw new UnauthorizedAccessException();
            Changes.Add((key, enabled));
            var found = false;
            for (var i = 0; i < Rules.Count; i++)
            {
                if (Rules[i].Key != key) continue;
                Rules[i] = Rules[i] with { Enabled = enabled };
                found = true;
            }
            return found;
        }

        public bool IsEnabled(string key) => Rules.Single(r => r.Key == key).Enabled;

        /// <summary>Windows 10 の既定（TCP・UDP・シャドウ）と、ほかのグループの規則。</summary>
        public static FakeRuleStore Windows()
        {
            var s = new FakeRuleStore();
            s.Rules.Add(new("rdp-tcp", "リモート デスクトップ - ユーザー モード (TCP 受信)", RdpGroup, true, true));
            s.Rules.Add(new("rdp-udp", "リモート デスクトップ - ユーザー モード (UDP 受信)", RdpGroup, true, true));
            s.Rules.Add(new("rdp-shadow", "リモート デスクトップ - シャドウ (TCP 受信)", RdpGroup, true, true));
            s.Rules.Add(new("file-share", "ファイルとプリンターの共有 (SMB 受信)", "@FirewallAPI.dll,-28502", true, true));
            s.Rules.Add(new("ra", "リモート アシスタンス (TCP 受信)", "@FirewallAPI.dll,-33002", true, true));
            return s;
        }
    }

    private sealed class MemoryState : IDisabledRuleState
    {
        public List<string> Keys { get; private set; } = [];
        public bool ThrowOnSave { get; set; }

        public IReadOnlyList<string> Load() => Keys.ToList();

        public void Save(IReadOnlyCollection<string> keys)
        {
            if (ThrowOnSave) throw new IOException();
            Keys = keys.ToList();
        }
    }

    private static DefaultRdpRules Defaults(FakeRuleStore store, MemoryState state) => new(store, state, NullLogger.Instance);

    private static RdpFirewallLifecycle Lifecycle(FakeNetsh netsh, FakeRuleStore store, MemoryState state, out FirewallService fw)
    {
        fw = FakeNetsh.CreateService(netsh);
        return new RdpFirewallLifecycle(fw, Defaults(store, state), NullLogger.Instance);
    }

    /// <summary>
    /// Windows Firewall の受信の決まり（block が allow より強い。既定はブロック）で、その IP が RDP に入れるか。
    /// ZRG の規則は名前で、Windows の規則は「リモート デスクトップ」のグループの TCP（すべてのアドレス）で見る。
    /// </summary>
    private static bool Admitted(string ip, FakeNetsh netsh, FakeRuleStore store)
    {
        if (netsh.ExistingRules.Contains(FirewallRules.LegacyBlockRuleName)) return false;
        if (netsh.ExistingRules.Contains(FirewallRules.BlockAddressRuleName(ip))) return false;
        if (netsh.ExistingRules.Contains(FirewallRules.AllowRuleName(ip))) return true;
        return store.Rules.Any(r => r.Key == "rdp-tcp" && r.Enabled && r.Allow);
    }

    // ---- 閉じる ----

    [Fact]
    public void Close_DisablesOnlyRdpGroupAllowRules()
    {
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();

        Assert.Equal(3, Defaults(store, state).Close());

        Assert.False(store.IsEnabled("rdp-tcp"));
        Assert.False(store.IsEnabled("rdp-udp"));
        Assert.False(store.IsEnabled("rdp-shadow"));
        Assert.True(store.IsEnabled("file-share"));
        Assert.True(store.IsEnabled("ra"));
        Assert.Equal(["rdp-tcp", "rdp-udp", "rdp-shadow"], state.Keys);
    }

    [Fact]
    public void Close_FindsByGroupNotName()
    {
        // 表示の言語が違っても（英語の名前でも）グループで見つける。名前が似ていてもグループが違えば触らない
        var store = new FakeRuleStore();
        store.Rules.Add(new("en", "Remote Desktop - User Mode (TCP-In)", RdpGroup, true, true));
        store.Rules.Add(new("fake", "リモート デスクトップ - ユーザー モード (TCP 受信)", "", true, true));

        Defaults(store, new MemoryState()).Close();
        Assert.False(store.IsEnabled("en"));
        Assert.True(store.IsEnabled("fake"));
    }

    [Fact]
    public void Close_SkipsAlreadyDisabledAndBlockRules()
    {
        // 管理者がもともと無効にしていた規則は覚えない（止めたときに有効にしてしまわない）
        var store = new FakeRuleStore();
        store.Rules.Add(new("off", "既に無効", RdpGroup, false, true));
        store.Rules.Add(new("blk", "block", RdpGroup, true, false));
        store.Rules.Add(new("on", "有効", RdpGroup, true, true));
        var state = new MemoryState();

        Assert.Equal(1, Defaults(store, state).Close());
        Assert.Equal(["on"], state.Keys);
        Assert.Equal([("on", false)], store.Changes);
    }

    [Fact]
    public void Close_CannotSave_ChangesNothing()
    {
        var store = FakeRuleStore.Windows();
        Assert.Equal(0, Defaults(store, new MemoryState { ThrowOnSave = true }).Close());
        Assert.Empty(store.Changes);
        Assert.True(store.IsEnabled("rdp-tcp"));
    }

    [Fact]
    public void Close_AfterCrash_KeepsEarlierKeys()
    {
        // 前に無効にしたまま落ちた: 規則は無効のまま、覚えたものは残っている。もう一度閉じても忘れない
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();
        Defaults(store, state).Close();

        Assert.Equal(0, Defaults(store, state).Close());
        Assert.Equal(["rdp-tcp", "rdp-udp", "rdp-shadow"], state.Keys);
    }

    // ---- 戻す ----

    [Fact]
    public void Restore_EnablesRememberedAndForgets()
    {
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();
        var d = Defaults(store, state);
        d.Close();

        Assert.Equal(3, d.Restore());
        Assert.True(store.IsEnabled("rdp-tcp"));
        Assert.True(store.IsEnabled("rdp-udp"));
        Assert.True(store.IsEnabled("rdp-shadow"));
        Assert.Empty(state.Keys);
        Assert.Equal(0, d.Restore());
    }

    [Fact]
    public void Restore_DoesNotEnableAdminDisabledRules()
    {
        var store = FakeRuleStore.Windows();
        store.Rules[2] = store.Rules[2] with { Enabled = false }; // シャドウは管理者が無効にしていた
        var d = Defaults(store, new MemoryState());
        d.Close();
        d.Restore();

        Assert.True(store.IsEnabled("rdp-tcp"));
        Assert.False(store.IsEnabled("rdp-shadow"));
    }

    [Fact]
    public void Restore_Failure_KeepsKeysForNextTime()
    {
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();
        Defaults(store, state).Close();

        store.ThrowOnSet = true;
        Assert.Equal(0, Defaults(store, state).Restore());
        Assert.Equal(3, state.Keys.Count);

        store.ThrowOnSet = false;
        Assert.Equal(3, Defaults(store, state).Restore());
        Assert.Empty(state.Keys);
    }

    [Fact]
    public void Restore_MissingRule_Forgotten()
    {
        var store = FakeRuleStore.Windows();
        var state = new MemoryState { };
        state.Save(["消えた規則"]);
        Assert.Equal(0, Defaults(store, state).Restore());
        Assert.Empty(state.Keys);
    }

    // ---- 起動と停止 ----

    [Fact]
    public void Start_AutoBlock_DoesNotAddBlockAllRule()
    {
        var netsh = new FakeNetsh();
        var store = FakeRuleStore.Windows();
        Lifecycle(netsh, store, new MemoryState(), out _).OnStart(autoBlockOnStart: true);

        Assert.DoesNotContain(netsh.Calls, c => c.Contains("action=block"));
        Assert.Equal(0, netsh.AddCount);
        Assert.False(store.IsEnabled("rdp-tcp"));
    }

    [Fact]
    public void Start_AutoBlock_AllowedIpPasses_OthersDoNot()
    {
        var netsh = new FakeNetsh();
        var store = FakeRuleStore.Windows();
        var life = Lifecycle(netsh, store, new MemoryState(), out var fw);
        fw.AllowRdpForAddress("192.0.2.10");

        Assert.True(Admitted("198.51.100.7", netsh, store)); // 閉じる前は誰でも（Windows の既定の規則）

        life.OnStart(autoBlockOnStart: true);

        Assert.True(Admitted("192.0.2.10", netsh, store));
        Assert.False(Admitted("198.51.100.7", netsh, store));
    }

    [Fact]
    public void Start_RemovesLegacyBlockAll_SoAllowedIpPasses()
    {
        // 前の版: ZRG-RDP-Block（すべて）があると、許可した IP も入れなかった
        var netsh = new FakeNetsh { LegacyBlockRuleExists = true };
        var store = FakeRuleStore.Windows();
        var life = Lifecycle(netsh, store, new MemoryState(), out var fw);
        fw.AllowRdpForAddress("192.0.2.10");
        Assert.False(Admitted("192.0.2.10", netsh, store));

        life.OnStart(autoBlockOnStart: true);

        Assert.False(netsh.LegacyBlockRuleExists);
        Assert.Contains(FirewallRules.DeleteRule(FirewallRules.LegacyBlockRuleName), netsh.Calls);
        Assert.True(Admitted("192.0.2.10", netsh, store));
        Assert.False(Admitted("198.51.100.7", netsh, store));
    }

    [Fact]
    public void Start_NoAutoBlock_RemovesLegacyAndLeavesDefaults()
    {
        var netsh = new FakeNetsh { LegacyBlockRuleExists = true };
        var store = FakeRuleStore.Windows();
        Lifecycle(netsh, store, new MemoryState(), out _).OnStart(autoBlockOnStart: false);

        Assert.False(netsh.LegacyBlockRuleExists);
        Assert.Empty(store.Changes);
    }

    [Fact]
    public void Start_NoAutoBlock_RestoresLeftovers()
    {
        // AutoBlockOnStart を true で動かしたまま落ち、false にして起動した: 無効のままの規則を戻す
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();
        Defaults(store, state).Close();

        Lifecycle(new FakeNetsh(), store, state, out _).OnStart(autoBlockOnStart: false);
        Assert.True(store.IsEnabled("rdp-tcp"));
        Assert.Empty(state.Keys);
    }

    [Fact]
    public void Stop_RestoresDefaults()
    {
        var netsh = new FakeNetsh();
        var store = FakeRuleStore.Windows();
        var state = new MemoryState();
        var life = Lifecycle(netsh, store, state, out _);
        life.OnStart(autoBlockOnStart: true);

        life.OnStop();

        Assert.True(store.IsEnabled("rdp-tcp"));
        Assert.True(store.IsEnabled("rdp-udp"));
        Assert.True(store.IsEnabled("rdp-shadow"));
        Assert.Empty(state.Keys);
        Assert.True(Admitted("198.51.100.7", netsh, store));
    }

    [Fact]
    public void Stop_WithoutClose_DoesNothing()
    {
        var store = FakeRuleStore.Windows();
        var life = Lifecycle(new FakeNetsh(), store, new MemoryState(), out _);
        life.OnStart(autoBlockOnStart: false);
        life.OnStop();
        Assert.Empty(store.Changes);
    }

    [Fact]
    public void BlockModeIpRule_StillStrongerThanAllow()
    {
        // Z-05 の Block の IP ごとの block はそのまま（止めたい IP だけ）
        var netsh = new FakeNetsh();
        var store = FakeRuleStore.Windows();
        var life = Lifecycle(netsh, store, new MemoryState(), out var fw);
        life.OnStart(autoBlockOnStart: true);
        fw.BlockRdpForAddress("198.51.100.7");

        Assert.Contains(FirewallRules.BlockAddressRuleName("198.51.100.7"), netsh.ExistingRules);
        Assert.False(Admitted("198.51.100.7", netsh, store));
    }

    // ---- 覚える場所（ファイル） ----

    [Fact]
    public void FileState_RoundTrip_AndDeleteWhenEmpty()
    {
        var dir = Path.Combine(Path.GetTempPath(), "zrg-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "zrg-firewall-state.json");
            var s = new FileDisabledRuleState(path);
            Assert.Empty(s.Load());

            s.Save([$"{RdpGroup}|リモート デスクトップ|6|3389|2147483647", "b"]);
            Assert.Equal([$"{RdpGroup}|リモート デスクトップ|6|3389|2147483647", "b"], new FileDisabledRuleState(path).Load());

            s.Save([]);
            Assert.False(File.Exists(path));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
