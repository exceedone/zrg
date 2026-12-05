using System.Text.Json;

namespace ZRGAgent;

/// <summary>Windows の既定の受信の規則 1 つ（Z-19）。<see cref="Key"/> で見分ける（COM の規則には ID がないため）。</summary>
public sealed record DefaultRuleInfo(string Key, string Name, string Grouping, bool Enabled, bool Allow);

/// <summary>Windows の既定の受信の規則を読み、有効・無効を切りかえる部分。テストでは差しかえる。</summary>
public interface IDefaultRuleStore
{
    IReadOnlyList<DefaultRuleInfo> ReadInbound();

    /// <summary><paramref name="key"/> の規則をすべて有効・無効にする。1 つもなければ false。</summary>
    bool SetEnabled(string key, bool enabled);
}

/// <summary>無効にした規則の Key を覚えておく場所（止めたとき・uninstall で戻すため）。テストでは差しかえる。</summary>
public interface IDisabledRuleState
{
    IReadOnlyList<string> Load();
    void Save(IReadOnlyCollection<string> keys);
}

/// <summary>本物: Windows Firewall の COM（HNetCfg.FwPolicy2）。</summary>
public sealed class WindowsDefaultRuleStore : IDefaultRuleStore
{
    private const int NET_FW_RULE_DIR_IN = 1;
    private const int NET_FW_ACTION_ALLOW = 1;

    private static dynamic Policy() =>
        Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!)!;

    /// <summary>名前（表示の言語で変わる）だけでなく、グループ・プロトコル・ポート・プロファイルで見分ける。</summary>
    private static string KeyOf(dynamic rule) =>
        string.Join("|", (string?)rule.Grouping ?? "", (string?)rule.Name ?? "", (int)rule.Protocol, (string?)rule.LocalPorts ?? "", (int)rule.Profiles);

    public IReadOnlyList<DefaultRuleInfo> ReadInbound()
    {
        var list = new List<DefaultRuleInfo>();
        foreach (var rule in Policy().Rules)
        {
            if ((int)rule.Direction != NET_FW_RULE_DIR_IN) continue;
            list.Add(new DefaultRuleInfo(KeyOf(rule), (string?)rule.Name ?? "", (string?)rule.Grouping ?? "",
                (bool)rule.Enabled, (int)rule.Action == NET_FW_ACTION_ALLOW));
        }
        return list;
    }

    public bool SetEnabled(string key, bool enabled)
    {
        var found = false;
        foreach (var rule in Policy().Rules)
        {
            if ((int)rule.Direction != NET_FW_RULE_DIR_IN || KeyOf(rule) != key) continue;
            rule.Enabled = enabled;
            found = true;
        }
        return found;
    }
}

/// <summary>本物: JSON のファイル（置いた先の <c>zrg-firewall-state.json</c>）。</summary>
public sealed class FileDisabledRuleState(string path) : IDisabledRuleState
{
    public static string DefaultPath => Path.Combine(AppContext.BaseDirectory, "zrg-firewall-state.json");

    public IReadOnlyList<string> Load() =>
        File.Exists(path) ? JsonSerializer.Deserialize<List<string>>(File.ReadAllText(path)) ?? [] : [];

    public void Save(IReadOnlyCollection<string> keys)
    {
        if (keys.Count == 0)
        {
            File.Delete(path);
            return;
        }
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(keys));
        File.Move(tmp, path, overwrite: true);
    }
}

/// <summary>
/// RDP を閉じる（Z-19）。すべてのアドレスを block する規則を足すのではなく（block は allow より強く、
/// ZRG-RDP-Allow-&lt;IP&gt; も効かなくなる）、Windows の「リモート デスクトップ」の受信の allow の規則を無効にする。
/// 受信の既定は「ブロック」なので、入れるのは ZRG-RDP-Allow-&lt;IP&gt; の IP だけになる。無効にした規則は覚え、<see cref="Restore"/> で戻す。
/// </summary>
public sealed class DefaultRdpRules(IDefaultRuleStore store, IDisabledRuleState state, ILogger logger)
{
    /// <summary>Windows の「リモート デスクトップ」のグループ（表示の言語によらない ID）。</summary>
    public static readonly IReadOnlySet<string> Groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "@FirewallAPI.dll,-28752" };

    /// <summary>有効な allow の規則を無効にする。無効にした数。覚えられないときは何もしない（戻せなくなるため）。</summary>
    public int Close()
    {
        var targets = store.ReadInbound().Where(r => Groups.Contains(r.Grouping) && r.Allow && r.Enabled).ToList();
        if (targets.Count == 0)
        {
            logger.LogInformation("Windows の「リモート デスクトップ」の受信の規則で、有効なものはありません");
            return 0;
        }

        // 先に覚える（無効にしてから落ちても戻せるように）。前に覚えたもの（落ちたあとの起動など）も残す
        var keys = new HashSet<string>(state.Load());
        keys.UnionWith(targets.Select(t => t.Key));
        try
        {
            state.Save(keys);
        }
        catch (Exception ex)
        {
            logger.LogError("無効にする規則を保存できないので、Windows の「リモート デスクトップ」の規則は変更しません: {Error}", ex.GetType().Name);
            return 0;
        }

        var count = 0;
        foreach (var t in targets.DistinctBy(t => t.Key))
        {
            if (store.SetEnabled(t.Key, false))
            {
                count++;
                logger.LogInformation("Windows の受信の規則を無効にしました: {Name}", t.Name);
            }
        }
        return count;
    }

    /// <summary>覚えている規則を有効に戻し、戻せたものを忘れる。戻した数。</summary>
    public int Restore()
    {
        var keys = state.Load();
        if (keys.Count == 0) return 0;

        var left = new List<string>();
        var count = 0;
        foreach (var key in keys)
        {
            try
            {
                if (store.SetEnabled(key, true))
                    count++;
                else
                    logger.LogWarning("戻す規則が見つかりません（削除されたか、変わった）: {Key}", key);
            }
            catch (Exception ex)
            {
                left.Add(key);
                logger.LogError("規則を戻せませんでした: {Key}（{Error}）", key, ex.GetType().Name);
            }
        }
        state.Save(left);
        logger.LogInformation("Windows の「リモート デスクトップ」の受信の規則を {Count} 個、有効に戻しました", count);
        return count;
    }
}

/// <summary>起動と停止のときの Firewall の扱い（Z-19）。</summary>
public sealed class RdpFirewallLifecycle(FirewallService firewall, DefaultRdpRules defaults, ILogger logger)
{
    private bool _closed;

    public void OnStart(bool autoBlockOnStart)
    {
        // 前の版の「すべてのアドレスを block」は、許可した IP も止めてしまうので消す
        if (firewall.RemoveLegacyBlockRule())
            logger.LogWarning("以前のバージョンの {Rule}（すべてのアドレスを block）を削除しました。許可した IP だけが入れるようにするには AutoBlockOnStart を使います", FirewallRules.LegacyBlockRuleName);

        if (!autoBlockOnStart)
        {
            // AutoBlockOnStart を false にした・前に落ちたときに、無効にしたままの規則があれば戻す
            defaults.Restore();
            return;
        }
        defaults.Close();
        _closed = true;
        logger.LogInformation("起動時に RDP を閉じました（Windows の「リモート デスクトップ」の規則を無効にし、ZRG の許可の IP だけを通す）");
    }

    /// <summary>止めるとき。閉じていたら、覚えている規則を戻す（落ちたあとに覚えているものも）。</summary>
    public void OnStop()
    {
        if (!_closed) return;
        defaults.Restore();
        _closed = false;
    }
}
