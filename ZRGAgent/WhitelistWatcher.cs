namespace ZRGAgent;

public sealed class WhitelistWatcher : IDisposable
{
    private readonly string _path;
    private readonly FirewallService _firewall;
    private readonly ILogger _logger;
    private readonly FileSystemWatcher? _watcher;
    private readonly GatewayList _gateway;
    private HashSet<string> _current = [];

    public WhitelistWatcher(string path, FirewallService firewall, ILogger logger, GatewayList? gateway = null)
    {
        _path = path;
        _firewall = firewall;
        _logger = logger;
        _gateway = gateway ?? GatewayList.Empty;

        var dir = Path.GetDirectoryName(path);
        if (dir == null) return;
        Directory.CreateDirectory(dir);

        if (!File.Exists(path))
            File.WriteAllText(path, "# 許可する IP を 1 行に 1 つ書く（# はコメント）\n");

        _watcher = new FileSystemWatcher(dir, Path.GetFileName(path))
        {
            NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size,
            EnableRaisingEvents = true,
        };
        _watcher.Changed += (_, _) => Reload();
    }

    public void Reload()
    {
        try
        {
            Thread.Sleep(200); // ファイル書き込み完了待ち
            var lines = Parse(File.ReadAllLines(_path),
                (line, reason) => _logger.LogWarning("Whitelist の行を飛ばしました: {Line}（{Reason}）", line, reason));
            var (added, removed) = Diff(_current, lines);

            foreach (var ip in added)
            {
                if (_firewall.AllowRdpForAddress(ip))
                    _logger.LogInformation("Whitelist 追加: {Ip}", ip);
            }
            foreach (var ip in removed)
            {
                // ゲートウェイの規則（同じ名前の ZRG-RDP-Allow-<IP>）は whitelist から消しても外さない（Z-11）
                if (_gateway.Lists(ip))
                {
                    _logger.LogInformation("Whitelist 削除: {Ip}（ゲートウェイの IP なので RDP 許可は削除しません）", ip);
                    continue;
                }
                _firewall.RevokeRdpForAddress(ip);
                _logger.LogInformation("Whitelist 削除: {Ip}", ip);
            }

            _current = lines;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Whitelist の読み込みに失敗");
        }
    }

    /// <summary>
    /// whitelist.txt の行から許可する IP の集合を作る（純粋な関数）。前後の空白を除き、空行と # で始まる行を飛ばす。
    /// 正しい IP・CIDR だけを正規化して入れる（<see cref="IpRange.TryNormalize"/>）。ほかの行は <paramref name="onRejected"/> に渡して飛ばす（Z-17）。
    /// </summary>
    public static HashSet<string> Parse(IEnumerable<string> lines, Action<string, string>? onRejected = null)
    {
        var set = new HashSet<string>();
        foreach (var line in lines.Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')))
        {
            if (IpRange.TryNormalize(line, out var address, out var reason))
                set.Add(address);
            else
                onRejected?.Invoke(line, reason);
        }
        return set;
    }

    /// <summary>その IP・CIDR（正規化したもの）が whitelist にそのまま書いてあるか（承認の期限で、同じ名前の許可の規則を消さないため。Z-08）。</summary>
    public bool Lists(string address) => IpRange.TryNormalize(address, out var n, out _) && _current.Contains(n);

    /// <summary>接続元の IP が whitelist の IP・CIDR に入るか（そのセッションは承認の期限で切らない。Z-08）。</summary>
    public bool Covers(string sourceAddress) => IsCovered(_current, sourceAddress);

    /// <summary>接続元の IP が、集合の IP・CIDR のどれかに入るか（純粋な関数）。IP でなければ false。</summary>
    public static bool IsCovered(IReadOnlySet<string> ranges, string sourceAddress) =>
        IpRange.TryParseSource(sourceAddress, out var ip) && ranges.Any(r => IpRange.Contains(r, ip));

    /// <summary>前の集合と新しい集合の差（足すもの・消すもの）。</summary>
    public static (List<string> Added, List<string> Removed) Diff(IReadOnlySet<string> current, IReadOnlySet<string> next) =>
        (next.Except(current).ToList(), current.Except(next).ToList());

    public void Dispose() => _watcher?.Dispose();
}
