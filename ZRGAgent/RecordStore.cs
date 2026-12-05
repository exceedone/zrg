using System.Security.Cryptography;

namespace ZRGAgent;

/// <summary>
/// 1 つのセッションの記録のフォルダー（session_&lt;番号&gt;_&lt;日時&gt;）に書く（Z-10 の 2 段目）。書くのはサービスだけ。
/// ZRGMonitor からパイプで届いたもの（<see cref="RecordPipeServer"/>）を、ここで書く。
/// 書くたびに manifest.tsv（ハッシュの鎖）に 1 行足す。画面のキャプチャは書いたとき、ログ（追記するもの）は区切り
/// （<see cref="CheckpointInterval"/> ごと・閉じるとき）に、その時点のファイル全体の大きさとハッシュを足す。
/// </summary>
public sealed class RecordStore : IDisposable
{
    /// <summary>ログの区切りの間隔（追記したログを manifest に載せる間隔）。</summary>
    public static readonly TimeSpan CheckpointInterval = TimeSpan.FromMinutes(1);

    private sealed class LogFile(FileStream stream, IncrementalHash hash)
    {
        public FileStream Stream { get; } = stream;
        public IncrementalHash Hash { get; } = hash;
        public bool Dirty { get; set; }
    }

    private readonly object _lock = new();
    private readonly Dictionary<string, LogFile> _logs = new(StringComparer.OrdinalIgnoreCase);
    private readonly RecordManifest _manifest;
    private readonly Timer? _timer;
    private bool _disposed;

    public string FolderPath { get; }
    public string FolderName => Path.GetFileName(FolderPath);

    /// <summary>鎖の先（まだ何も書いていなければ null）。</summary>
    public ManifestTip? Tip => _manifest.Tip;

    /// <summary>manifest に行を足したとき（鎖の先が変わったとき）。</summary>
    public event Action<ManifestTip>? TipChanged;

    private RecordStore(string folderPath, TimeSpan? checkpointInterval)
    {
        FolderPath = folderPath;
        _manifest = RecordManifest.Open(folderPath);
        var interval = checkpointInterval ?? CheckpointInterval;
        if (interval > TimeSpan.Zero) _timer = new Timer(_ => SafeCheckpoint(), null, interval, interval);
    }

    /// <summary>
    /// MonitorOutputDir の下に新しいフォルダーを作る。<paramref name="protect"/> が true なら SYSTEM・Administrators だけの権限で
    /// （テストでは false にして、ふつうのフォルダーで試す）。<paramref name="checkpointInterval"/> が 0 なら区切りは閉じるときと <see cref="Checkpoint"/> だけ。
    /// </summary>
    public static RecordStore Create(string root, int sessionId, DateTime now, bool protect = true, TimeSpan? checkpointInterval = null)
    {
        Directory.CreateDirectory(root);
        var name = $"{RecordRetention.FolderPrefix}{sessionId}_{now:yyyyMMdd_HHmmss}";
        var path = Path.Combine(root, name);
        for (var i = 2; Directory.Exists(path); i++) path = Path.Combine(root, $"{name}_{i}");
        if (protect) RecordAcl.CreateProtectedDirectory(path);
        else Directory.CreateDirectory(path);
        return new RecordStore(path, checkpointInterval);
    }

    /// <summary>ログ（keyboard.log など）に足す。名前は <see cref="RecordProtocol.IsAllowedName"/> で確かめたもの。</summary>
    public void AppendLog(string name, ReadOnlySpan<byte> data)
    {
        if (!RecordProtocol.IsAllowedName(RecordKind.Append, name)) throw new ArgumentException($"使用できない名前: {name}", nameof(name));
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_logs.TryGetValue(name, out var log))
            {
                var path = Path.Combine(FolderPath, name);
                var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                if (File.Exists(path)) hash.AppendData(File.ReadAllBytes(path)); // 続きから（ふつうは新しいフォルダーなので、ない）
                log = new LogFile(new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read), hash);
                _logs[name] = log;
            }
            log.Stream.Write(data);
            log.Stream.Flush();
            log.Hash.AppendData(data);
            log.Dirty = true;
        }
    }

    /// <summary>ファイル（画面のキャプチャ）を 1 つ書き、manifest に載せる。同じ名前があれば _2 などを付ける（上書きしない）。書いた名前（screenshots/…）を返す。</summary>
    public string WriteFile(string name, ReadOnlySpan<byte> data)
    {
        if (!RecordProtocol.IsAllowedName(RecordKind.File, name)) throw new ArgumentException($"使用できない名前: {name}", nameof(name));
        ManifestTip tip;
        string rel;
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            rel = name;
            var full = FullPath(rel);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            for (var i = 2; File.Exists(full); i++)
            {
                rel = $"{name[..^4]}_{i}.jpg";
                full = FullPath(rel);
            }
            using (var fs = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
                fs.Write(data);
            tip = _manifest.Append(rel, data.Length, RecordManifest.Hex(SHA256.HashData(data)), DateTime.Now);
        }
        TipChanged?.Invoke(tip);
        return rel;
    }

    /// <summary>追記したログを manifest に載せる（区切り）。足した行があれば true。</summary>
    public bool Checkpoint()
    {
        ManifestTip? tip = null;
        lock (_lock)
        {
            if (_disposed) return false;
            tip = CheckpointLocked();
        }
        if (tip != null) TipChanged?.Invoke(tip);
        return tip != null;
    }

    private ManifestTip? CheckpointLocked()
    {
        ManifestTip? tip = null;
        foreach (var (name, log) in _logs.OrderBy(l => l.Key, StringComparer.Ordinal))
        {
            if (!log.Dirty) continue;
            tip = _manifest.Append(name, log.Stream.Length, RecordManifest.Hex(log.Hash.GetCurrentHash()), DateTime.Now);
            log.Dirty = false;
        }
        return tip;
    }

    private void SafeCheckpoint()
    {
        try
        {
            Checkpoint();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            // 次の区切りでまた試す
        }
    }

    private string FullPath(string rel) => Path.Combine(FolderPath, rel.Replace('/', Path.DirectorySeparatorChar));

    /// <summary>閉じる。追記したログを manifest に載せてから閉じる。</summary>
    public void Dispose()
    {
        _timer?.Dispose();
        ManifestTip? tip;
        lock (_lock)
        {
            if (_disposed) return;
            tip = CheckpointLocked();
            _disposed = true;
            foreach (var log in _logs.Values)
            {
                log.Stream.Dispose();
                log.Hash.Dispose();
            }
            _logs.Clear();
            _manifest.Dispose();
        }
        if (tip != null) TipChanged?.Invoke(tip);
    }
}
