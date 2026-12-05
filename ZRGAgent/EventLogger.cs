namespace ZRGAgent;

/// <summary>
/// 接続の出来事を events_yyyyMMdd.log に書く。行の終わりに鎖のハッシュを付ける（<see cref="EventChain"/>。Z-10 の 2 段目）。
/// ファイルは SYSTEM・Administrators だけの権限にする（MonitorOutputDir は利用者が書ける場所かもしれないため）。
/// </summary>
public sealed class EventLogger : IDisposable
{
    private readonly StreamWriter _writer;
    private readonly object _lock = new();
    private string _prev;

    public string FilePath { get; }

    public EventLogger(string logDir, bool protect = true, DateTime? date = null)
    {
        Directory.CreateDirectory(logDir);
        FilePath = Path.Combine(logDir, $"events_{date ?? DateTime.Now:yyyyMMdd}.log");
        _prev = EventChain.LastHash(FilePath);
        _writer = new StreamWriter(new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read)) { AutoFlush = true };
        if (protect)
        {
            try
            {
                RecordAcl.ProtectFile(FilePath);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException)
            {
                // 権限を変えられなくても書く（鎖で見つけられる）
            }
        }
    }

    public void Log(RdpSessionEvent ev) =>
        Write($"{ev.Timestamp:yyyy-MM-dd HH:mm:ss}\t{ev.EventType}\t{ev.UserName}\t{ev.SourceAddress}\tSession={ev.SessionId}");

    public void Log(string message) => Write($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}\t{message}");

    private void Write(string content)
    {
        content = content.Replace("\r", " ").Replace("\n", " ");
        lock (_lock)
        {
            _prev = EventChain.Next(_prev, content);
            _writer.WriteLine(content + EventChain.Marker + _prev);
        }
    }

    public void Dispose()
    {
        lock (_lock) _writer.Dispose();
    }
}
