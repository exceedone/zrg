using System.IO.Pipes;
using System.Text;

namespace ZRGMonitor;

/// <summary>
/// 記録をサービス（ZRGAgent）にパイプで送る（Z-10 の 2 段目）。ZRGMonitor は記録をファイルに書かない
/// （利用者のアカウントで動くので、書くと本人が消せてしまうため）。切れたら 1 回だけつなぎなおして送りなおす。
/// </summary>
internal sealed class RecordPipeClient : IDisposable
{
    private readonly string _pipeName;
    private readonly int _connectTimeoutMs;
    private readonly object _lock = new();
    private NamedPipeClientStream? _pipe;
    private bool _disposed;
    private DateTime _lastFailure = DateTime.MinValue;
    /// <summary>つなげなかったあと、この間はつなぎなおさずに捨てる（サービスが止まっているときに、画面の動きを止めないように）。</summary>
    private static readonly TimeSpan RetryAfter = TimeSpan.FromSeconds(10);

    /// <summary>送れずに捨てた件数。</summary>
    public int Dropped { get; private set; }

    public RecordPipeClient(string pipeName, int connectTimeoutMs = 5000)
    {
        _pipeName = pipeName;
        _connectTimeoutMs = connectTimeoutMs;
    }

    /// <summary>はじめにつなぐ。つなげなければ false（そのときは記録しない）。</summary>
    public bool TryConnect(out string error)
    {
        lock (_lock)
        {
            try
            {
                Connect();
                error = "";
                return true;
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
            {
                error = $"{ex.GetType().Name}: {ex.Message}";
                return false;
            }
        }
    }

    private void Connect(int? timeoutMs = null)
    {
        _pipe?.Dispose();
        _pipe = null;
        var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out);
        try
        {
            pipe.Connect(timeoutMs ?? _connectTimeoutMs);
            pipe.Write(RecordProtocol.Magic);
            pipe.Flush();
        }
        catch
        {
            pipe.Dispose();
            throw;
        }
        _pipe = pipe;
    }

    public void Append(string logName, string text) => Send(RecordKind.Append, logName, Encoding.UTF8.GetBytes(text));

    public void SendFile(string name, byte[] data) => Send(RecordKind.File, name, data);

    private void Send(RecordKind kind, string name, byte[] data)
    {
        var buf = RecordProtocol.Encode(kind, name, data);
        lock (_lock)
        {
            if (_disposed) return;
            for (var attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    if (_pipe is not { IsConnected: true })
                    {
                        if (DateTime.UtcNow - _lastFailure < RetryAfter) break;
                        Connect(1000);
                    }
                    _pipe!.Write(buf);
                    _pipe.Flush();
                    return;
                }
                catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException or ObjectDisposedException)
                {
                    _pipe?.Dispose();
                    _pipe = null;
                    if (attempt == 1) _lastFailure = DateTime.UtcNow;
                }
            }
            Dropped++;
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _pipe?.Dispose();
            _pipe = null;
        }
    }
}

/// <summary>1 行ずつパイプで送る TextWriter（keyboard.log・clipboard.log。いままでの StreamWriter の代わり）。</summary>
internal sealed class RecordLogWriter(RecordPipeClient client, string logName) : TextWriter
{
    private readonly StringBuilder _line = new();

    public override Encoding Encoding => Encoding.UTF8;

    public override void Write(char value)
    {
        lock (_line)
        {
            _line.Append(value);
            if (value == '\n') FlushLine();
        }
    }

    public override void Write(string? value)
    {
        if (string.IsNullOrEmpty(value)) return;
        lock (_line)
        {
            _line.Append(value);
            if (value.EndsWith('\n')) FlushLine();
        }
    }

    public override void WriteLine(string? value)
    {
        lock (_line)
        {
            _line.Append(value).Append(NewLine);
            FlushLine();
        }
    }

    public override void Flush()
    {
        lock (_line) FlushLine();
    }

    private void FlushLine()
    {
        if (_line.Length == 0) return;
        client.Append(logName, _line.ToString());
        _line.Clear();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) Flush();
        base.Dispose(disposing);
    }
}
