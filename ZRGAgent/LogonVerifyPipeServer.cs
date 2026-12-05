using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ZRGAgent;

/// <summary>
/// ログオンの確かめ（Z-12 の (b)）で、そのセッションの ZRGMonitor から 6 桁を受ける名前つきパイプ（\\.\pipe\ZRG-Verify-&lt;セッション番号&gt;）。
/// 記録のパイプ（<see cref="RecordPipeServer"/>）と同じく、サービスが作り、そのセッションの利用者だけにつなぐのを許し、
/// つないできたら送り手のセッション番号を確かめる（ほかのセッションの人が、そのセッションの確かめを通せないように）。
/// 聞かれたことは <c>handler</c>（<see cref="LogonVerifier"/>）に渡し、答えを返す。コードはログに出さない。
/// </summary>
internal sealed class LogonVerifyPipeServer : IDisposable
{
    private const int MaxInstances = 2;
    private readonly string _pipeName;
    private readonly int _sessionId;
    private readonly PipeSecurity _security;
    private readonly IPipeClientSessionReader _sessionReader;
    private readonly Func<LogonVerifyRequest, CancellationToken, Task<LogonVerifyResponse>> _handler;
    private readonly Action<string> _log;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _connections = [];
    private Task? _acceptLoop;
    private int _rejected;

    public int Rejected => Volatile.Read(ref _rejected);

    public LogonVerifyPipeServer(string pipeName, int sessionId, PipeSecurity security, IPipeClientSessionReader sessionReader,
        Func<LogonVerifyRequest, CancellationToken, Task<LogonVerifyResponse>> handler, Action<string> log)
    {
        _pipeName = pipeName;
        _sessionId = sessionId;
        _security = security;
        _sessionReader = sessionReader;
        _handler = handler;
        _log = log;
    }

    /// <summary>パイプの権限: SYSTEM はすべて、そのセッションの利用者は読み書き（と、つなぐのに要るもの）だけ。新しいインスタンスは作れない。</summary>
    public static PipeSecurity CreateSecurity(SecurityIdentifier userSid)
    {
        var sec = new PipeSecurity();
        sec.SetAccessRuleProtection(true, false);
        sec.AddAccessRule(new PipeAccessRule(RecordAcl.SystemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(userSid,
            PipeAccessRights.Read | PipeAccessRights.Write | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize,
            AccessControlType.Allow));
        return sec;
    }

    /// <summary>はじめのインスタンスを作ってから返す（窓を出す前に、パイプがあるように）。同じ名前のパイプがもうあれば例外（なりすましを使わない）。</summary>
    public void Start()
    {
        var first = CreateInstance(first: true);
        _acceptLoop = Task.Run(() => AcceptLoop(first, _cts.Token));
    }

    private NamedPipeServerStream CreateInstance(bool first) =>
        NamedPipeServerStreamAcl.Create(_pipeName, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None),
            4096, 4096, _security);

    private async Task AcceptLoop(NamedPipeServerStream pipe, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException)
            {
                pipe.Dispose();
                return;
            }
            catch (IOException ex)
            {
                _log($"確認のパイプで受けられませんでした: {ex.Message}");
                pipe.Dispose();
                pipe = await NextInstance(ct);
                continue;
            }

            var conn = pipe;
            lock (_connections)
            {
                _connections.RemoveAll(t => t.IsCompleted);
                _connections.Add(Task.Run(() => Serve(conn, ct)));
            }
            try
            {
                pipe = await NextInstance(ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
        pipe.Dispose();
    }

    private async Task<NamedPipeServerStream> NextInstance(CancellationToken ct)
    {
        while (true)
        {
            try
            {
                return CreateInstance(first: false);
            }
            catch (IOException) when (!ct.IsCancellationRequested)
            {
                await Task.Delay(500, ct);
            }
        }
    }

    private async Task Serve(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using var _ = pipe;
        try
        {
            if (!_sessionReader.TryGetClientSessionId(pipe.SafePipeHandle, out var clientSession) || clientSession != _sessionId)
            {
                Interlocked.Increment(ref _rejected);
                _log($"確認のパイプ {_pipeName}: 別のセッション（{clientSession}）からの相手を断りました");
                pipe.Disconnect();
                return;
            }

            var magic = new byte[LogonVerifyProtocol.Magic.Length];
            await pipe.ReadExactlyAsync(magic, ct);
            if (!magic.AsSpan().SequenceEqual(LogonVerifyProtocol.Magic))
            {
                Interlocked.Increment(ref _rejected);
                _log($"確認のパイプ {_pipeName}: 形のちがう相手を断りました");
                pipe.Disconnect();
                return;
            }

            while (await LogonVerifyProtocol.ReadAsync<LogonVerifyRequest>(pipe, ct) is { } request)
            {
                LogonVerifyResponse response;
                if (request.Type is not (LogonVerifyProtocol.TypeStatus or LogonVerifyProtocol.TypeCode)
                    || (request.Code?.Length ?? 0) > LogonVerifyProtocol.MaxCodeLength)
                {
                    Interlocked.Increment(ref _rejected);
                    _log($"確認のパイプ {_pipeName}: 読めない問い合わせを断りました");
                    response = new LogonVerifyResponse(LogonVerifyStatus.NotPending, 0, 0, "読めない問い合わせです。");
                }
                else
                {
                    response = await _handler(request, ct);
                }
                await LogonVerifyProtocol.WriteAsync(pipe, response, ct);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or ObjectDisposedException)
        {
            _log($"確認のパイプ {_pipeName}: 相手との接続が切れました（{ex.GetType().Name}）");
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        Task[] tasks;
        lock (_connections) tasks = [.. _connections, .. (_acceptLoop is null ? [] : new[] { _acceptLoop })];
        try { Task.WaitAll(tasks, TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _cts.Dispose();
    }
}
