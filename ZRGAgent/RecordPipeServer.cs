using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace ZRGAgent;

/// <summary>送ってきたプロセスのセッション番号を聞く部分（GetNamedPipeClientSessionId）。テストでは差しかえる。</summary>
public interface IPipeClientSessionReader
{
    bool TryGetClientSessionId(SafePipeHandle pipe, out int sessionId);
}

public sealed partial class Win32PipeClientSessionReader : IPipeClientSessionReader
{
    public bool TryGetClientSessionId(SafePipeHandle pipe, out int sessionId)
    {
        var ok = GetNamedPipeClientSessionId(pipe, out var id);
        sessionId = ok ? (int)id : -1;
        return ok;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint clientSessionId);
}

/// <summary>
/// 記録を受ける名前つきパイプ（\\.\pipe\ZRG-Record-&lt;セッション番号&gt;。Z-10 の 2 段目）。サービスが作り、そのセッションの利用者だけに書くのを許す。
/// つないできたら、送り手のセッション番号を確かめ、ちがえば断る（ほかのセッションの人が偽の記録を送れないように）。
/// 受けたものは <see cref="RecordStore"/> に書く。ログに書いたあと <c>onAppend</c>（あれば）に渡す（filecopy.log を events・Exment に出すため。Z-09）。
/// </summary>
public sealed class RecordPipeServer : IDisposable
{
    private const int MaxInstances = 4;
    private readonly string _pipeName;
    private readonly int _sessionId;
    private readonly PipeSecurity _security;
    private readonly RecordStore _store;
    private readonly IPipeClientSessionReader _sessionReader;
    private readonly Action<string> _log;
    private readonly Action<string, byte[]>? _onAppend;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _connections = [];
    private Task? _acceptLoop;

    private int _rejected;
    private int _received;
    public int Rejected => Volatile.Read(ref _rejected);
    public int Received => Volatile.Read(ref _received);

    public RecordPipeServer(string pipeName, int sessionId, PipeSecurity security, RecordStore store,
        IPipeClientSessionReader sessionReader, Action<string> log, Action<string, byte[]>? onAppend = null)
    {
        _onAppend = onAppend;
        _pipeName = pipeName;
        _sessionId = sessionId;
        _security = security;
        _store = store;
        _sessionReader = sessionReader;
        _log = log;
    }

    /// <summary>パイプの権限: SYSTEM はすべて、そのセッションの利用者は書く（と、つなぐのに要るもの）だけ。新しいインスタンスは作れない（なりすましのパイプを作らせない）。</summary>
    public static PipeSecurity CreateSecurity(SecurityIdentifier userSid)
    {
        var sec = new PipeSecurity();
        sec.SetAccessRuleProtection(true, false);
        sec.AddAccessRule(new PipeAccessRule(RecordAcl.SystemSid, PipeAccessRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(userSid,
            PipeAccessRights.Write | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize,
            System.Security.AccessControl.AccessControlType.Allow));
        return sec;
    }

    /// <summary>はじめのインスタンスを作ってから返す（ZRGMonitor を起動する前に、パイプがあるように）。</summary>
    public void Start()
    {
        var first = CreateInstance(first: true);
        _acceptLoop = Task.Run(() => AcceptLoop(first, _cts.Token));
    }

    private NamedPipeServerStream CreateInstance(bool first) =>
        NamedPipeServerStreamAcl.Create(_pipeName, PipeDirection.In, MaxInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None),
            64 * 1024, 1024 * 1024, _security);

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
                _log($"記録のパイプで受けられませんでした: {ex.Message}");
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
            pipe = await NextInstance(ct);
        }
        pipe.Dispose();
    }

    /// <summary>次のインスタンス。上限まで使っていれば、空くまで待つ。</summary>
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
                _log($"記録のパイプ {_pipeName}: 別のセッション（{clientSession}）からの送り手を断りました");
                pipe.Disconnect();
                return;
            }

            var magic = new byte[RecordProtocol.Magic.Length];
            await pipe.ReadExactlyAsync(magic, ct);
            if (!magic.AsSpan().SequenceEqual(RecordProtocol.Magic))
            {
                Interlocked.Increment(ref _rejected);
                _log($"記録のパイプ {_pipeName}: 形のちがう送り手を断りました");
                pipe.Disconnect();
                return;
            }

            while (await RecordProtocol.ReadAsync(pipe, ct) is { } msg)
            {
                if (!RecordProtocol.IsAllowedName(msg.Kind, msg.Name))
                {
                    Interlocked.Increment(ref _rejected);
                    _log($"記録のパイプ {_pipeName}: 使用できない名前 {msg.Name} を断りました");
                    continue;
                }
                if (msg.Kind == RecordKind.Append) _store.AppendLog(msg.Name, msg.Data);
                else _store.WriteFile(msg.Name, msg.Data);
                Interlocked.Increment(ref _received);
                if (msg.Kind == RecordKind.Append && _onAppend != null)
                {
                    try { _onAppend(msg.Name, msg.Data); }
                    catch (Exception ex) { _log($"記録のパイプ {_pipeName}: {msg.Name} を渡せませんでした（{ex.GetType().Name}）"); }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or InvalidDataException or EndOfStreamException or ObjectDisposedException)
        {
            _log($"記録のパイプ {_pipeName}: 送り手との接続が切れました（{ex.GetType().Name}）");
        }
    }

    /// <summary>受けるのをやめる。いまの接続で受けている途中のものは、読み終わるまで少し待つ。</summary>
    public void Dispose()
    {
        _cts.Cancel();
        Task[] tasks;
        lock (_connections) tasks = [.. _connections, .. (_acceptLoop is null ? [] : new[] { _acceptLoop })];
        try { Task.WaitAll(tasks, TimeSpan.FromSeconds(5)); } catch (AggregateException) { }
        _cts.Dispose();
    }
}
