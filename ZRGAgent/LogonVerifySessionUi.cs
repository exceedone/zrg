namespace ZRGAgent;

/// <summary>
/// 本物の確かめの窓（Z-12 の (b)）: そのセッションの利用者だけがつなげるパイプ（<see cref="LogonVerifyPipeServer"/>）を開いてから、
/// ZRGMonitor を確かめの形（<c>--logon-verify</c>）でその利用者の権限で起動する。閉じるときは、窓が答えを見せられるよう少し待ってから
/// パイプを閉じ、窓が残っていれば止める。窓が出せなくても、判定は <see cref="LogonVerifier"/> が時間で決める。
/// </summary>
internal sealed class LogonVerifySessionUi(string monitorExePath, IPipeClientSessionReader sessionReader, Action<string> log, ILogger logger)
    : ILogonVerificationUi, IDisposable
{
    /// <summary>閉じる前に待つ時間（窓が「通った・通らなかった」を見せる間）。</summary>
    public static readonly TimeSpan CloseDelay = TimeSpan.FromSeconds(5);

    private sealed class Entry(LogonVerifyPipeServer server)
    {
        public LogonVerifyPipeServer Server { get; } = server;
        public CancellationTokenSource? Closing { get; set; }
    }

    private readonly object _lock = new();
    private readonly Dictionary<int, Entry> _open = [];

    public bool Open(int sessionId, Func<LogonVerifyRequestInfo, CancellationToken, Task<LogonVerifyAnswer>> handler)
    {
        // 前の窓・パイプ（つなぎ直し）は、すぐ閉じてから開きなおす（同じ名前のパイプを作るため）
        CloseNow(sessionId);
        if (!File.Exists(monitorExePath))
        {
            logger.LogWarning("ZRGMonitor.exe が見つかりません（確認のウィンドウを表示できません）: {Path}", monitorExePath);
            return false;
        }
        var userSid = SessionLauncher.GetSessionUserSid(sessionId, logger);
        if (userSid == null) return false;

        var pipeName = LogonVerifyProtocol.PipeName(sessionId);
        LogonVerifyPipeServer server;
        try
        {
            server = new LogonVerifyPipeServer(pipeName, sessionId, LogonVerifyPipeServer.CreateSecurity(userSid), sessionReader,
                async (req, ct) =>
                {
                    var a = await handler(new LogonVerifyRequestInfo(req.Type, req.Code), ct);
                    return new LogonVerifyResponse(a.Status, a.SecondsLeft, a.AttemptsLeft, a.Message);
                }, log);
            server.Start();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 同じ名前のパイプがもうある（だれかが先に作った）ときも、ここ。窓は出さない（時間で通らなかったものになる）
            logger.LogWarning("Session {Id} の確認のパイプを開けませんでした: {Error}", sessionId, ex.Message);
            return false;
        }
        lock (_lock) _open[sessionId] = new Entry(server);

        if (SessionLauncher.LaunchLogonVerify(sessionId, monitorExePath, pipeName, logger)) return true;
        CloseNow(sessionId);
        return false;
    }

    public void Close(int sessionId)
    {
        CancellationTokenSource cts;
        lock (_lock)
        {
            if (!_open.TryGetValue(sessionId, out var e) || e.Closing != null) return;
            e.Closing = cts = new CancellationTokenSource();
        }
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(CloseDelay, cts.Token);
            }
            catch (OperationCanceledException)
            {
                return; // 開きなおした（そちらがすぐ閉じた）
            }
            CloseNow(sessionId);
        });
    }

    private void CloseNow(int sessionId)
    {
        Entry? e;
        lock (_lock)
        {
            if (!_open.Remove(sessionId, out e)) e = null;
        }
        e?.Closing?.Cancel();
        e?.Server.Dispose();
        SessionLauncher.StopLogonVerify(sessionId, logger);
    }

    public void Dispose()
    {
        int[] ids;
        lock (_lock) ids = [.. _open.Keys];
        foreach (var id in ids) CloseNow(id);
    }
}
