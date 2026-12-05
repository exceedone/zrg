using System.Security.Principal;

namespace ZRGAgent;

/// <summary>
/// セッションごとの記録の受け口（フォルダーとパイプ。Z-10 の 2 段目）。ZRGMonitor を起動する前に開き、セッションが終わったら閉じる。
/// <paramref name="onAppend"/>（あれば）には、ログに書いたものを「セッションの番号・ログの名前・中身」で渡す（filecopy.log。Z-09）。
/// </summary>
public sealed class RecordSessions(string root, IPipeClientSessionReader sessionReader, Action<string> log, bool protect = true,
    Action<int, string, byte[]>? onAppend = null) : IDisposable
{
    private sealed record Entry(RecordStore Store, RecordPipeServer Server);

    private readonly Dictionary<int, Entry> _open = [];

    /// <summary>そのセッションの受け口を開き、パイプの名前を返す（開いていればそのまま）。</summary>
    public string Open(int sessionId, SecurityIdentifier userSid, string? pipeName = null)
    {
        lock (_open)
        {
            pipeName ??= RecordProtocol.PipeName(sessionId);
            if (_open.ContainsKey(sessionId)) return pipeName;
            var store = RecordStore.Create(root, sessionId, DateTime.Now, protect);
            var server = new RecordPipeServer(pipeName, sessionId, RecordPipeServer.CreateSecurity(userSid), store, sessionReader, log,
                onAppend == null ? null : (name, data) => onAppend(sessionId, name, data));
            try
            {
                server.Start();
            }
            catch
            {
                store.Dispose();
                throw;
            }
            _open[sessionId] = new Entry(store, server);
            log($"記録の受け口を開きました: Session {sessionId} → {store.FolderName}");
            return pipeName;
        }
    }

    public string? FolderOf(int sessionId)
    {
        lock (_open) return _open.TryGetValue(sessionId, out var e) ? e.Store.FolderPath : null;
    }

    /// <summary>開いている受け口のフォルダーと鎖の先。<paramref name="checkpoint"/> なら、先に追記したログを manifest に載せる（1 時間ごとに送る前）。</summary>
    public List<(string FolderPath, ManifestTip? Tip)> Snapshot(bool checkpoint)
    {
        Entry[] entries;
        lock (_open) entries = [.. _open.Values];
        var list = new List<(string, ManifestTip?)>();
        foreach (var e in entries)
        {
            if (checkpoint)
            {
                try { e.Store.Checkpoint(); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log($"記録の区切りを書き込めませんでした: {e.Store.FolderName}（{ex.Message}）"); }
            }
            list.Add((e.Store.FolderPath, e.Store.Tip));
        }
        return list;
    }

    /// <summary>閉じる（追記したログを manifest に載せてから）。閉じたフォルダーと、最後の鎖の先を返す（開いていなければ null）。</summary>
    public (string FolderPath, ManifestTip? Tip)? Close(int sessionId)
    {
        Entry? e;
        lock (_open)
        {
            if (!_open.Remove(sessionId, out e)) return null;
        }
        e.Server.Dispose();
        e.Store.Dispose();
        log($"記録の受け口を閉じました: Session {sessionId}（{e.Store.FolderName}、受けた {e.Server.Received} 件・断った {e.Server.Rejected} 件）");
        return (e.Store.FolderPath, e.Store.Tip);
    }

    /// <summary>すべて閉じる。閉じたものを返す。</summary>
    public List<(string FolderPath, ManifestTip? Tip)> CloseAll()
    {
        int[] ids;
        lock (_open) ids = [.. _open.Keys];
        var list = new List<(string, ManifestTip?)>();
        foreach (var id in ids)
            if (Close(id) is { } closed) list.Add(closed);
        return list;
    }

    public void Dispose() => CloseAll();
}
