using System.Globalization;
using System.Net.Http.Json;
using System.Text;

namespace ZRGAgent;

/// <summary>filecopy.log の 1 行を、どのセッション（だれ）のものかと合わせたもの（Z-09）。Copy か Drives のどちらか。</summary>
internal sealed record FileCopyEvent(int SessionId, string UserName, FileCopyEntry? Copy, DriveRedirectionEntry? Drives)
{
    public DateTime Time => Copy?.Time ?? Drives!.Time;

    /// <summary>events_*.log の 1 行。</summary>
    public string EventLine
    {
        get
        {
            var sb = new StringBuilder();
            if (Copy is { } c)
            {
                sb.Append(FileCopyLog.FileCopyType).Append("\tdirection=").Append(c.Direction).Append("\tstage=").Append(c.Stage);
                Append(sb, "Session", SessionId.ToString(CultureInfo.InvariantCulture));
                Append(sb, "user", UserName);
                Append(sb, "name", c.Name);
                Append(sb, "path", c.Path);
                Append(sb, "size", c.Size?.ToString(CultureInfo.InvariantCulture));
                Append(sb, "sha256", c.Sha256);
                Append(sb, "skipped", c.HashSkipped);
                if (c.IsFolder) Append(sb, "folder", "1");
                Append(sb, "source", c.Source);
            }
            else
            {
                sb.Append(FileCopyLog.DriveRedirectionType);
                Append(sb, "Session", SessionId.ToString(CultureInfo.InvariantCulture));
                Append(sb, "user", UserName);
                Append(sb, "drives", Drives!.Drives.Count == 0 ? "なし" : string.Join(",", Drives.Drives));
            }
            return sb.ToString();
        }
    }

    private static void Append(StringBuilder sb, string key, string? value)
    {
        if (value == null) return;
        sb.Append('\t').Append(key).Append('=').Append(FileCopyLog.Escape(value));
    }
}

/// <summary>
/// 記録のパイプで届いた filecopy.log を読み、events・Exment に出すまでためておく（Z-09）。パイプの受け手のスレッドから呼ばれ、
/// Worker がポーリングごとに取り出す。ZRGMonitor は利用者の権限で動くので、読めない行は捨て、ためる数に上限を置く（Exment をあふれさせない）。
/// </summary>
internal sealed class FileCopyCollector(Func<int, string> userOf, int capacity = FileCopyCollector.DefaultCapacity)
{
    public const int DefaultCapacity = 2000;
    private readonly Queue<FileCopyEvent> _queue = new();
    private int _dropped;
    private int _invalid;

    /// <summary>ログに書いたもの（<see cref="RecordSessions"/> の onAppend）。filecopy.log だけを見る。</summary>
    public void Accept(int sessionId, string logName, byte[] data)
    {
        if (logName != FileCopyLog.LogName) return;
        var user = userOf(sessionId);
        foreach (var line in Encoding.UTF8.GetString(data).Split('\n'))
        {
            if (line.Trim().Length == 0) continue;
            var ev = FileCopyLog.Parse(line) switch
            {
                FileCopyEntry c => new FileCopyEvent(sessionId, user, c, null),
                DriveRedirectionEntry d => new FileCopyEvent(sessionId, user, null, d),
                _ => null,
            };
            lock (_queue)
            {
                if (ev == null) _invalid++;
                else if (_queue.Count >= capacity) _dropped++;
                else _queue.Enqueue(ev);
            }
        }
    }

    /// <summary>ためたものを取り出す（多くても <paramref name="max"/> 件）。あふれて捨てた数・読めなかった数も返し、数え直す。</summary>
    public (List<FileCopyEvent> Events, int Dropped, int Invalid) Drain(int max = 500)
    {
        lock (_queue)
        {
            var list = new List<FileCopyEvent>();
            while (list.Count < max && _queue.TryDequeue(out var e)) list.Add(e);
            var result = (list, _dropped, _invalid);
            _dropped = 0;
            _invalid = 0;
            return result;
        }
    }
}

/// <summary>
/// ファイルのコピー（<c>FileCopy</c>）とリダイレクトのドライブ（<c>DriveRedirection</c>）を Exment の <c>/zrg/events</c> に送る（Z-09。RecordDigestSender と同じ作り）。
/// Exment の側（受けて保存し、見せる）は exment-plugin の側で受け持つ。
/// </summary>
internal sealed class FileCopySender(IHttpClientFactory httpFactory, ZrgOptions options, ILogger logger)
{
    public static IEnumerable<object> BuildPayload(IEnumerable<FileCopyEvent> events, string machineName) =>
        events.Select(e => e.Copy is { } c
            ? (object)new
            {
                timestamp = c.Time.ToString("o", CultureInfo.InvariantCulture),
                event_type = FileCopyLog.FileCopyType,
                direction = c.Direction.ToString(),
                stage = c.Stage,
                name = c.Name,
                path = c.Path,
                size = c.Size,
                modified = c.Modified?.ToString("o", CultureInfo.InvariantCulture),
                sha256 = c.Sha256,
                hash_skipped = c.HashSkipped,
                is_folder = c.IsFolder,
                source = c.Source,
                session_id = e.SessionId,
                user_name = e.UserName,
                machine_name = machineName,
            }
            : new
            {
                timestamp = e.Drives!.Time.ToString("o", CultureInfo.InvariantCulture),
                event_type = FileCopyLog.DriveRedirectionType,
                drives = e.Drives.Drives,
                drive_count = e.Drives.Drives.Count,
                session_id = e.SessionId,
                user_name = e.UserName,
                machine_name = machineName,
            });

    public async Task SendAsync(IReadOnlyList<FileCopyEvent> events, CancellationToken ct = default)
    {
        if (events.Count == 0 || string.IsNullOrEmpty(options.ExmentApiUrl)) return;
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(options.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", options.ExmentApiToken);

            var response = await ExmentEvents.PostAsync(client, $"{options.ExmentApiUrl}/zrg/events",
                BuildPayload(events, Environment.MachineName), ct);
            if (response.IsSuccessStatusCode)
                logger.LogInformation("Exment にファイルのコピーの記録 {Count} 件を送信しました", events.Count);
            else
                logger.LogWarning("Exment へのファイルのコピーの記録の送信に失敗: {Status}", (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Exment へのファイルのコピーの記録の送信に失敗");
        }
    }
}
