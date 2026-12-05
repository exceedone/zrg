using System.Globalization;
using System.Net.Http.Json;

namespace ZRGAgent;

/// <summary>
/// 鎖の先（manifest のいちばん新しい行）を外に置く 1 件（Z-10 の 2 段目）。Exment に送り、events にも書く。
/// Reason: <see cref="Hourly"/>（1 時間ごと）・<see cref="SessionEnd"/>（セッションの終わり）・<see cref="ServiceStop"/>（サービスを止めたとき）・
/// <see cref="RetentionDeleted"/>（保存期間・容量で消したとき。「正しく消した」と「勝手に消された」を分けるため）。
/// </summary>
public sealed record RecordDigest(DateTime Time, string Folder, int SessionId, long Seq, string Hash, string Reason)
{
    public const string EventType = "RecordDigest";
    public const string Hourly = "hourly";
    public const string SessionEnd = "session_end";
    public const string ServiceStop = "service_stop";
    public const string RetentionDeleted = "retention_deleted";

    public static RecordDigest From(string folderPath, ManifestTip tip, string reason, DateTime time)
    {
        var folder = Path.GetFileName(folderPath.TrimEnd('\\', '/'));
        return new RecordDigest(time, folder, SessionIdOf(folder), tip.Seq, tip.Hash, reason);
    }

    /// <summary>session_&lt;番号&gt;_… の番号（読めなければ 0）。</summary>
    public static int SessionIdOf(string folderName)
    {
        if (!folderName.StartsWith(RecordRetention.FolderPrefix, StringComparison.OrdinalIgnoreCase)) return 0;
        var rest = folderName[RecordRetention.FolderPrefix.Length..];
        var end = rest.IndexOf('_');
        return int.TryParse(end < 0 ? rest : rest[..end], NumberStyles.None, CultureInfo.InvariantCulture, out var id) ? id : 0;
    }

    /// <summary>events_*.log の 1 行（<c>ZRGAgent.exe --verify &lt;フォルダー&gt; --digest &lt;連番&gt;:&lt;ハッシュ&gt;</c> にそのまま渡せる形を含む）。</summary>
    public string EventLine => $"{EventType}\treason={Reason}\tfolder={Folder}\tdigest={Seq}:{Hash}";
}

/// <summary>セッションごとに、前に送った鎖の先を覚え、変わったものだけを返す（1 時間ごとに同じものを送らない）。</summary>
public sealed class RecordDigestTracker
{
    private readonly Dictionary<string, long> _sent = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>前に送ったときから鎖の先が進んだものだけ。返したものは送ったことにする。</summary>
    public List<RecordDigest> TakeChanged(IEnumerable<(string FolderPath, ManifestTip? Tip)> current, string reason, DateTime now)
    {
        var list = new List<RecordDigest>();
        lock (_sent)
        {
            foreach (var (folder, tip) in current)
            {
                if (tip == null) continue;
                var key = Path.GetFileName(folder.TrimEnd('\\', '/'));
                if (_sent.TryGetValue(key, out var seq) && seq == tip.Seq) continue;
                _sent[key] = tip.Seq;
                list.Add(RecordDigest.From(folder, tip, reason, now));
            }
        }
        return list;
    }

    /// <summary>セッションが終わったとき・消したときは、変わっていなくても送る（終わりの印として）。覚えたものは忘れる。</summary>
    public RecordDigest? TakeFinal(string folderPath, ManifestTip? tip, string reason, DateTime now)
    {
        lock (_sent) _sent.Remove(Path.GetFileName(folderPath.TrimEnd('\\', '/')));
        return tip == null ? null : RecordDigest.From(folderPath, tip, reason, now);
    }
}

/// <summary>
/// 鎖の先を Exment に送る（<c>/zrg/events</c> に event_type <c>RecordDigest</c>。Worker の SendViolationsToExment と同じ作り）。
/// Exment の側（受けて保存し、--verify の --digest に使えるように見せる）は exment-plugin の側で受け持つ。
/// </summary>
public sealed class RecordDigestSender(IHttpClientFactory httpFactory, ZrgOptions options, ILogger logger)
{
    public static IEnumerable<object> BuildPayload(IEnumerable<RecordDigest> digests, string machineName) =>
        digests.Select(d => new
        {
            timestamp = d.Time.ToString("o", CultureInfo.InvariantCulture),
            event_type = RecordDigest.EventType,
            session_id = d.SessionId,
            folder = d.Folder,
            seq = d.Seq,
            hash = d.Hash,
            reason = d.Reason,
            machine_name = machineName,
        });

    public async Task SendAsync(IReadOnlyList<RecordDigest> digests, CancellationToken ct = default)
    {
        if (digests.Count == 0 || string.IsNullOrEmpty(options.ExmentApiUrl)) return;
        try
        {
            var client = httpFactory.CreateClient();
            if (!string.IsNullOrEmpty(options.ExmentApiToken))
                client.DefaultRequestHeaders.Authorization =
                    new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", options.ExmentApiToken);

            var response = await ExmentEvents.PostAsync(client, $"{options.ExmentApiUrl}/zrg/events",
                BuildPayload(digests, Environment.MachineName), ct);
            if (response.IsSuccessStatusCode)
                logger.LogInformation("Exment に記録の鎖の先 {Count} 件を送信しました", digests.Count);
            else
                logger.LogWarning("Exment への記録の鎖の先の送信に失敗: {Status}", (int)response.StatusCode);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            logger.LogWarning(ex, "Exment への記録の鎖の先の送信に失敗");
        }
    }
}
