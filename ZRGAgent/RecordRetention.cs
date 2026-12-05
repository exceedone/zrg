namespace ZRGAgent;

// 記録の保存期間と容量の上限（設計メモ の Z-10 の 1 段目）。
// ZRGMonitor は MonitorOutputDir の下に「session_<番号>_<日時>」のフォルダーを作り、画面のキャプチャ（jpg）・キーボード・
// クリップボードの記録を書く。放っておくと増え続けるので、サービスが 1 時間ごとに次の順で消す。
//   1. RecordRetentionDays より古い（いちばん新しいファイルの日時で見る）セッションのフォルダー
//   2. それでも合計が RecordMaxTotalMB を超えていれば、古いものから、超えなくなるまで
// 消すのは「session_」で始まるフォルダーだけ。ほかのファイル・フォルダー（events.log・whitelist など）は消さない。
// いま記録しているもの（RecordActiveMinutes 以内に書かれたもの）は、どちらの条件でも消さない。
// RecordRetentionDays・RecordMaxTotalMB が 0 以下なら、その条件は使わない（両方 0 なら何も消さない）。

/// <summary>1 つのセッションのフォルダー（消すかどうかを決めるための情報）。</summary>
public sealed record RecordFolder(string Path, DateTime LastWrite, long Bytes);

public static class RecordRetention
{
    public const string FolderPrefix = "session_";

    /// <summary>消すフォルダーを決める（ファイルには触らない。テストしやすいように分けた）。古い順に返す。</summary>
    public static List<RecordFolder> Plan(IEnumerable<RecordFolder> folders, DateTime now, int retentionDays, long maxTotalMB, int activeMinutes)
    {
        var all = folders.OrderBy(f => f.LastWrite).ToList();
        var activeSince = now - TimeSpan.FromMinutes(Math.Max(0, activeMinutes));
        var delete = new List<RecordFolder>();

        if (retentionDays > 0)
        {
            var limit = now - TimeSpan.FromDays(retentionDays);
            delete.AddRange(all.Where(f => f.LastWrite < limit && f.LastWrite < activeSince));
        }

        if (maxTotalMB > 0)
        {
            var maxBytes = maxTotalMB * 1024L * 1024L;
            var total = all.Where(f => !delete.Contains(f)).Sum(f => f.Bytes);
            foreach (var f in all)
            {
                if (total <= maxBytes) break;
                if (delete.Contains(f) || f.LastWrite >= activeSince) continue;
                delete.Add(f);
                total -= f.Bytes;
            }
        }
        return delete.OrderBy(f => f.LastWrite).ToList();
    }

    /// <summary>MonitorOutputDir の下の session_* を読む。読めないフォルダーは飛ばす。</summary>
    public static List<RecordFolder> Scan(string root)
    {
        var list = new List<RecordFolder>();
        if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return list;
        foreach (var dir in Directory.EnumerateDirectories(root, FolderPrefix + "*"))
        {
            try
            {
                var info = new DirectoryInfo(dir);
                var last = info.LastWriteTime;
                long bytes = 0;
                foreach (var file in info.EnumerateFiles("*", SearchOption.AllDirectories))
                {
                    bytes += file.Length;
                    if (file.LastWriteTime > last) last = file.LastWriteTime;
                }
                list.Add(new RecordFolder(dir, last, bytes));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // 読めないものは消さない
            }
        }
        return list;
    }

    /// <summary>
    /// 決めたフォルダーを消す。消せたフォルダーの数と、消せなかったものを返す。
    /// <paramref name="onDeleted"/> には、消したフォルダーと、消す前に読んだ鎖の先（manifest がなければ null）を渡す（Z-10 の 2 段目。
    /// events と Exment に残し、「正しく消した」と「勝手に消された」を分ける）。
    /// </summary>
    public static (int Deleted, long FreedBytes, List<string> Failed) Apply(string root, IEnumerable<RecordFolder> plan,
        Action<RecordFolder, ManifestTip?>? onDeleted = null)
    {
        var rootFull = System.IO.Path.GetFullPath(root).TrimEnd('\\') + "\\";
        int deleted = 0; long freed = 0; var failed = new List<string>();
        foreach (var f in plan)
        {
            var full = System.IO.Path.GetFullPath(f.Path);
            // 念のため: root の直下の session_* 以外は消さない
            if (!full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase)
                || System.IO.Path.GetDirectoryName(full.TrimEnd('\\'))?.TrimEnd('\\') + "\\" != rootFull
                || !System.IO.Path.GetFileName(full.TrimEnd('\\')).StartsWith(FolderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                failed.Add(f.Path);
                continue;
            }
            try
            {
                ManifestTip? tip = null;
                try { tip = RecordManifest.ReadTip(full); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* 読めなくても消す（鎖の先なしで残す） */ }
                Directory.Delete(full, true);
                deleted++; freed += f.Bytes;
                onDeleted?.Invoke(f, tip);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed.Add(f.Path);
            }
        }
        return (deleted, freed, failed);
    }
}
