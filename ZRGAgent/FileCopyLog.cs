using System.Globalization;
using System.Text;
using System.Text.Json;

// ファイルのコピーの記録（filecopy.log。Z-09。設計メモ）の 1 行の形と、ZRGMonitor に渡す設定。
// このファイルは ZRGMonitor にもリンクして使う（ZRGMonitor が書き、サービスが読んで events・Exment に出す）。名前空間はビルドの記号で分ける。
//   1 行: 時刻（o の形）<TAB>種類（FileCopy・DriveRedirection）<TAB>キー=値 …
//   値の中のタブ・改行・\ は \t・\r・\n・\\ にする（手元の PC のファイルの名前は何でも入りうるため）。
#if ZRG_MONITOR
namespace ZRGMonitor;
#else
namespace ZRGAgent;
#endif

internal enum FileCopyDirection
{
    /// <summary>手元の PC → サーバー（持ちこみ）。</summary>
    In,
    /// <summary>サーバー → 手元の PC（持ち出し。クリップボードに入って、手元で貼れる状態になった）。</summary>
    Out,
}

/// <summary>
/// コピーされたファイル 1 つ。Stage は <see cref="FileCopyLog.StageClipboard"/>（クリップボードに入った）か
/// <see cref="FileCopyLog.StagePasted"/>（持ちこみで、見張るフォルダーにファイルができた）。
/// SHA-256 を計算しなかったときは <see cref="HashSkipped"/> に理由（<see cref="FileCopyLog.SkipTooLarge"/> など）。
/// </summary>
internal sealed record FileCopyEntry(
    DateTime Time,
    FileCopyDirection Direction,
    string Stage,
    string Name,
    string? Path = null,
    long? Size = null,
    DateTime? Modified = null,
    string? Sha256 = null,
    string? HashSkipped = null,
    bool IsFolder = false,
    string? Source = null);

/// <summary>そのセッションで見えるリダイレクトのドライブ（\\tsclient\&lt;名前&gt;）の一覧。つないだときと、変わったとき。</summary>
internal sealed record DriveRedirectionEntry(DateTime Time, IReadOnlyList<string> Drives);

internal static class FileCopyLog
{
    public const string LogName = "filecopy.log";
    public const string FileCopyType = "FileCopy";
    public const string DriveRedirectionType = "DriveRedirection";

    public const string StageClipboard = "clipboard";
    public const string StagePasted = "pasted";

    /// <summary>上限（<c>FileCopyHashMaxMB</c>）より大きいので省いた。</summary>
    public const string SkipTooLarge = "too_large";
    /// <summary>上限が 0（計算しない設定）。</summary>
    public const string SkipDisabled = "disabled";
    /// <summary>フォルダー（中は数えない）。</summary>
    public const string SkipFolder = "folder";
    /// <summary>クリップボードの仮想のファイル（中身は貼るときに来るので、ここでは読めない）。</summary>
    public const string SkipVirtual = "virtual";
    /// <summary>読めなかった（権限・ロック・消えた）。</summary>
    public const string SkipUnreadable = "unreadable";
    /// <summary>1 回のコピーで記録する数（<see cref="MaxFilesPerCopy"/>）を超えた分。</summary>
    public const string SkipTooMany = "too_many";

    /// <summary>1 回のコピーで 1 つずつ記録するファイルの数の上限（超えた分は数だけ）。</summary>
    public const int MaxFilesPerCopy = 100;
    /// <summary>読む 1 行の上限（サービスの側。ZRGMonitor は利用者の権限で動くので、送られたものを信じすぎない）。</summary>
    public const int MaxLineChars = 8192;
    public const int MaxValueChars = 1024;

    public static string Format(FileCopyEntry e)
    {
        var sb = new StringBuilder();
        sb.Append(e.Time.ToString("o", CultureInfo.InvariantCulture)).Append('\t').Append(FileCopyType);
        Add(sb, "direction", e.Direction.ToString());
        Add(sb, "stage", e.Stage);
        Add(sb, "name", e.Name);
        Add(sb, "path", e.Path);
        Add(sb, "size", e.Size?.ToString(CultureInfo.InvariantCulture));
        Add(sb, "modified", e.Modified?.ToString("o", CultureInfo.InvariantCulture));
        Add(sb, "sha256", e.Sha256);
        Add(sb, "skipped", e.HashSkipped);
        if (e.IsFolder) Add(sb, "folder", "1");
        Add(sb, "source", e.Source);
        return sb.ToString();
    }

    public static string Format(DriveRedirectionEntry e)
    {
        var sb = new StringBuilder();
        sb.Append(e.Time.ToString("o", CultureInfo.InvariantCulture)).Append('\t').Append(DriveRedirectionType);
        // | は共有の名前に使えない字なので区切りに使う
        sb.Append('\t').Append("drives=").Append(Escape(string.Join("|", e.Drives)));
        return sb.ToString();
    }

    private static void Add(StringBuilder sb, string key, string? value)
    {
        if (value == null) return;
        sb.Append('\t').Append(key).Append('=').Append(Escape(value));
    }

    public static string Escape(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            switch (c)
            {
                case '\\': sb.Append(@"\\"); break;
                case '\t': sb.Append(@"\t"); break;
                case '\r': sb.Append(@"\r"); break;
                case '\n': sb.Append(@"\n"); break;
                default: sb.Append(c); break;
            }
        }
        return sb.ToString();
    }

    public static string Unescape(string value)
    {
        if (!value.Contains('\\')) return value;
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c != '\\' || i + 1 >= value.Length)
            {
                sb.Append(c);
                continue;
            }
            var n = value[++i];
            sb.Append(n switch { 't' => '\t', 'r' => '\r', 'n' => '\n', _ => n });
        }
        return sb.ToString();
    }

    /// <summary>1 行を読む。<see cref="FileCopyEntry"/> か <see cref="DriveRedirectionEntry"/>。読めない行は null。</summary>
    public static object? Parse(string line)
    {
        line = line.TrimEnd('\r', '\n');
        if (line.Length is 0 or > MaxLineChars) return null;
        var f = line.Split('\t');
        if (f.Length < 3) return null;
        if (!DateTime.TryParse(f[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time)) return null;
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var field in f.Skip(2))
        {
            var eq = field.IndexOf('=');
            if (eq <= 0) continue;
            var v = Unescape(field[(eq + 1)..]);
            values[field[..eq]] = v.Length > MaxValueChars ? v[..MaxValueChars] : v;
        }

        if (f[1] == DriveRedirectionType)
        {
            if (!values.TryGetValue("drives", out var drives)) return null;
            var list = drives.Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(64).ToList();
            return new DriveRedirectionEntry(time, list);
        }
        if (f[1] != FileCopyType) return null;

        if (!values.TryGetValue("direction", out var dirText) || !Enum.TryParse<FileCopyDirection>(dirText, ignoreCase: false, out var dir)
            || !Enum.IsDefined(dir)) return null;
        if (!values.TryGetValue("stage", out var stage) || stage is not (StageClipboard or StagePasted)) return null;
        if (!values.TryGetValue("name", out var name) || name.Length == 0) return null;
        long? size = values.TryGetValue("size", out var s) && long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var sv) ? sv : null;
        DateTime? modified = values.TryGetValue("modified", out var m)
            && DateTime.TryParse(m, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var mv) ? mv : null;
        var sha = values.GetValueOrDefault("sha256");
        if (sha != null && (sha.Length != 64 || !sha.All(Uri.IsHexDigit))) sha = null;
        return new FileCopyEntry(time, dir, stage, name, values.GetValueOrDefault("path"), size, modified, sha,
            values.GetValueOrDefault("skipped"), values.GetValueOrDefault("folder") == "1", values.GetValueOrDefault("source"));
    }
}

/// <summary>
/// ZRGMonitor に渡すファイルのコピーの記録の設定（appsettings の FileCopy*。ZRGMonitor は appsettings を読めないので、
/// 通知の文と同じく Agent が引数〈JSON を base64〉で渡す）。
/// </summary>
internal sealed record FileCopySettings(long HashMaxBytes, IReadOnlyList<string> WatchFolders, int MatchMinutes)
{
    public const int DefaultHashMaxMB = 200;
    public const int DefaultMatchMinutes = 30;

    public static FileCopySettings Default { get; } = new(DefaultHashMaxMB * 1024L * 1024, [], DefaultMatchMinutes);

    public TimeSpan MatchWindow => TimeSpan.FromMinutes(MatchMinutes);

    public string Encode()
    {
        var json = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["hashMaxBytes"] = HashMaxBytes,
            ["watchFolders"] = WatchFolders,
            ["matchMinutes"] = MatchMinutes,
        });
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
    }

    /// <summary>引数から戻す。ない・壊れているときは既定（記録は止めない）。</summary>
    public static FileCopySettings Decode(string? argument)
    {
        if (string.IsNullOrWhiteSpace(argument)) return Default;
        try
        {
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(argument)));
            var root = doc.RootElement;
            var max = root.TryGetProperty("hashMaxBytes", out var h) && h.TryGetInt64(out var hv) ? Math.Max(0, hv) : Default.HashMaxBytes;
            var minutes = root.TryGetProperty("matchMinutes", out var mm) && mm.TryGetInt32(out var mv) && mv > 0 ? mv : DefaultMatchMinutes;
            var folders = root.TryGetProperty("watchFolders", out var wf) && wf.ValueKind == JsonValueKind.Array
                ? wf.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).Where(s => s.Length > 0).ToList()
                : [];
            return new FileCopySettings(max, folders, minutes);
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException)
        {
            return Default;
        }
    }

#if !ZRG_MONITOR
    /// <summary>appsettings から。<c>FileCopyHashMaxMB</c> は 0 で計算しない（負は 0）。<c>FileCopyWatchFolders</c> は ; で区切る。<c>FileCopyMatchMinutes</c> は 1 未満なら既定。</summary>
    public static FileCopySettings FromOptions(ZrgOptions o) => new(
        Math.Max(0, o.FileCopyHashMaxMB) * 1024L * 1024,
        (o.FileCopyWatchFolders ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        o.FileCopyMatchMinutes > 0 ? o.FileCopyMatchMinutes : DefaultMatchMinutes);
#endif
}
