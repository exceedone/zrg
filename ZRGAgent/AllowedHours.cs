using System.Globalization;

namespace ZRGAgent;

/// <summary>
/// つないでよい時間帯（Z-08。appsettings の <c>AllowedHours</c>）。例 <c>Mon-Fri 08:00-20:00; Sat 09:00-12:00</c>。
/// 時刻は、その PC の時刻（タイムゾーン）で見る。
/// </summary>
/// <remarks>
/// 書き方:
/// <list type="bullet">
/// <item>「曜日 時間帯」を <c>;</c> で区切って並べる。曜日は <c>Mon</c>・<c>Tue</c>・<c>Wed</c>・<c>Thu</c>・<c>Fri</c>・<c>Sat</c>・<c>Sun</c>（大文字小文字は問わない）か <c>Daily</c>（毎日）。</item>
/// <item>曜日は <c>Mon-Fri</c> のような範囲と <c>,</c> の並べ（<c>Mon,Wed,Fri</c>・<c>Mon-Wed,Fri</c>）。<c>Fri-Mon</c> のように週をまたぐ範囲も書ける（金・土・日・月）。</item>
/// <item>時間帯は <c>HH:mm-HH:mm</c>。<c>,</c> で並べられる（<c>08:00-12:00,13:00-20:00</c>）。終わりは <c>24:00</c> も書ける。</item>
/// <item>終わりが始まりより前なら、日をまたぐ（<c>Mon-Fri 22:00-06:00</c> は月の 22 時〜火の 6 時 … 金の 22 時〜土の 6 時）。曜日は始まりの日。</item>
/// <item>始まりと終わりが同じもの（<c>08:00-08:00</c>）は断る（「なし」か「一日中」かが分からないため。一日中は <c>00:00-24:00</c>）。</item>
/// </list>
/// </remarks>
public sealed class AllowedHours
{
    private static readonly TimeSpan s_day = TimeSpan.FromDays(1);
    private static readonly TimeSpan s_week = TimeSpan.FromDays(7);
    private static readonly string[] s_dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

    /// <summary>週の始まり（月曜 0:00）からの、つないでよい区間（重なり・つながりはまとめ、並べてある）。</summary>
    private readonly List<(TimeSpan Start, TimeSpan End)> _ranges;

    private AllowedHours(List<(TimeSpan, TimeSpan)> ranges) => _ranges = ranges;

    /// <summary>
    /// 読む。空・空白だけなら制限なし（<paramref name="hours"/> が null で true）。
    /// 読めないところがあれば false で、<paramref name="error"/> に分かる言葉で理由を入れる（そのときは制限なしで動かす）。
    /// </summary>
    public static bool TryParse(string? text, out AllowedHours? hours, out string? error)
    {
        hours = null;
        error = null;
        var ranges = new List<(TimeSpan Start, TimeSpan End)>();
        foreach (var raw in (text ?? "").Split(';'))
        {
            var entry = raw.Trim();
            if (entry.Length == 0) continue;
            var parts = entry.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                error = $"「{entry}」: 曜日と時間帯を空白で区切って書いてください（例 Mon-Fri 08:00-20:00）";
                return false;
            }
            if (!TryParseDays(parts[0], out var days, out var dayError))
            {
                error = $"「{entry}」: {dayError}";
                return false;
            }
            foreach (var rawTime in parts[1].Split(','))
            {
                if (!TryParseTimeRange(rawTime.Trim(), out var start, out var end, out var timeError))
                {
                    error = $"「{entry}」: {timeError}";
                    return false;
                }
                foreach (var d in days)
                {
                    var s = s_day * d + start;
                    var e = s_day * d + (end > start ? end : end + s_day);
                    if (e <= s_week)
                    {
                        ranges.Add((s, e));
                    }
                    else
                    {
                        // 日曜の夜から月曜の朝へ: 週の終わりと始まりに分ける
                        ranges.Add((s, s_week));
                        ranges.Add((TimeSpan.Zero, e - s_week));
                    }
                }
            }
        }
        if (ranges.Count == 0) return true;
        hours = new AllowedHours(Merge(ranges));
        return true;
    }

    /// <summary>その時刻につないでよいか。</summary>
    public bool IsAllowed(DateTime time)
    {
        var pos = WeekOffset(time);
        return _ranges.Any(r => r.Start <= pos && pos < r.End);
    }

    /// <summary>
    /// いまつないでよいときに、その時間帯が終わる時刻（つながっている区間は続けて見る）。
    /// いまがつないでよい時間でなければ <paramref name="time"/>。いつでもよい（週の全部）なら null。
    /// </summary>
    public DateTime? NextEnd(DateTime time)
    {
        var cur = WeekOffset(time);
        var total = TimeSpan.Zero;
        // 区間はまとめてあるので、続きは週の終わりから始まりへ回るときだけ。多くとも数回で終わる
        for (var i = 0; i <= _ranges.Count + 1; i++)
        {
            var range = _ranges.FirstOrDefault(r => r.Start <= cur && cur < r.End);
            if (range == default) return time + total;
            total += range.End - cur;
            if (total >= s_week) return null;
            cur = range.End == s_week ? TimeSpan.Zero : range.End;
        }
        return time + total;
    }

    /// <summary>まとめた区間を読める形に（ログ用）。例 <c>Mon 08:00-20:00, Tue 08:00-20:00</c>。</summary>
    public override string ToString() =>
        string.Join(", ", _ranges.Select(r => $"{Format(r.Start)}-{Format(r.End, end: true)}"));

    private static string Format(TimeSpan t, bool end = false)
    {
        var day = (int)(t.Ticks / s_day.Ticks);
        var inDay = t - s_day * day;
        if (end && inDay == TimeSpan.Zero && day > 0)
            return $"{s_dayNames[day - 1]} 24:00";
        return $"{s_dayNames[day % 7]} {(int)inDay.TotalHours:00}:{inDay.Minutes:00}";
    }

    /// <summary>月曜 0:00 からの経過（0 以上 7 日未満）。</summary>
    private static TimeSpan WeekOffset(DateTime time)
    {
        var dayIndex = ((int)time.DayOfWeek + 6) % 7;
        return s_day * dayIndex + time.TimeOfDay;
    }

    private static List<(TimeSpan Start, TimeSpan End)> Merge(List<(TimeSpan Start, TimeSpan End)> ranges)
    {
        var merged = new List<(TimeSpan Start, TimeSpan End)>();
        foreach (var r in ranges.OrderBy(r => r.Start))
        {
            if (merged.Count > 0 && r.Start <= merged[^1].End)
            {
                if (r.End > merged[^1].End) merged[^1] = (merged[^1].Start, r.End);
            }
            else
            {
                merged.Add(r);
            }
        }
        return merged;
    }

    private static bool TryParseDays(string text, out List<int> days, out string? error)
    {
        days = [];
        error = null;
        foreach (var raw in text.Split(','))
        {
            var item = raw.Trim();
            if (item.Equals("Daily", StringComparison.OrdinalIgnoreCase))
            {
                days.AddRange(Enumerable.Range(0, 7));
                continue;
            }
            var dash = item.IndexOf('-');
            if (dash < 0)
            {
                if (!TryParseDay(item, out var d, out error)) return false;
                days.Add(d);
                continue;
            }
            if (!TryParseDay(item[..dash], out var from, out error) || !TryParseDay(item[(dash + 1)..], out var to, out error))
                return false;
            // Fri-Mon のように週をまたぐ範囲も（金・土・日・月）
            for (var d = from; ; d = (d + 1) % 7)
            {
                days.Add(d);
                if (d == to) break;
            }
        }
        days = days.Distinct().ToList();
        return true;
    }

    private static bool TryParseDay(string text, out int day, out string? error)
    {
        day = Array.FindIndex(s_dayNames, n => n.Equals(text.Trim(), StringComparison.OrdinalIgnoreCase));
        error = day < 0
            ? $"曜日「{text.Trim()}」が読めません（Mon・Tue・Wed・Thu・Fri・Sat・Sun・Daily のどれか）"
            : null;
        return day >= 0;
    }

    private static bool TryParseTimeRange(string text, out TimeSpan start, out TimeSpan end, out string? error)
    {
        start = end = default;
        var dash = text.IndexOf('-');
        if (dash < 0)
        {
            error = $"時間帯「{text}」は 始まり-終わり で書いてください（例 08:00-20:00）";
            return false;
        }
        if (!TryParseTime(text[..dash].Trim(), out start, out error) || !TryParseTime(text[(dash + 1)..].Trim(), out end, out error))
            return false;
        if (start == s_day)
        {
            error = $"時間帯「{text}」: 始まりに 24:00 は書けません（00:00 にしてください）";
            return false;
        }
        if (start == end)
        {
            error = $"時間帯「{text}」: 始まりと終わりが同じです（一日中なら 00:00-24:00）";
            return false;
        }
        error = null;
        return true;
    }

    private static bool TryParseTime(string text, out TimeSpan time, out string? error)
    {
        time = default;
        error = $"時刻「{text}」が読めません（HH:mm。例 08:00・20:30・24:00）";
        var colon = text.IndexOf(':');
        if (colon < 1 || colon > 2 || text.Length - colon - 1 != 2) return false;
        if (!int.TryParse(text[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out var h)) return false;
        if (!int.TryParse(text[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var m)) return false;
        if (h > 24 || m > 59 || (h == 24 && m != 0)) return false;
        time = new TimeSpan(h, m, 0);
        error = null;
        return true;
    }
}
