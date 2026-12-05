using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Z-08: つないでよい時間帯（AllowedHours）の書き方の読み取りと、時刻の判定。</summary>
public class AllowedHoursTests
{
    // 2026-11-30 は月曜。12-05 は土曜、12-06 は日曜
    private static DateTime At(int month, int day, int hour, int minute = 0) => new(2026, month, day, hour, minute, 0);
    private static DateTime Mon(int h, int m = 0) => At(11, 30, h, m);
    private static DateTime Tue(int h, int m = 0) => At(12, 1, h, m);
    private static DateTime Fri(int h, int m = 0) => At(12, 4, h, m);
    private static DateTime Sat(int h, int m = 0) => At(12, 5, h, m);
    private static DateTime Sun(int h, int m = 0) => At(12, 6, h, m);

    private static AllowedHours Parse(string text)
    {
        Assert.True(AllowedHours.TryParse(text, out var hours, out var error), error);
        Assert.NotNull(hours);
        return hours!;
    }

    [Fact]
    public void Dates_AreTheWeekdaysTheTestsAssume()
    {
        Assert.Equal(DayOfWeek.Monday, Mon(0).DayOfWeek);
        Assert.Equal(DayOfWeek.Friday, Fri(0).DayOfWeek);
        Assert.Equal(DayOfWeek.Sunday, Sun(0).DayOfWeek);
    }

    // ---- 空（制限なし） ----

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(";")]
    [InlineData(" ; ; ")]
    public void Empty_IsNoLimit(string? text)
    {
        Assert.True(AllowedHours.TryParse(text, out var hours, out var error));
        Assert.Null(hours);
        Assert.Null(error);
    }

    // ---- 正しい書き方 ----

    [Fact]
    public void Weekdays_And_Saturday()
    {
        var h = Parse("Mon-Fri 08:00-20:00; Sat 09:00-12:00");
        Assert.True(h.IsAllowed(Mon(8)));
        Assert.True(h.IsAllowed(Mon(19, 59)));
        Assert.False(h.IsAllowed(Mon(20)));      // 終わりの時刻は含まない
        Assert.False(h.IsAllowed(Mon(7, 59)));
        Assert.True(h.IsAllowed(Fri(12)));
        Assert.True(h.IsAllowed(Sat(9)));
        Assert.False(h.IsAllowed(Sat(12)));
        Assert.False(h.IsAllowed(Sun(10)));
    }

    [Theory]
    [InlineData("mon-fri 08:00-20:00")]
    [InlineData("MON-FRI 8:00-20:00")]
    [InlineData("  Mon-Fri   08:00 - 20:00  ")]
    [InlineData("Mon,Tue,Wed,Thu,Fri 08:00-20:00")]
    [InlineData("Mon-Wed,Thu-Fri 08:00-20:00")]
    [InlineData("Mon-Fri 08:00-20:00;")]
    public void Spellings_MeanTheSame(string text)
    {
        var h = Parse(text);
        Assert.True(h.IsAllowed(Mon(8)));
        Assert.True(h.IsAllowed(Fri(19)));
        Assert.False(h.IsAllowed(Sat(10)));
        Assert.False(h.IsAllowed(Mon(20)));
    }

    [Fact]
    public void SeveralTimeRanges_InOneEntry()
    {
        var h = Parse("Mon-Fri 08:00-12:00,13:00-20:00");
        Assert.True(h.IsAllowed(Mon(11, 59)));
        Assert.False(h.IsAllowed(Mon(12, 30)));
        Assert.True(h.IsAllowed(Mon(13)));
        Assert.Equal(Mon(12), h.NextEnd(Mon(9)));
    }

    [Fact]
    public void DayRange_WrapsAroundTheWeek()
    {
        var h = Parse("Fri-Mon 10:00-11:00"); // 金・土・日・月
        Assert.True(h.IsAllowed(Fri(10)));
        Assert.True(h.IsAllowed(Sat(10)));
        Assert.True(h.IsAllowed(Sun(10)));
        Assert.True(h.IsAllowed(Mon(10)));
        Assert.False(h.IsAllowed(Tue(10)));
    }

    [Fact]
    public void Daily()
    {
        var h = Parse("Daily 09:00-17:00");
        foreach (var d in new[] { Mon(9), Tue(9), Fri(9), Sat(9), Sun(9) }) Assert.True(h.IsAllowed(d));
        Assert.False(h.IsAllowed(Sun(17)));
    }

    [Fact]
    public void EndOf24_IsTheEndOfTheDay()
    {
        var h = Parse("Mon 12:00-24:00");
        Assert.True(h.IsAllowed(Mon(23, 59)));
        Assert.False(h.IsAllowed(Tue(0)));
        Assert.Equal(Tue(0), h.NextEnd(Mon(13)));
    }

    // ---- 日をまたぐ時間帯 ----

    [Fact]
    public void Overnight_BelongsToTheStartDay()
    {
        var h = Parse("Mon-Fri 22:00-06:00");
        Assert.True(h.IsAllowed(Mon(22)));
        Assert.True(h.IsAllowed(Tue(5, 59)));   // 月の夜から続く
        Assert.False(h.IsAllowed(Tue(6)));
        Assert.False(h.IsAllowed(Mon(3)));      // 月の朝は日曜の夜の続き（日曜は書いていない）
        Assert.True(h.IsAllowed(Sat(3)));       // 金の夜から続く
        Assert.False(h.IsAllowed(Sat(22)));
        Assert.Equal(Tue(6), h.NextEnd(Mon(23)));
    }

    [Fact]
    public void Overnight_FromSundayToMonday_WrapsTheWeek()
    {
        var h = Parse("Sun 22:00-02:00");
        Assert.True(h.IsAllowed(Sun(23)));
        Assert.True(h.IsAllowed(At(12, 7, 1)));  // 次の月曜の 1 時
        Assert.True(h.IsAllowed(Mon(1)));        // 11-30（月）の 1 時は前の日曜の続き
        Assert.False(h.IsAllowed(Mon(2)));
        Assert.Equal(At(12, 7, 2), h.NextEnd(Sun(23)));
    }

    // ---- 時間帯の終わり（NextEnd） ----

    [Fact]
    public void NextEnd_OutsideIsNow()
    {
        var h = Parse("Mon-Fri 08:00-20:00");
        Assert.Equal(Mon(21), h.NextEnd(Mon(21)));
        Assert.Equal(Mon(20), h.NextEnd(Mon(8)));
    }

    [Fact]
    public void NextEnd_JoinsTouchingRanges()
    {
        var h = Parse("Mon 00:00-24:00; Tue 00:00-12:00");
        Assert.Equal(Tue(12), h.NextEnd(Mon(10)));
        var h2 = Parse("Mon 08:00-12:00; Mon 11:00-15:00");
        Assert.Equal(Mon(15), h2.NextEnd(Mon(9)));
    }

    [Fact]
    public void NextEnd_AlwaysAllowed_IsNull()
    {
        var h = Parse("Daily 00:00-24:00");
        Assert.True(h.IsAllowed(Sun(23, 59)));
        Assert.Null(h.NextEnd(Mon(10)));
        Assert.Null(Parse("Mon-Sun 00:00-24:00").NextEnd(Sat(3)));
    }

    [Fact]
    public void NextEnd_AcrossTheWeekEnd()
    {
        var h = Parse("Sat-Sun 00:00-24:00; Mon 00:00-09:00");
        Assert.Equal(At(12, 7, 9), h.NextEnd(Sat(10)));
    }

    [Fact]
    public void ToString_ShowsTheMergedRanges()
    {
        Assert.Equal("Mon 08:00-Mon 20:00, Sat 09:00-Sat 12:00", Parse("Sat 09:00-12:00; Mon 08:00-20:00").ToString());
        Assert.Equal("Mon 12:00-Mon 24:00", Parse("Mon 12:00-24:00").ToString());
    }

    // ---- まちがった書き方（分かる言葉で断る） ----

    [Theory]
    [InlineData("Mon-Fry 08:00-20:00", "曜日「Fry」")]
    [InlineData("Monday 08:00-20:00", "曜日「Monday」")]
    [InlineData("月-金 08:00-20:00", "曜日「月」")]
    [InlineData("Mon-Fri", "曜日と時間帯を空白で区切って")]
    [InlineData("08:00-20:00", "曜日と時間帯を空白で区切って")]
    [InlineData("Mon-Fri 08:00", "始まり-終わり")]
    [InlineData("Mon-Fri 8-20", "時刻「8」")]
    [InlineData("Mon-Fri 08:00-25:00", "時刻「25:00」")]
    [InlineData("Mon-Fri 08:60-20:00", "時刻「08:60」")]
    [InlineData("Mon-Fri 24:30-20:00", "時刻「24:30」")]
    [InlineData("Mon-Fri 08:0-20:00", "時刻「08:0」")]
    [InlineData("Mon-Fri 24:00-06:00", "始まりに 24:00")]
    [InlineData("Mon-Fri 08:00-08:00", "始まりと終わりが同じ")]
    [InlineData("Mon-Fri 08:00-20:00; Sat 9時-12時", "Sat 9時-12時")]
    [InlineData("Mon-Fri 08:00-20:00,", "時間帯「」")]
    public void Invalid_IsRejectedWithAReason(string text, string expected)
    {
        Assert.False(AllowedHours.TryParse(text, out var hours, out var error));
        Assert.Null(hours);
        Assert.NotNull(error);
        Assert.Contains(expected, error);
    }
}
