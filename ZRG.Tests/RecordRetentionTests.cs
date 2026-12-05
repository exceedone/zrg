using ZRGAgent;

namespace ZRG.Tests;

public class RecordRetentionTests
{
    private static readonly DateTime Now = new(2026, 11, 30, 12, 0, 0);
    private static RecordFolder F(string name, double daysAgo, long mb) => new(@"C:\ZRG\logs\" + name, Now.AddDays(-daysAgo), mb * 1024 * 1024);

    [Fact]
    public void 日数より古いものだけ消す()
    {
        var plan = RecordRetention.Plan([F("session_1_a", 100, 1), F("session_2_b", 91, 1), F("session_3_c", 10, 1)], Now, 90, 0, 60);
        Assert.Equal(["session_1_a", "session_2_b"], plan.Select(p => Path.GetFileName(p.Path)));
    }

    [Fact]
    public void 容量を超えたら古いものから超えなくなるまで消す()
    {
        var plan = RecordRetention.Plan([F("session_1", 5, 400), F("session_2", 4, 400), F("session_3", 3, 400)], Now, 0, 1000, 60);
        Assert.Equal(["session_1"], plan.Select(p => Path.GetFileName(p.Path)));
    }

    [Fact]
    public void 記録中のものは容量を超えても消さない()
    {
        var active = new RecordFolder(@"C:\ZRG\logs\session_9", Now.AddMinutes(-5), 5000L * 1024 * 1024);
        var plan = RecordRetention.Plan([active, F("session_1", 2, 100)], Now, 0, 1000, 60);
        Assert.Equal(["session_1"], plan.Select(p => Path.GetFileName(p.Path)));
    }

    [Fact]
    public void 両方0なら何も消さない()
    {
        Assert.Empty(RecordRetention.Plan([F("session_1", 1000, 99999)], Now, 0, 0, 60));
    }

    [Fact]
    public void 日数と容量の両方_重ねて数えない()
    {
        // 古い 1 つ（日数で消える）を引いたあとの合計で容量を見る
        var plan = RecordRetention.Plan([F("session_old", 200, 600), F("session_1", 5, 600), F("session_2", 1, 600)], Now, 90, 1000, 60);
        Assert.Equal(["session_old", "session_1"], plan.Select(p => Path.GetFileName(p.Path)));
    }

    [Fact]
    public void 本物のフォルダー_session_だけを消す()
    {
        var root = Path.Combine(Path.GetTempPath(), "zrg_ret_" + Guid.NewGuid().ToString("N"));
        try
        {
            var old = Directory.CreateDirectory(Path.Combine(root, "session_1_20260101_000000")).FullName;
            File.WriteAllBytes(Path.Combine(old, "a.jpg"), new byte[10]);
            Directory.CreateDirectory(Path.Combine(old, "screenshots"));
            File.WriteAllBytes(Path.Combine(old, "screenshots", "b.jpg"), new byte[20]);
            foreach (var f in Directory.EnumerateFiles(old, "*", SearchOption.AllDirectories)) File.SetLastWriteTime(f, Now.AddDays(-200));
            foreach (var d in Directory.EnumerateDirectories(old, "*", SearchOption.AllDirectories)) Directory.SetLastWriteTime(d, Now.AddDays(-200));
            Directory.SetLastWriteTime(old, Now.AddDays(-200));
            var other = Directory.CreateDirectory(Path.Combine(root, "keep_me")).FullName;
            Directory.SetLastWriteTime(other, Now.AddDays(-300));
            File.WriteAllText(Path.Combine(root, "events.log"), "x");

            var scanned = RecordRetention.Scan(root);
            Assert.Single(scanned);
            Assert.Equal(30, scanned[0].Bytes);

            var plan = RecordRetention.Plan(scanned, Now, 90, 0, 60);
            var (deleted, freed, failed) = RecordRetention.Apply(root, plan);
            Assert.Equal(1, deleted);
            Assert.Equal(30, freed);
            Assert.Empty(failed);
            Assert.False(Directory.Exists(old));
            Assert.True(Directory.Exists(other));
            Assert.True(File.Exists(Path.Combine(root, "events.log")));
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void root_の外や_session_でないものは計画にあっても消さない()
    {
        var root = Path.Combine(Path.GetTempPath(), "zrg_ret_" + Guid.NewGuid().ToString("N"));
        var outside = Path.Combine(Path.GetTempPath(), "session_outside_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(outside);
            var notSession = Directory.CreateDirectory(Path.Combine(root, "other")).FullName;
            var (deleted, _, failed) = RecordRetention.Apply(root, [new RecordFolder(outside, Now, 1), new RecordFolder(notSession, Now, 1)]);
            Assert.Equal(0, deleted);
            Assert.Equal(2, failed.Count);
            Assert.True(Directory.Exists(outside));
            Assert.True(Directory.Exists(notSession));
        }
        finally { Directory.Delete(root, true); Directory.Delete(outside, true); }
    }
}
