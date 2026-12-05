using System.Security.AccessControl;
using System.Security.Principal;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>manifest.tsv（ハッシュの鎖）と --verify、events_*.log の鎖（Z-10 の 2 段目）。</summary>
public sealed class RecordManifestTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "zrg-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, true);
    }

    /// <summary>キャプチャ 3 枚とログ 2 つを書いて閉じたフォルダー。</summary>
    private string MakeFolder(out ManifestTip tip)
    {
        var store = RecordStore.Create(_root, 3, new DateTime(2026, 11, 30, 12, 0, 0), protect: false, checkpointInterval: TimeSpan.Zero);
        using (store)
        {
            store.AppendLog("notice.log", "通知を表示しました\n"u8);
            store.WriteFile("screenshots/20261130_120000.jpg", [0xFF, 0xD8, 1]);
            store.AppendLog("keyboard.log", "12:00:01.000\ta\r\n"u8);
            store.WriteFile("screenshots/20261130_120010.jpg", [0xFF, 0xD8, 2]);
            store.Checkpoint();
            store.AppendLog("keyboard.log", "12:00:11.000\tb\r\n"u8);
            store.WriteFile("screenshots/20261130_120020.jpg", [0xFF, 0xD8, 3]);
        }
        tip = RecordManifest.ReadTip(store.FolderPath)!;
        return store.FolderPath;
    }

    private static string ManifestOf(string folder) => Path.Combine(folder, RecordManifest.FileName);

    private static List<string> ManifestLines(string folder) => [.. File.ReadAllLines(ManifestOf(folder))];

    private static void WriteManifest(string folder, IEnumerable<string> lines) =>
        File.WriteAllText(ManifestOf(folder), string.Join("\n", lines) + "\n");

    private static IEnumerable<VerifyKind> Kinds(List<VerifyFinding> f) => f.Select(x => x.Kind).Distinct();

    // ---- manifest ----

    [Fact]
    public void 何もしなければ問題なし()
    {
        var folder = MakeFolder(out var tip);
        Assert.Empty(RecordVerifier.VerifyFolder(folder));
        Assert.Empty(RecordVerifier.VerifyFolder(folder, tip));
    }

    [Fact]
    public void manifestの形_連番と前の行のハッシュでつながる()
    {
        var folder = MakeFolder(out var tip);
        var lines = ManifestLines(folder);
        // notice.log と keyboard.log は区切り（Checkpoint・閉じるとき）に載る
        Assert.Equal(["screenshots/20261130_120000.jpg", "screenshots/20261130_120010.jpg", "keyboard.log", "notice.log",
            "screenshots/20261130_120020.jpg", "keyboard.log"], lines.Select(l => l.Split('\t')[2]));
        Assert.Equal(RecordManifest.Genesis(Path.GetFileName(folder)), lines[0].Split('\t')[5]);
        for (var i = 1; i < lines.Count; i++)
            Assert.Equal(RecordManifest.LineHash(lines[i - 1]), lines[i].Split('\t')[5]);
        Assert.Equal(new ManifestTip(6, RecordManifest.LineHash(lines[^1])), tip);
    }

    [Fact]
    public void 消す_ファイルを消すと見つける()
    {
        var folder = MakeFolder(out _);
        File.Delete(Path.Combine(folder, "screenshots", "20261130_120010.jpg"));
        var f = Assert.Single(RecordVerifier.VerifyFolder(folder));
        Assert.Equal((VerifyKind.Missing, "screenshots/20261130_120010.jpg"), (f.Kind, f.Path));
    }

    [Fact]
    public void 変える_キャプチャとログを変えると見つける()
    {
        var folder = MakeFolder(out _);
        File.WriteAllBytes(Path.Combine(folder, "screenshots", "20261130_120000.jpg"), [0xFF, 0xD8, 9]);
        var log = Path.Combine(folder, "keyboard.log");
        File.WriteAllText(log, File.ReadAllText(log).Replace("\tb", "\tc"));

        var f = RecordVerifier.VerifyFolder(folder);
        Assert.Equal(2, f.Count);
        Assert.All(f, x => Assert.Equal(VerifyKind.Modified, x.Kind));
        Assert.Equal(["keyboard.log", "screenshots/20261130_120000.jpg"], f.Select(x => x.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void 変える_ログを短くすると見つける()
    {
        var folder = MakeFolder(out _);
        var log = Path.Combine(folder, "keyboard.log");
        File.WriteAllText(log, "12:00:01.000\ta\r\n");
        var f = Assert.Single(RecordVerifier.VerifyFolder(folder));
        Assert.Equal(VerifyKind.Modified, f.Kind);
        Assert.Contains("短くなった", f.Detail);
    }

    [Fact]
    public void 足す_manifestにないファイルとログの書き足しを見つける()
    {
        var folder = MakeFolder(out _);
        File.WriteAllBytes(Path.Combine(folder, "screenshots", "20261130_999999.jpg"), [1]);
        File.AppendAllText(Path.Combine(folder, "keyboard.log"), "12:00:30.000\t偽\r\n");
        File.WriteAllText(Path.Combine(folder, "clipboard.log"), "偽\r\n");

        var f = RecordVerifier.VerifyFolder(folder);
        Assert.Equal([VerifyKind.Added], Kinds(f));
        Assert.Equal(["clipboard.log", "keyboard.log", "screenshots/20261130_999999.jpg"], f.Select(x => x.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void 行の入れかえを見つける()
    {
        var folder = MakeFolder(out _);
        var lines = ManifestLines(folder);
        (lines[1], lines[2]) = (lines[2], lines[1]);
        WriteManifest(folder, lines);
        Assert.Contains(VerifyKind.ChainBroken, Kinds(RecordVerifier.VerifyFolder(folder)));
    }

    [Fact]
    public void 行を消すと見つける()
    {
        var folder = MakeFolder(out _);
        var lines = ManifestLines(folder);
        lines.RemoveAt(1); // screenshots/20261130_120010.jpg の行を消す（ファイルも消して隠そうとする）
        WriteManifest(folder, lines);
        File.Delete(Path.Combine(folder, "screenshots", "20261130_120010.jpg"));

        var f = RecordVerifier.VerifyFolder(folder);
        Assert.Contains(f, x => x.Kind == VerifyKind.ChainBroken && x.Detail.Contains("行が削除された"));
    }

    [Fact]
    public void 行を変えると見つける()
    {
        var folder = MakeFolder(out _);
        var lines = ManifestLines(folder);
        // 変えたキャプチャに合わせて、行のハッシュも書きかえる
        File.WriteAllBytes(Path.Combine(folder, "screenshots", "20261130_120000.jpg"), [0xFF, 0xD8, 9]);
        var f0 = lines[0].Split('\t');
        f0[4] = RecordManifest.Hex(System.Security.Cryptography.SHA256.HashData(new byte[] { 0xFF, 0xD8, 9 }));
        lines[0] = string.Join('\t', f0);
        WriteManifest(folder, lines);

        var f = RecordVerifier.VerifyFolder(folder);
        Assert.Equal([VerifyKind.ChainBroken], Kinds(f));
        Assert.Contains(f, x => x.Detail.Contains("2 行目"));
    }

    [Fact]
    public void 行を足すと見つける()
    {
        var folder = MakeFolder(out _);
        var lines = ManifestLines(folder);
        File.WriteAllBytes(Path.Combine(folder, "screenshots", "20261130_120005.jpg"), [7]);
        var fake = string.Join('\t', "2", "2026-11-30T12:00:05.000+09:00", "screenshots/20261130_120005.jpg", "1",
            RecordManifest.Hex(System.Security.Cryptography.SHA256.HashData(new byte[] { 7 })), RecordManifest.LineHash(lines[0]));
        lines.Insert(1, fake);
        WriteManifest(folder, lines);

        Assert.Contains(VerifyKind.ChainBroken, Kinds(RecordVerifier.VerifyFolder(folder)));
    }

    [Fact]
    public void 読めない行を見つける()
    {
        var folder = MakeFolder(out _);
        var lines = ManifestLines(folder);
        lines[2] = "でたらめ";
        WriteManifest(folder, lines);
        Assert.Contains(RecordVerifier.VerifyFolder(folder), x => x.Kind == VerifyKind.ChainBroken && x.Detail.Contains("読めない"));
    }

    [Fact]
    public void 鎖ごと作り直すと_外の鎖の先と合わない()
    {
        var folder = MakeFolder(out var tip);
        // キャプチャを 1 枚消し、残りで manifest を作り直す（ここだけでは分からない）
        File.Delete(Path.Combine(folder, "screenshots", "20261130_120010.jpg"));
        var lines = ManifestLines(folder).Where(l => !l.Contains("120010")).ToList();
        var prev = RecordManifest.Genesis(Path.GetFileName(folder));
        for (var i = 0; i < lines.Count; i++)
        {
            var f = lines[i].Split('\t');
            f[0] = (i + 1).ToString();
            f[5] = prev;
            lines[i] = string.Join('\t', f);
            prev = RecordManifest.LineHash(lines[i]);
        }
        WriteManifest(folder, lines);

        Assert.Empty(RecordVerifier.VerifyFolder(folder));
        var found = Assert.Single(RecordVerifier.VerifyFolder(folder, tip));
        Assert.Equal(VerifyKind.DigestMismatch, found.Kind);
    }

    [Fact]
    public void 終わりの行を消すと_外の鎖の先と合わない()
    {
        var folder = MakeFolder(out var tip);
        var lines = ManifestLines(folder);
        WriteManifest(folder, lines.Take(lines.Count - 1));

        var f = RecordVerifier.VerifyFolder(folder, tip);
        Assert.Contains(f, x => x.Kind == VerifyKind.DigestMismatch && x.Detail.Contains("行がない"));
    }

    [Fact]
    public void ほかのフォルダーのmanifestを持ってきても合わない()
    {
        var a = MakeFolder(out _);
        var b = MakeFolder(out _);
        File.Copy(ManifestOf(a), ManifestOf(b), overwrite: true);
        Assert.Contains(VerifyKind.ChainBroken, Kinds(RecordVerifier.VerifyFolder(b)));
    }

    [Fact]
    public void manifestを消すと見つける()
    {
        var folder = MakeFolder(out _);
        File.Delete(ManifestOf(folder));
        Assert.Equal(VerifyKind.NoManifest, Assert.Single(RecordVerifier.VerifyFolder(folder)).Kind);
    }

    [Fact]
    public void 区切りの前の書き足しは記録中として見え_閉じると載る()
    {
        var store = RecordStore.Create(_root, 4, DateTime.Now, protect: false, checkpointInterval: TimeSpan.Zero);
        var tips = new List<ManifestTip>();
        store.TipChanged += tips.Add;
        store.AppendLog("keyboard.log", "a\r\n"u8);
        Assert.True(store.Checkpoint());
        Assert.False(store.Checkpoint()); // 書いていなければ足さない
        store.AppendLog("keyboard.log", "b\r\n"u8);

        var during = RecordVerifier.VerifyFolder(store.FolderPath);
        Assert.Equal(VerifyKind.Added, Assert.Single(during).Kind);

        store.Dispose();
        Assert.Empty(RecordVerifier.VerifyFolder(store.FolderPath));
        Assert.Equal([1L, 2L], tips.Select(t => t.Seq));
        Assert.Equal(RecordManifest.ReadTip(store.FolderPath), tips[^1]);
    }

    // ---- events_*.log ----

    [Fact]
    public void events_鎖を付けて書き_続きから書ける()
    {
        var day = new DateTime(2026, 11, 30);
        string path;
        using (var log = new EventLogger(_root, protect: false, date: day))
        {
            path = log.FilePath;
            log.Log("一");
            log.Log("二\n改行は空白に");
        }
        using (var log = new EventLogger(_root, protect: false, date: day))
            log.Log("三");

        var lines = File.ReadAllLines(path);
        Assert.Equal(3, lines.Length);
        Assert.All(lines, l => Assert.True(EventChain.TrySplit(l, out _, out _)));
        Assert.Empty(EventChain.Verify(path));
    }

    [Theory]
    [InlineData("change")]
    [InlineData("delete")]
    [InlineData("swap")]
    [InlineData("insert")]
    public void events_消す変える足す入れかえるを見つける(string how)
    {
        string path;
        using (var log = new EventLogger(_root, protect: false, date: new DateTime(2026, 11, 30)))
        {
            path = log.FilePath;
            foreach (var m in new[] { "一", "二", "三", "四" }) log.Log(m);
        }
        var lines = File.ReadAllLines(path).ToList();
        switch (how)
        {
            case "change": lines[1] = lines[1].Replace("二", "2"); break;
            case "delete": lines.RemoveAt(1); break;
            case "swap": (lines[1], lines[2]) = (lines[2], lines[1]); break;
            case "insert": lines.Insert(2, "2026-11-30 12:00:00\t偽の行"); break;
        }
        File.WriteAllLines(path, lines);
        Assert.Contains(EventChain.Verify(path), f => f.Kind == VerifyKind.ChainBroken);
    }

    [Fact]
    public void events_鎖を付ける前の行がはじめにあっても続けて書ける()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "events_20261130.log");
        File.WriteAllText(path, "2026-11-30 09:00:00\t以前のバージョンの行\r\n");
        using (var log = new EventLogger(_root, protect: false, date: new DateTime(2026, 11, 30)))
            log.Log("新しい行");
        Assert.Empty(EventChain.Verify(path));
    }

    [Fact]
    public void events_ファイルはSYSTEMとAdministratorsだけ()
    {
        string path;
        using (var log = new EventLogger(_root, protect: true, date: new DateTime(2026, 11, 30)))
        {
            path = log.FilePath;
            log.Log("一");
        }
        var sec = new FileInfo(path).GetAccessControl();
        Assert.True(sec.AreAccessRulesProtected);
        var ids = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Select(r => r.IdentityReference.Value).Distinct().Order();
        Assert.Equal(new[] { RecordAcl.AdministratorsSid.Value, RecordAcl.SystemSid.Value }.Order(), ids);
    }

    // ---- --verify ----

    [Fact]
    public void verify_問題がなければ0_あれば2_調べられなければ1()
    {
        var folder = MakeFolder(out var tip);
        using (var log = new EventLogger(_root, protect: false, date: new DateTime(2026, 11, 30))) log.Log("一");

        var o = new StringWriter();
        Assert.Equal(0, RecordVerifier.RunCommand(["--verify", _root], o));
        Assert.Contains("問題なし", o.ToString());
        Assert.Equal(0, RecordVerifier.RunCommand(["--verify", folder, "--digest", $"{tip.Seq}:{tip.Hash}"], new StringWriter()));

        File.Delete(Path.Combine(folder, "screenshots", "20261130_120020.jpg"));
        o = new StringWriter();
        Assert.Equal(2, RecordVerifier.RunCommand(["--verify", _root], o));
        Assert.Contains("削除された\tscreenshots/20261130_120020.jpg", o.ToString());

        Assert.Equal(1, RecordVerifier.RunCommand(["--verify"], new StringWriter()));
        Assert.Equal(1, RecordVerifier.RunCommand(["--verify", Path.Combine(_root, "ない")], new StringWriter()));
        Assert.Equal(1, RecordVerifier.RunCommand(["--verify", folder, "--digest", "abc"], new StringWriter()));
    }

    [Theory]
    [InlineData("6:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true)]
    [InlineData("6:0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", true)]
    [InlineData("0:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false)]
    [InlineData("6:xyz", false)]
    [InlineData("0123456789abcdef", false)]
    public void verify_鎖の先の字を読む(string text, bool ok)
    {
        Assert.Equal(ok, RecordVerifier.TryParseTip(text, out _));
    }
}
