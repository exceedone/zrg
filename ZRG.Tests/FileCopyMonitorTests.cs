using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ZRGMonitor;

namespace ZRG.Tests;

/// <summary>Z-09: ファイルのコピーの記録（ZRGMonitor の側。クリップボード・ファイル システム・時刻は差しかえる）。</summary>
public class FileCopyMonitorTests
{
    private static readonly DateTime T0 = new(2026, 11, 30, 10, 0, 0, DateTimeKind.Local);

    private sealed class FakeClock(DateTime start) : IClock
    {
        public DateTime Now { get; set; } = start;
    }

    private sealed class FakeFileSystem : IFileSystem
    {
        public Dictionary<string, (byte[] Data, DateTime Modified, bool Folder)> Files { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Locked { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int Opened { get; private set; }
        /// <summary>Stat のたびに呼ぶ（貼っている途中で大きくなるのをまねる）。</summary>
        public Action<string>? OnStat { get; set; }

        public void Add(string path, string text, bool folder = false) => Files[path] = (Encoding.UTF8.GetBytes(text), T0.AddDays(-1), folder);

        public FileMeta? Stat(string path)
        {
            OnStat?.Invoke(path);
            return Files.TryGetValue(path, out var f) ? new FileMeta(f.Data.Length, f.Modified, f.Folder) : null;
        }

        public Stream OpenRead(string path)
        {
            Opened++;
            if (Locked.Contains(path)) throw new IOException("ロック中");
            return new MemoryStream(Files[path].Data, writable: false);
        }
    }

    /// <summary>1 行ずつためる（RecordLogWriter の代わり）。</summary>
    private sealed class Lines : TextWriter
    {
        public List<string> All { get; } = [];
        public override Encoding Encoding => Encoding.UTF8;
        public override void WriteLine(string? value)
        {
            lock (All) All.Add(value ?? "");
        }
    }

    private static string Sha(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private static FileCopyEntry Entry(string line) => Assert.IsType<FileCopyEntry>(FileCopyLog.Parse(line));

    private static (FileCopyRecorder Recorder, Lines Log, FakeFileSystem Fs, FakeClock Clock) NewRecorder(long hashMax = 200L * 1024 * 1024, int minutes = 30)
    {
        var log = new Lines();
        var fs = new FakeFileSystem();
        var clock = new FakeClock(T0);
        var r = new FileCopyRecorder(log, new FileCopySettings(hashMax, [], minutes), fs, clock, work => work(), d => clock.Now += d);
        return (r, log, fs, clock);
    }

    // ---- FileGroupDescriptorW をバイト列から読む ----

    [Fact]
    public void Descriptor_HandBuiltBytes_ReadsNameSizeTime()
    {
        // Build を使わず、FILEDESCRIPTORW の決まった位置に書く（位置のまちがいを見つけるため）
        var buf = new byte[4 + 592];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, 1);
        var d = buf.AsSpan(4);
        BinaryPrimitives.WriteUInt32LittleEndian(d, 0x80000000 | 0x40 | 0x20 | 0x04); // FD_UNICODE | FD_FILESIZE | FD_WRITESTIME | FD_ATTRIBUTES
        BinaryPrimitives.WriteUInt32LittleEndian(d[36..], 0x20); // FILE_ATTRIBUTE_ARCHIVE
        var modified = new DateTime(2026, 11, 29, 9, 30, 0, DateTimeKind.Utc);
        BinaryPrimitives.WriteInt64LittleEndian(d[56..], modified.ToFileTimeUtc());
        BinaryPrimitives.WriteUInt32LittleEndian(d[64..], 1); // nFileSizeHigh
        BinaryPrimitives.WriteUInt32LittleEndian(d[68..], 5); // nFileSizeLow
        Encoding.Unicode.GetBytes("見積書.xlsx").CopyTo(d[72..]);

        var f = Assert.Single(FileGroupDescriptor.Parse(buf));
        Assert.Equal("見積書.xlsx", f.Name);
        Assert.Equal((1L << 32) + 5, f.Size);
        Assert.Equal(modified.ToLocalTime(), f.Modified);
        Assert.False(f.IsFolder);
    }

    [Fact]
    public void Descriptor_RoundTrip_FoldersAndRelativeNames()
    {
        var files = new List<VirtualFile>
        {
            new("資料", null, null, true),
            new(@"資料\a.txt", 3, T0, false),
            new("b.bin", 0, null, false),
        };
        var parsed = FileGroupDescriptor.Parse(FileGroupDescriptor.Build(files));
        Assert.Equal(files, parsed);
    }

    [Fact]
    public void Descriptor_NoFlags_SizeAndTimeUnknown()
    {
        var buf = FileGroupDescriptor.Build([new VirtualFile("x.txt", 10, T0, false)]);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4), 0); // 旗なし
        var f = Assert.Single(FileGroupDescriptor.Parse(buf));
        Assert.Equal(("x.txt", (long?)null, (DateTime?)null, false), (f.Name, f.Size, f.Modified, f.IsFolder));
    }

    [Fact]
    public void Descriptor_Truncated_ReadsWhatFits()
    {
        var buf = FileGroupDescriptor.Build([new VirtualFile("a", 1, null, false), new VirtualFile("b", 2, null, false)]);
        Assert.Single(FileGroupDescriptor.Parse(buf.AsSpan(0, buf.Length - 1)));
        Assert.Empty(FileGroupDescriptor.Parse(new byte[] { 1, 0 }));
        Assert.Empty(FileGroupDescriptor.Parse([]));
        // 数が大きすぎても、ある分だけ
        BinaryPrimitives.WriteUInt32LittleEndian(buf, uint.MaxValue);
        Assert.Equal(2, FileGroupDescriptor.Parse(buf).Count);
    }

    [Fact]
    public void Descriptor_EmptyName_Skipped()
    {
        var buf = FileGroupDescriptor.Build([new VirtualFile("a", 1, null, false), new VirtualFile("b", 2, null, false)]);
        buf.AsSpan(4 + 72, 520).Clear();
        Assert.Equal("b", Assert.Single(FileGroupDescriptor.Parse(buf)).Name);
    }

    // ---- 大きさ・日時・SHA-256 ----

    [Fact]
    public void Fingerprint_HashesFile()
    {
        var fs = new FakeFileSystem();
        fs.Add(@"C:\d\a.txt", "abc");
        var r = FileFingerprint.Describe(fs, @"C:\d\a.txt", 3);
        Assert.Equal((3L, Sha("abc"), (string?)null), (r.Size!.Value, r.Sha256, r.Skipped));
        Assert.Equal(T0.AddDays(-1), r.Modified);
    }

    [Theory]
    [InlineData(2, FileCopyLog.SkipTooLarge)]
    [InlineData(0, FileCopyLog.SkipDisabled)]
    [InlineData(-1, FileCopyLog.SkipDisabled)]
    public void Fingerprint_LimitOrDisabled_SkipsWithoutReading(long max, string reason)
    {
        var fs = new FakeFileSystem();
        fs.Add(@"C:\d\a.txt", "abc");
        var r = FileFingerprint.Describe(fs, @"C:\d\a.txt", max);
        Assert.Equal((3L, (string?)null, reason), (r.Size!.Value, r.Sha256, r.Skipped));
        Assert.Equal(0, fs.Opened);
    }

    [Fact]
    public void Fingerprint_FolderMissingLocked()
    {
        var fs = new FakeFileSystem();
        fs.Add(@"C:\d", "", folder: true);
        fs.Add(@"C:\d\locked.txt", "x");
        fs.Locked.Add(@"C:\d\locked.txt");
        Assert.Equal((FileCopyLog.SkipFolder, true), (FileFingerprint.Describe(fs, @"C:\d", 100).Skipped, FileFingerprint.Describe(fs, @"C:\d", 100).IsFolder));
        Assert.Equal(FileCopyLog.SkipUnreadable, FileFingerprint.Describe(fs, @"C:\d\none.txt", 100).Skipped);
        var locked = FileFingerprint.Describe(fs, @"C:\d\locked.txt", 100);
        Assert.Equal((1L, FileCopyLog.SkipUnreadable), (locked.Size!.Value, locked.Skipped));
    }

    // ---- 持ちこみの照らし合わせ ----

    [Fact]
    public void Matcher_MatchesWithinWindow_ThenExpires()
    {
        var m = new PasteMatcher(TimeSpan.FromMinutes(30));
        m.Remember([new VirtualFile("report.docx", 10, null, false)], T0);
        Assert.True(m.TryMatch(@"C:\Users\u\Desktop\report.docx", T0.AddMinutes(29), out var p));
        Assert.Equal(("report.docx", (long?)10, T0), (p.Name, p.Size, p.CopiedAt));
        // 合ったあとも覚えている（ほかのフォルダーにも貼れる）
        Assert.True(m.TryMatch(@"C:\Users\u\Documents\REPORT.DOCX", T0.AddMinutes(30), out _));
        Assert.False(m.TryMatch(@"C:\Users\u\Desktop\report.docx", T0.AddMinutes(31), out _));
        Assert.False(m.HasPending(T0.AddMinutes(31)));
    }

    [Theory]
    [InlineData(@"C:\x\report (2).docx")]
    [InlineData(@"C:\x\report - コピー.docx")]
    [InlineData(@"C:\x\report - コピー (3).docx")]
    [InlineData(@"C:\x\report - Copy.docx")]
    public void Matcher_ConflictRenamed_Matches(string created)
    {
        var m = new PasteMatcher(TimeSpan.FromMinutes(30));
        m.Remember([new VirtualFile("report.docx", 10, null, false)], T0);
        Assert.True(m.TryMatch(created, T0.AddMinutes(1), out _));
    }

    [Fact]
    public void Matcher_OtherNames_FoldersAndSubfolderFiles()
    {
        var m = new PasteMatcher(TimeSpan.FromMinutes(30));
        Assert.False(m.HasPending(T0));
        m.Remember([new VirtualFile("資料", null, null, true), new VirtualFile(@"資料\a.txt", 1, null, false)], T0);
        Assert.True(m.HasPending(T0));
        Assert.False(m.TryMatch(@"C:\x\資料", T0, out _)); // フォルダーは覚えない
        Assert.True(m.TryMatch(@"C:\x\資料\a.txt", T0, out var p));
        Assert.Equal(@"資料\a.txt", p.Name);
        Assert.False(m.TryMatch(@"C:\x\b.txt", T0, out _));
        Assert.False(m.TryMatch(@"C:\x\a.txt.tmp", T0, out _));
    }

    [Fact]
    public void Matcher_SameNameAgain_UsesNewest()
    {
        var m = new PasteMatcher(TimeSpan.FromMinutes(30));
        m.Remember([new VirtualFile("a.txt", 1, null, false)], T0);
        m.Remember([new VirtualFile("a.txt", 2, null, false)], T0.AddMinutes(20));
        Assert.True(m.TryMatch(@"C:\x\a.txt", T0.AddMinutes(40), out var p));
        Assert.Equal(2, p.Size);
    }

    [Theory]
    [InlineData("a.txt", "a.txt")]
    [InlineData("a (2).txt", "a.txt")]
    [InlineData("a - コピー.txt", "a.txt")]
    [InlineData("a - Copy (12).txt", "a.txt")]
    [InlineData("(2).txt", "(2).txt")]
    [InlineData("noext (2)", "noext")]
    public void Matcher_Normalize(string leaf, string expected) => Assert.Equal(expected, PasteMatcher.Normalize(leaf));

    // ---- 見るフォルダー ----

    [Fact]
    public void Folders_DefaultsPlusExtra_DedupNestedMissing()
    {
        var exists = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Users\u\Desktop", @"C:\Users\u\Documents", @"C:\Users\u\Downloads", @"C:\Users\u\Documents\Sub", @"D:\Work",
        };
        var list = PasteFolders.Resolve(
            [@"C:\Users\u\Desktop", @"C:\Users\u\Documents\", @"C:\Users\u\Downloads", null, ""],
            [@"%P%\Documents\Sub", @"d:\work", @"D:\Work\", @"E:\None"],
            exists.Contains, s => s.Replace("%P%", @"C:\Users\u"));
        Assert.Equal([@"C:\Users\u\Desktop", @"C:\Users\u\Documents", @"C:\Users\u\Downloads", @"d:\work"], list);
    }

    // ---- クリップボードのファイルを書く ----

    [Fact]
    public void DropFiles_Out_WithSizeTimeHash()
    {
        var (r, log, fs, _) = NewRecorder(hashMax: 3);
        fs.Add(@"C:\srv\a.txt", "abc");
        fs.Add(@"C:\srv\big.bin", "abcd");
        fs.Add(@"C:\srv\dir", "", folder: true);
        r.OnDropFiles([@"C:\srv\a.txt", @"C:\srv\big.bin", @"C:\srv\dir"]);

        Assert.Equal(3, log.All.Count);
        var a = Entry(log.All[0]);
        Assert.Equal((FileCopyDirection.Out, FileCopyLog.StageClipboard, "a.txt", @"C:\srv\a.txt", (long?)3, Sha("abc")),
            (a.Direction, a.Stage, a.Name, a.Path, a.Size, a.Sha256));
        Assert.Equal(T0, a.Time);
        Assert.Equal(T0.AddDays(-1), a.Modified);
        var big = Entry(log.All[1]);
        Assert.Equal((4L, (string?)null, FileCopyLog.SkipTooLarge), (big.Size!.Value, big.Sha256, big.HashSkipped));
        var dir = Entry(log.All[2]);
        Assert.True(dir.IsFolder);
        Assert.Equal(FileCopyLog.SkipFolder, dir.HashSkipped);
    }

    [Fact]
    public void DropFiles_TooMany_RecordsCountOnly()
    {
        var (r, log, fs, _) = NewRecorder();
        var paths = Enumerable.Range(0, FileCopyLog.MaxFilesPerCopy + 5).Select(i => $@"C:\srv\{i}.txt").ToList();
        foreach (var p in paths) fs.Add(p, "x");
        r.OnDropFiles(paths);
        Assert.Equal(FileCopyLog.MaxFilesPerCopy + 1, log.All.Count);
        var last = Entry(log.All[^1]);
        Assert.Equal(FileCopyLog.SkipTooMany, last.HashSkipped);
        Assert.Contains("5", last.Name);
    }

    [Fact]
    public void VirtualFiles_FromRdpClip_In_RememberedThenPasted()
    {
        var (r, log, fs, clock) = NewRecorder();
        r.OnVirtualFiles([new VirtualFile("見積書.xlsx", 3, T0.AddDays(-2), false)], "rdpclip");
        var copied = Entry(Assert.Single(log.All));
        Assert.Equal((FileCopyDirection.In, FileCopyLog.StageClipboard, "見積書.xlsx", (long?)3, FileCopyLog.SkipVirtual, "rdpclip"),
            (copied.Direction, copied.Stage, copied.Name, copied.Size, copied.HashSkipped, copied.Source));

        clock.Now = T0.AddMinutes(5);
        fs.Add(@"C:\Users\u\Desktop\見積書.xlsx", "abc");
        r.OnFileCreated(@"C:\Users\u\Desktop\見積書.xlsx");
        r.OnFileCreated(@"C:\Users\u\Desktop\見積書.xlsx"); // 同じものは 1 回だけ
        r.OnFileCreated(@"C:\Users\u\Desktop\ほか.txt");
        Assert.Equal(2, log.All.Count);
        var pasted = Entry(log.All[1]);
        Assert.Equal((FileCopyDirection.In, FileCopyLog.StagePasted, "見積書.xlsx", @"C:\Users\u\Desktop\見積書.xlsx", (long?)3, Sha("abc")),
            (pasted.Direction, pasted.Stage, pasted.Name, pasted.Path, pasted.Size, pasted.Sha256));
        Assert.StartsWith("clipboard@2026-11-30T10:00:00", pasted.Source);
    }

    [Fact]
    public void VirtualFiles_FromOtherProcess_Out_NotRemembered()
    {
        var (r, log, fs, _) = NewRecorder();
        r.OnVirtualFiles([new VirtualFile("in-zip.txt", 3, null, false)], "explorer");
        var e = Entry(Assert.Single(log.All));
        Assert.Equal((FileCopyDirection.Out, "explorer"), (e.Direction, e.Source));
        fs.Add(@"C:\x\in-zip.txt", "abc");
        r.OnFileCreated(@"C:\x\in-zip.txt");
        Assert.Single(log.All);
        Assert.False(r.Matcher.HasPending(T0));
    }

    [Theory]
    [InlineData(null, "In")]
    [InlineData("rdpclip", "In")]
    [InlineData("RDPCLIP", "In")]
    [InlineData("explorer", "Out")]
    public void DirectionOf_Owner(string? owner, string expected) => Assert.Equal(expected, FileCopyRecorder.DirectionOf(owner).ToString());

    [Fact]
    public void Pasted_AfterWindow_NotRecorded()
    {
        var (r, log, fs, clock) = NewRecorder(minutes: 30);
        r.OnVirtualFiles([new VirtualFile("a.txt", 1, null, false)], "rdpclip");
        clock.Now = T0.AddMinutes(31);
        fs.Add(@"C:\x\a.txt", "a");
        r.OnFileCreated(@"C:\x\a.txt");
        Assert.Single(log.All);
    }

    [Fact]
    public void Pasted_WaitsUntilExpectedSize()
    {
        var (r, log, fs, clock) = NewRecorder();
        r.OnVirtualFiles([new VirtualFile("a.txt", 6, null, false)], "rdpclip");
        var path = @"C:\x\a.txt";
        fs.Add(path, "a");
        var stats = 0;
        // 3 回目の Stat で書き終わる
        fs.OnStat = p => { if (p == path && ++stats == 3) fs.Add(path, "abcdef"); };
        r.OnFileCreated(path);
        var pasted = Entry(log.All[^1]);
        Assert.Equal(((long?)6, Sha("abcdef")), (pasted.Size, pasted.Sha256));
        Assert.True(stats >= 3);
    }

    [Fact]
    public void WaitForComplete_UnknownSize_StableTwice_Or_Gone_Or_Timeout()
    {
        var (r, _, fs, clock) = NewRecorder();
        fs.Add(@"C:\x\a", "abc");
        Assert.Equal(3, r.WaitForComplete(@"C:\x\a", null)!.Size);
        Assert.Null(r.WaitForComplete(@"C:\x\none", 10));

        // 大きさが合わないまま: 上限の時間で、そのときのものを返す
        var start = clock.Now;
        Assert.Equal(3, r.WaitForComplete(@"C:\x\a", 100)!.Size);
        Assert.True(clock.Now - start >= FileCopyRecorder.SettleTimeout);
    }

    [Fact]
    public void Pasted_FileGoneBeforeComplete_RecordedAsUnreadable()
    {
        var (r, log, _, _) = NewRecorder();
        r.OnVirtualFiles([new VirtualFile("a.txt", 6, null, false)], "rdpclip");
        r.OnFileCreated(@"C:\x\a.txt"); // できたと知らせが来たが、もうない
        var e = Entry(log.All[^1]);
        Assert.Equal((FileCopyLog.StagePasted, FileCopyLog.SkipUnreadable), (e.Stage, e.HashSkipped));
    }

    // ---- clipboard.log とのつなぎ ----

    [Fact]
    public void ClipboardRecorder_WritesClipboardLog_AndPassesFiles()
    {
        var (fc, fileLog, fs, clock) = NewRecorder();
        var clip = new Lines();
        var rec = new ClipboardRecorder(clip, fc, clock);
        fs.Add(@"C:\srv\a.txt", "abc");

        rec.OnChanged(new ClipboardSnapshot("a\tb\nc", null, null, "notepad"));
        rec.OnChanged(new ClipboardSnapshot(null, [@"C:\srv\a.txt"], null, "explorer"));
        rec.OnChanged(new ClipboardSnapshot(null, null, FileGroupDescriptor.Build([new VirtualFile("v.txt", 1, null, false)]), "rdpclip"));
        rec.OnChanged(new ClipboardSnapshot(null, null, [1, 2], "rdpclip")); // 読めない形は何も書かない

        Assert.Equal(["10:00:00.000\tTEXT\ta\\tb\\nc", "10:00:00.000\tFILES\tC:\\srv\\a.txt", "10:00:00.000\tVFILES\tv.txt"], clip.All);
        Assert.Equal([FileCopyDirection.Out, FileCopyDirection.In], fileLog.All.Select(l => Entry(l).Direction));
    }

    [Fact]
    public void ClipboardRecorder_WithoutFileCopy_OnlyClipboardLog()
    {
        var clip = new Lines();
        new ClipboardRecorder(clip, null, new FakeClock(T0)).OnChanged(new ClipboardSnapshot(null, [@"C:\a"], null, null));
        Assert.Single(clip.All);
    }

    // ---- リダイレクトのドライブ ----

    private sealed class FakeDrives : IRedirectedDriveSource
    {
        public IReadOnlyList<string>? Current { get; set; } = [];
        public IReadOnlyList<string>? List() => Current;
    }

    [Fact]
    public void Drives_FirstAlways_ThenOnlyChanges()
    {
        var src = new FakeDrives();
        var log = new Lines();
        var rec = new RedirectedDriveRecorder(src, new FakeClock(T0), log);
        Assert.True(rec.Check()); // はじめは、なくても書く
        Assert.False(rec.Check());
        src.Current = [@"\\tsclient\D", @"\\tsclient\C"];
        Assert.True(rec.Check());
        src.Current = [@"\\TSCLIENT\c", @"\\tsclient\d"];
        Assert.False(rec.Check()); // 大文字小文字・順は問わない
        src.Current = null;
        Assert.False(rec.Check()); // 読めないときは書かない

        Assert.Equal(2, log.All.Count);
        Assert.Empty(Assert.IsType<DriveRedirectionEntry>(FileCopyLog.Parse(log.All[0])).Drives);
        Assert.Equal([@"\\tsclient\C", @"\\tsclient\D"], Assert.IsType<DriveRedirectionEntry>(FileCopyLog.Parse(log.All[1])).Drives);
    }
}
