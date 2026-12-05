using System.Net;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using ZRGAgent;
using MonitorClient = ZRGMonitor.RecordPipeClient;
using MonitorLogWriter = ZRGMonitor.RecordLogWriter;

namespace ZRG.Tests;

/// <summary>Z-09: filecopy.log の形・サービスでの受け取り・events と Exment への形・ZRGMonitor に渡す設定。</summary>
public sealed class FileCopyAgentTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 11, 30, 10, 0, 0, DateTimeKind.Local);
    private readonly string _root = Path.Combine(Path.GetTempPath(), "zrg-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, true);
    }

    // ---- 1 行の形 ----

    [Fact]
    public void Log_RoundTrip_WithEscapes()
    {
        var e = new FileCopyEntry(T0, FileCopyDirection.In, FileCopyLog.StagePasted, "a\tb\\c\nd.txt", @"C:\x\a.txt", 5, T0.AddDays(-1),
            new string('a', 64), null, false, "clipboard@x");
        var line = FileCopyLog.Format(e);
        Assert.DoesNotContain('\n', line);
        Assert.Equal(e, FileCopyLog.Parse(line));
        Assert.Equal(e, FileCopyLog.Parse(line + "\r\n"));
    }

    [Fact]
    public void Log_Folder_AndSkipped_RoundTrip()
    {
        var e = new FileCopyEntry(T0, FileCopyDirection.Out, FileCopyLog.StageClipboard, "dir", @"C:\dir", null, null, null, FileCopyLog.SkipFolder, true);
        Assert.Equal(e, FileCopyLog.Parse(FileCopyLog.Format(e)));
    }

    [Fact]
    public void Log_Drives_RoundTrip()
    {
        var line = FileCopyLog.Format(new DriveRedirectionEntry(T0, [@"\\tsclient\C", @"\\tsclient\D"]));
        var d = Assert.IsType<DriveRedirectionEntry>(FileCopyLog.Parse(line));
        Assert.Equal([@"\\tsclient\C", @"\\tsclient\D"], d.Drives);
        Assert.Empty(Assert.IsType<DriveRedirectionEntry>(FileCopyLog.Parse(FileCopyLog.Format(new DriveRedirectionEntry(T0, []))))!.Drives);
    }

    [Theory]
    [InlineData("")]
    [InlineData("ゴミ")]
    [InlineData("2026-11-30T10:00:00\tFileCopy")]
    [InlineData("きのう\tFileCopy\tdirection=In\tstage=clipboard\tname=a")]
    [InlineData("2026-11-30T10:00:00\tFileCopy\tdirection=Sideways\tstage=clipboard\tname=a")]
    [InlineData("2026-11-30T10:00:00\tFileCopy\tdirection=5\tstage=clipboard\tname=a")]
    [InlineData("2026-11-30T10:00:00\tFileCopy\tdirection=In\tstage=other\tname=a")]
    [InlineData("2026-11-30T10:00:00\tFileCopy\tdirection=In\tstage=clipboard")]
    [InlineData("2026-11-30T10:00:00\tOther\tdirection=In\tstage=clipboard\tname=a")]
    [InlineData("2026-11-30T10:00:00\tDriveRedirection\tx=1")]
    public void Log_Invalid_Null(string line) => Assert.Null(FileCopyLog.Parse(line));

    [Fact]
    public void Log_BadValues_Dropped_LongValuesCut()
    {
        var line = $"2026-11-30T10:00:00\tFileCopy\tdirection=Out\tstage=clipboard\tname={new string('n', 3000)}\tsize=-1\tsha256=xyz";
        var e = Assert.IsType<FileCopyEntry>(FileCopyLog.Parse(line));
        Assert.Equal(FileCopyLog.MaxValueChars, e.Name.Length);
        Assert.Null(e.Size);
        Assert.Null(e.Sha256);
        Assert.Null(FileCopyLog.Parse(line + new string('x', FileCopyLog.MaxLineChars)));
    }

    // ---- ZRGMonitor に渡す設定 ----

    [Fact]
    public void Settings_FromOptions_Defaults()
    {
        var s = FileCopySettings.FromOptions(new ZrgOptions());
        Assert.Equal((200L * 1024 * 1024, 30), (s.HashMaxBytes, s.MatchMinutes));
        Assert.Empty(s.WatchFolders);
    }

    [Fact]
    public void Settings_FromOptions_Values()
    {
        var s = FileCopySettings.FromOptions(new ZrgOptions
        {
            FileCopyHashMaxMB = -5, FileCopyMatchMinutes = 0, FileCopyWatchFolders = @" D:\Work ; ;%USERPROFILE%\Share",
        });
        Assert.Equal((0L, 30), (s.HashMaxBytes, s.MatchMinutes));
        Assert.Equal([@"D:\Work", @"%USERPROFILE%\Share"], s.WatchFolders);
    }

    [Fact]
    public void Settings_EncodeDecode_ToMonitor()
    {
        var arg = new FileCopySettings(1234, [@"D:\作業 フォルダー"], 45).Encode();
        Assert.DoesNotContain(' ', arg);
        Assert.DoesNotContain('"', arg);
        var back = ZRGMonitor.FileCopySettings.Decode(arg);
        Assert.Equal((1234L, 45), (back.HashMaxBytes, back.MatchMinutes));
        Assert.Equal([@"D:\作業 フォルダー"], back.WatchFolders);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("base64 でない")]
    [InlineData("WzFd")] // [1]
    public void Settings_DecodeBroken_Default(string? arg)
    {
        var s = ZRGMonitor.FileCopySettings.Decode(arg);
        Assert.Equal((200L * 1024 * 1024, 30, 0), (s.HashMaxBytes, s.MatchMinutes, s.WatchFolders.Count));
    }

    [Fact]
    public void CommandLine_IncludesFileCopySettings()
    {
        var arg = FileCopySettings.FromOptions(new ZrgOptions()).Encode();
        var cmd = SessionLauncher.MonitorCommandLine(@"C:\ZRG\ZRGMonitor.exe", 3, "ZRG-Record-3", 10, "Tk9USUNF", arg);
        Assert.Equal($"\"C:\\ZRG\\ZRGMonitor.exe\" 3 ZRG-Record-3 10 Tk9USUNF {arg}", cmd);
    }

    // ---- サービスで受ける ----

    private static byte[] Bytes(params string[] lines) => Encoding.UTF8.GetBytes(string.Concat(lines.Select(l => l + "\r\n")));

    private static string CopyLine(string name = "a.txt") =>
        FileCopyLog.Format(new FileCopyEntry(T0, FileCopyDirection.Out, FileCopyLog.StageClipboard, name, @"C:\srv\" + name, 3, null, new string('b', 64)));

    [Fact]
    public void Collector_ParsesOnlyFileCopyLog_CountsInvalid()
    {
        var c = new FileCopyCollector(id => id == 3 ? @"CONTOSO\u" : "");
        c.Accept(3, "clipboard.log", Bytes(CopyLine()));
        c.Accept(3, FileCopyLog.LogName, Bytes(CopyLine(), "ゴミ", FileCopyLog.Format(new DriveRedirectionEntry(T0, [@"\\tsclient\C"]))));
        var (events, dropped, invalid) = c.Drain();
        Assert.Equal((2, 0, 1), (events.Count, dropped, invalid));
        Assert.Equal((3, @"CONTOSO\u"), (events[0].SessionId, events[0].UserName));
        Assert.NotNull(events[0].Copy);
        Assert.NotNull(events[1].Drives);
        Assert.Equal((0, 0, 0), (c.Drain().Events.Count, c.Drain().Dropped, c.Drain().Invalid));
    }

    [Fact]
    public void Collector_Capacity_DropsAndCounts_DrainMax()
    {
        var c = new FileCopyCollector(_ => "", capacity: 3);
        c.Accept(1, FileCopyLog.LogName, Bytes(CopyLine("1"), CopyLine("2"), CopyLine("3"), CopyLine("4"), CopyLine("5")));
        var first = c.Drain(max: 2);
        Assert.Equal((2, 2), (first.Events.Count, first.Dropped));
        Assert.Single(c.Drain().Events);
    }

    [Fact]
    public void EventLine_FileCopy_And_Drives()
    {
        var copy = new FileCopyEvent(3, @"CONTOSO\u", new FileCopyEntry(T0, FileCopyDirection.In, FileCopyLog.StagePasted, "a\tb.txt", @"C:\x\a.txt", 3,
            null, new string('c', 64)), null);
        Assert.Equal($"FileCopy\tdirection=In\tstage=pasted\tSession=3\tuser=CONTOSO\\\\u\tname=a\\tb.txt\tpath=C:\\\\x\\\\a.txt\tsize=3\tsha256={new string('c', 64)}",
            copy.EventLine);
        var none = new FileCopyEvent(3, "u", null, new DriveRedirectionEntry(T0, []));
        Assert.Equal("DriveRedirection\tSession=3\tuser=u\tdrives=なし", none.EventLine);
        var two = new FileCopyEvent(3, "u", null, new DriveRedirectionEntry(T0, [@"\\tsclient\C", @"\\tsclient\D"]));
        Assert.EndsWith(@"drives=\\\\tsclient\\C,\\\\tsclient\\D", two.EventLine);
    }

    private sealed class SameSession(int id) : IPipeClientSessionReader
    {
        public bool TryGetClientSessionId(SafePipeHandle pipe, out int sessionId)
        {
            sessionId = id;
            return true;
        }
    }

    [Fact]
    public void Pipe_FileCopyLog_StoredAndPassedToCollector()
    {
        Assert.True(RecordProtocol.IsAllowedName(RecordKind.Append, FileCopyLog.LogName));
        var collector = new FileCopyCollector(_ => "u");
        using var sessions = new RecordSessions(_root, new SameSession(4), _ => { }, protect: false, onAppend: collector.Accept);
        var pipe = sessions.Open(4, WindowsIdentity.GetCurrent().User!, "ZRG-Record-test-" + Guid.NewGuid().ToString("N"));
        List<FileCopyEvent> got = [];
        // 受け手が読み終わるまで、送り手はつないだまま（ZRGMonitor と同じ。すぐ閉じると、受け手がつなぐ前に切れることがある）
        using (var client = new MonitorClient(pipe))
        {
            Assert.True(client.TryConnect(out _));
            using var writer = new MonitorLogWriter(client, "filecopy.log");
            writer.WriteLine(ZRGMonitor.FileCopyLog.Format(new ZRGMonitor.FileCopyEntry(T0, ZRGMonitor.FileCopyDirection.In,
                "clipboard", "v.txt", null, 1, null, null, "virtual", false, "rdpclip")));
            var until = DateTime.UtcNow.AddSeconds(10);
            while (got.Count == 0 && DateTime.UtcNow < until)
            {
                got.AddRange(collector.Drain().Events);
                Thread.Sleep(20);
            }
        }
        var e = Assert.Single(got);
        Assert.Equal((4, FileCopyDirection.In, "v.txt", "rdpclip"), (e.SessionId, e.Copy!.Direction, e.Copy.Name, e.Copy.Source));
        var folder = sessions.FolderOf(4)!;
        sessions.Close(4);
        Assert.Contains("v.txt", File.ReadAllText(Path.Combine(folder, "filecopy.log")));
        Assert.Contains("filecopy.log", File.ReadAllText(Path.Combine(folder, RecordManifest.FileName))); // manifest に載る
    }

    // ---- Exment ----

    private sealed class CaptureHandler(HttpStatusCode status = HttpStatusCode.OK) : HttpMessageHandler
    {
        public List<(HttpRequestMessage Request, string Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add((request, request.Content == null ? "" : await request.Content.ReadAsStringAsync(ct)));
            return new HttpResponseMessage(status);
        }
    }

    private sealed class FakeHttpFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static List<FileCopyEvent> Samples() =>
    [
        new(3, @"CONTOSO\u", new FileCopyEntry(T0, FileCopyDirection.Out, FileCopyLog.StageClipboard, "big.iso", @"C:\srv\big.iso", 300L * 1024 * 1024,
            T0.AddDays(-1), null, FileCopyLog.SkipTooLarge), null),
        new(3, @"CONTOSO\u", new FileCopyEntry(T0, FileCopyDirection.In, FileCopyLog.StagePasted, "a.txt", @"C:\x\a.txt", 3, null, new string('d', 64),
            Source: "clipboard@x"), null),
        new(3, @"CONTOSO\u", null, new DriveRedirectionEntry(T0, [@"\\tsclient\C"])),
    ];

    [Fact]
    public void Payload_FileCopyAndDrives()
    {
        var json = JsonSerializer.Serialize(FileCopySender.BuildPayload(Samples(), "PC1"), ExmentJson.Options);
        var items = JsonDocument.Parse(json).RootElement.EnumerateArray().ToList();
        Assert.Equal(3, items.Count);

        var big = items[0];
        Assert.Equal("FileCopy", big.GetProperty("event_type").GetString());
        Assert.Equal("Out", big.GetProperty("direction").GetString());
        Assert.Equal("clipboard", big.GetProperty("stage").GetString());
        Assert.Equal(300L * 1024 * 1024, big.GetProperty("size").GetInt64());
        Assert.Equal("too_large", big.GetProperty("hash_skipped").GetString());
        Assert.False(big.TryGetProperty("sha256", out _));
        Assert.Equal(@"CONTOSO\u", big.GetProperty("user_name").GetString());
        Assert.Equal(3, big.GetProperty("session_id").GetInt32());
        Assert.Equal("PC1", big.GetProperty("machine_name").GetString());
        Assert.StartsWith("2026-11-30T10:00:00", big.GetProperty("timestamp").GetString());

        var pasted = items[1];
        Assert.Equal(("In", "pasted", new string('d', 64)),
            (pasted.GetProperty("direction").GetString(), pasted.GetProperty("stage").GetString(), pasted.GetProperty("sha256").GetString()));
        Assert.False(pasted.TryGetProperty("hash_skipped", out _));

        var drives = items[2];
        Assert.Equal("DriveRedirection", drives.GetProperty("event_type").GetString());
        Assert.Equal(1, drives.GetProperty("drive_count").GetInt32());
        Assert.Equal(@"\\tsclient\C", drives.GetProperty("drives")[0].GetString());
    }

    [Fact]
    public async Task Sender_PostsToEvents_WithTheToken()
    {
        var handler = new CaptureHandler();
        await new FileCopySender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://exment.example/api", ExmentApiToken = "tok" },
            NullLogger.Instance).SendAsync(Samples());
        var (req, body) = Assert.Single(handler.Requests);
        Assert.Equal("https://exment.example/api/zrg/events", req.RequestUri!.ToString());
        Assert.Equal(("Bearer", "tok"), (req.Headers.Authorization!.Scheme, req.Headers.Authorization.Parameter));
        Assert.Contains("\"event_type\":\"DriveRedirection\"", body);
    }

    [Fact]
    public async Task Sender_WithoutExment_OrEmpty_OrFailure()
    {
        var handler = new CaptureHandler(HttpStatusCode.InternalServerError);
        await new FileCopySender(new FakeHttpFactory(handler), new ZrgOptions(), NullLogger.Instance).SendAsync(Samples());
        await new FileCopySender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance).SendAsync([]);
        Assert.Empty(handler.Requests);
        await new FileCopySender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance).SendAsync(Samples());
        Assert.Single(handler.Requests);
    }
}
