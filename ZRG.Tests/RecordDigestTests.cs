using System.Net;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using ZRGAgent;
using MonitorClient = ZRGMonitor.RecordPipeClient;

namespace ZRG.Tests;

/// <summary>鎖の先を外に置く（Exment の /zrg/events に RecordDigest）と、保存期間で消したときの記録（Z-10 の 2 段目の 4・5）。</summary>
public sealed class RecordDigestTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "zrg-test-" + Guid.NewGuid().ToString("N"));
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, true);
    }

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

    private sealed class SameSession(int id) : IPipeClientSessionReader
    {
        public bool TryGetClientSessionId(SafePipeHandle pipe, out int sessionId)
        {
            sessionId = id;
            return true;
        }
    }

    // ---- 送り先の形 ----

    [Fact]
    public async Task 送り先_events_にRecordDigestを送る()
    {
        var handler = new CaptureHandler();
        var sender = new RecordDigestSender(new FakeHttpFactory(handler),
            new ZrgOptions { ExmentApiUrl = "https://exment.example/api", ExmentApiToken = "dummy-token-0000" }, NullLogger.Instance);
        var time = new DateTime(2026, 11, 30, 13, 0, 0);
        await sender.SendAsync([
            new RecordDigest(time, "session_3_20261130_120000", 3, 42, Hash, RecordDigest.Hourly),
            new RecordDigest(time, "session_4_20261130_120500", 4, 7, Hash, RecordDigest.SessionEnd),
        ]);

        var (req, body) = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, req.Method);
        Assert.Equal("https://exment.example/api/zrg/events", req.RequestUri!.ToString());
        Assert.Equal("Bearer", req.Headers.Authorization!.Scheme);
        Assert.Equal("dummy-token-0000", req.Headers.Authorization.Parameter);

        using var doc = JsonDocument.Parse(body);
        Assert.Equal(2, doc.RootElement.GetArrayLength());
        var e = doc.RootElement[0];
        Assert.Equal(["timestamp", "event_type", "session_id", "folder", "seq", "hash", "reason", "machine_name"],
            e.EnumerateObject().Select(p => p.Name));
        Assert.Equal("RecordDigest", e.GetProperty("event_type").GetString());
        Assert.Equal(3, e.GetProperty("session_id").GetInt32());
        Assert.Equal("session_3_20261130_120000", e.GetProperty("folder").GetString());
        Assert.Equal(42, e.GetProperty("seq").GetInt64());
        Assert.Equal(Hash, e.GetProperty("hash").GetString());
        Assert.Equal("hourly", e.GetProperty("reason").GetString());
        Assert.Equal(Environment.MachineName, e.GetProperty("machine_name").GetString());
        Assert.Equal(time, DateTime.Parse(e.GetProperty("timestamp").GetString()!));
        Assert.Equal("session_end", doc.RootElement[1].GetProperty("reason").GetString());
    }

    [Fact]
    public async Task 送り先_Exmentを使わないときと0件のときは送らない()
    {
        var handler = new CaptureHandler();
        var d = new RecordDigest(DateTime.Now, "session_3_x", 3, 1, Hash, RecordDigest.Hourly);
        await new RecordDigestSender(new FakeHttpFactory(handler), new ZrgOptions(), NullLogger.Instance).SendAsync([d]);
        await new RecordDigestSender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance).SendAsync([]);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task 送り先_失敗しても例外を出さない()
    {
        var handler = new CaptureHandler(HttpStatusCode.InternalServerError);
        var sender = new RecordDigestSender(new FakeHttpFactory(handler), new ZrgOptions { ExmentApiUrl = "https://x" }, NullLogger.Instance);
        await sender.SendAsync([new RecordDigest(DateTime.Now, "session_3_x", 3, 1, Hash, RecordDigest.Hourly)]);
        Assert.Single(handler.Requests);
    }

    // ---- 何を送るか ----

    [Theory]
    [InlineData("session_3_20261130_120000", 3)]
    [InlineData("session_12_20261130_120000_2", 12)]
    [InlineData("session_x_1", 0)]
    [InlineData("other", 0)]
    public void セッション番号をフォルダーの名前から読む(string folder, int id)
    {
        Assert.Equal(id, RecordDigest.SessionIdOf(folder));
    }

    [Fact]
    public void 一時間ごとは変わったものだけ_終わりは必ず()
    {
        var t = new RecordDigestTracker();
        var now = DateTime.Now;
        var a = @"C:\ZRG\logs\session_3_a";
        var b = @"C:\ZRG\logs\session_4_b";

        Assert.Equal(2, t.TakeChanged([(a, new ManifestTip(1, Hash)), (b, new ManifestTip(5, Hash)), (@"C:\ZRG\logs\session_5_c", null)], RecordDigest.Hourly, now).Count);
        var second = t.TakeChanged([(a, new ManifestTip(2, Hash)), (b, new ManifestTip(5, Hash))], RecordDigest.Hourly, now);
        Assert.Equal(("session_3_a", 2L), (Assert.Single(second).Folder, second[0].Seq));

        var final = t.TakeFinal(b, new ManifestTip(5, Hash), RecordDigest.SessionEnd, now)!;
        Assert.Equal((4, 5L, "session_end"), (final.SessionId, final.Seq, final.Reason));
        Assert.Null(t.TakeFinal(b, null, RecordDigest.SessionEnd, now));
    }

    [Fact]
    public void eventsの行はverifyのdigestにそのまま渡せる()
    {
        var d = new RecordDigest(DateTime.Now, "session_3_a", 3, 42, Hash, RecordDigest.Hourly);
        Assert.Equal($"RecordDigest\treason=hourly\tfolder=session_3_a\tdigest=42:{Hash}", d.EventLine);
        Assert.True(RecordVerifier.TryParseTip(d.EventLine.Split("digest=")[1], out var tip));
        Assert.Equal(new ManifestTip(42, Hash), tip);
    }

    // ---- 受け口から鎖の先を取る ----

    [Fact]
    public void 受け口_区切りを書いてから鎖の先を取り_閉じると最後の鎖の先を返す()
    {
        using var sessions = new RecordSessions(_root, new SameSession(8), _ => { }, protect: false);
        var pipe = sessions.Open(8, WindowsIdentity.GetCurrent().User!, "ZRG-Record-test-" + Guid.NewGuid().ToString("N"));
        var folder = sessions.FolderOf(8)!;
        using (var client = new MonitorClient(pipe))
        {
            Assert.True(client.TryConnect(out _));
            client.Append("keyboard.log", "a\r\n");
            var until = DateTime.UtcNow.AddSeconds(10);
            while (!File.Exists(Path.Combine(folder, "keyboard.log")) && DateTime.UtcNow < until) Thread.Sleep(20);
        }

        var snap = Assert.Single(sessions.Snapshot(checkpoint: true));
        Assert.Equal(1, snap.Tip!.Seq); // ログが manifest に載った

        var closed = sessions.Close(8)!.Value;
        Assert.Equal(folder, closed.FolderPath);
        Assert.Equal(RecordManifest.ReadTip(folder), closed.Tip);
        Assert.Empty(RecordVerifier.VerifyFolder(folder, closed.Tip));
        Assert.Null(sessions.Close(8));
    }

    // ---- 保存期間で消したとき ----

    [Fact]
    public void 保存期間で消したとき_鎖の先をeventsとRecordDigestに残す()
    {
        var store = RecordStore.Create(_root, 3, new DateTime(2026, 1, 1, 9, 0, 0), protect: false, checkpointInterval: TimeSpan.Zero);
        using (store)
        {
            store.WriteFile("screenshots/20260101_090000.jpg", [1, 2, 3]);
            store.AppendLog("keyboard.log", "a\r\n"u8);
        }
        var before = RecordManifest.ReadTip(store.FolderPath)!;
        var noManifest = Directory.CreateDirectory(Path.Combine(_root, "session_2_20251201_000000")).FullName; // 2 段目より前の記録

        var now = new DateTime(2026, 11, 30, 12, 0, 0);
        var plan = new List<RecordFolder> { new(noManifest, now.AddDays(-365), 0), new(store.FolderPath, now.AddDays(-300), 10) };
        var tracker = new RecordDigestTracker();
        var digests = new List<RecordDigest>();
        var deletedWithoutTip = new List<string>();
        var (deleted, _, failed) = RecordRetention.Apply(_root, plan, (f, tip) =>
        {
            var d = tracker.TakeFinal(f.Path, tip, RecordDigest.RetentionDeleted, now);
            if (d != null) digests.Add(d); else deletedWithoutTip.Add(Path.GetFileName(f.Path));
        });

        Assert.Equal(2, deleted);
        Assert.Empty(failed);
        Assert.False(Directory.Exists(store.FolderPath));
        Assert.Equal(["session_2_20251201_000000"], deletedWithoutTip);
        var digest = Assert.Single(digests);
        Assert.Equal((store.FolderName, 3, before.Seq, before.Hash, "retention_deleted"),
            (digest.Folder, digest.SessionId, digest.Seq, digest.Hash, digest.Reason));

        // events に残る（鎖つき）
        string events;
        using (var log = new EventLogger(_root, protect: false, date: now))
        {
            events = log.FilePath;
            log.Log(digest.EventLine);
        }
        Assert.Contains($"RecordDigest\treason=retention_deleted\tfolder={store.FolderName}\tdigest={before.Seq}:{before.Hash}", File.ReadAllText(events));
        Assert.Empty(EventChain.Verify(events));

        // Exment に送る形
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(RecordDigestSender.BuildPayload(digests, "PC1")));
        Assert.Equal("retention_deleted", doc.RootElement[0].GetProperty("reason").GetString());
        Assert.Equal(before.Hash, doc.RootElement[0].GetProperty("hash").GetString());
    }
}
