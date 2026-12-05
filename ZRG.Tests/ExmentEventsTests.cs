using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ZRGAgent;

namespace ZRG.Tests;

/// <summary>Exment の /zrg/events に送る（ExmentZRG 0.1.0: 1 回 2000 件まで、超えると 413）。</summary>
public class ExmentEventsTests
{
    /// <summary>件数が上限を超えたら 413 を返す受け手（ExmentZRG のまね）。</summary>
    private sealed class LimitHandler(int limit, HttpStatusCode otherwise = HttpStatusCode.OK) : HttpMessageHandler
    {
        public List<int> Counts { get; } = [];
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Requests.Add(request);
            var body = await request.Content!.ReadAsStringAsync(ct);
            var count = JsonDocument.Parse(body).RootElement.GetArrayLength();
            Counts.Add(count);
            return new HttpResponseMessage(count > limit ? HttpStatusCode.RequestEntityTooLarge : otherwise);
        }
    }

    private sealed class FakeHttpFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static List<object> Items(int n) => Enumerable.Range(0, n).Select(i => (object)new { event_type = "X", i }).ToList();

    [Fact]
    public async Task 二千件ごとに分けて送る()
    {
        var handler = new LimitHandler(2000);
        var r = await ExmentEvents.PostAsync(new HttpClient(handler), "https://x/zrg/events", Items(4500));
        Assert.True(r.IsSuccessStatusCode);
        Assert.Equal([2000, 2000, 500], handler.Counts);
        Assert.Equal(3, r.Requests);
    }

    [Fact]
    public async Task 二千件ちょうどは1回()
    {
        var handler = new LimitHandler(2000);
        await ExmentEvents.PostAsync(new HttpClient(handler), "https://x/zrg/events", Items(2000));
        Assert.Equal([2000], handler.Counts);
    }

    [Fact]
    public async Task 四一三なら半分に分けて送り直す()
    {
        var handler = new LimitHandler(300); // 受け手の上限がもっと小さかったとき
        var r = await ExmentEvents.PostAsync(new HttpClient(handler), "https://x/zrg/events", Items(1000));
        Assert.True(r.IsSuccessStatusCode);
        // 1000 → 413 → 500・500 → それぞれ 413 → 250 ×4
        Assert.Equal([1000, 500, 250, 250, 500, 250, 250], handler.Counts);
        Assert.Equal(1000, handler.Counts.Where(c => c <= 300).Sum());
    }

    [Fact]
    public async Task 一件でも四一三ならあきらめる()
    {
        var handler = new LimitHandler(0);
        var r = await ExmentEvents.PostAsync(new HttpClient(handler), "https://x/zrg/events", Items(2));
        Assert.False(r.IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, r.StatusCode);
        Assert.Equal([2, 1], handler.Counts);
    }

    [Fact]
    public async Task ほかの失敗はそこで止める()
    {
        var handler = new LimitHandler(2000, HttpStatusCode.InternalServerError);
        var r = await ExmentEvents.PostAsync(new HttpClient(handler), "https://x/zrg/events", Items(4500));
        Assert.False(r.IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, r.StatusCode);
        Assert.Single(handler.Counts);
    }

    [Fact]
    public async Task 送り手はBearerを付けて分けて送る()
    {
        var handler = new LimitHandler(2000);
        var opts = new ZrgOptions { ExmentApiUrl = "https://exment.example/admin/api/plugins/exment_zrg", ExmentApiToken = "key" };
        var findings = Enumerable.Range(0, 2001).Select(i => new TimeLimitFinding(DateTime.Now, i, "u", "192.0.2.10",
            TimeLimitReasons.ApprovalExpired, DateTime.Now, DateTime.Now, ProtectionMode.Block, true)).ToList();
        await new SessionTimeLimitSender(new FakeHttpFactory(handler), opts, NullLogger.Instance).SendAsync(findings);

        Assert.Equal([2000, 1], handler.Counts);
        Assert.All(handler.Requests, r =>
        {
            Assert.Equal("https://exment.example/admin/api/plugins/exment_zrg/zrg/events", r.RequestUri!.ToString());
            Assert.Equal("Bearer", r.Headers.Authorization!.Scheme);
            Assert.Equal("key", r.Headers.Authorization.Parameter);
        });
    }

    [Fact]
    public void CreateClientはBearerを付ける_なければ付けない()
    {
        var factory = new FakeHttpFactory(new LimitHandler(1));
        var c = ExmentEvents.CreateClient(factory, new ZrgOptions { ExmentApiToken = "key" });
        Assert.Equal("Bearer key", c.DefaultRequestHeaders.Authorization!.ToString());
        Assert.Null(ExmentEvents.CreateClient(factory, new ZrgOptions()).DefaultRequestHeaders.Authorization);
    }
}
