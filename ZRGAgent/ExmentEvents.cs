using System.Net;
using System.Net.Http.Json;

namespace ZRGAgent;

/// <summary>送った結果（HttpResponseMessage の要るところだけ）。分けて送ったときは、はじめに失敗したものの状態。</summary>
public sealed record ExmentPostResult(bool IsSuccessStatusCode, HttpStatusCode StatusCode, int Requests);

/// <summary>
/// Exment の <c>/zrg/events</c> に送る（ExmentZRG 0.1.0: 1 回 2000 件まで。超えると 413）。
/// 2000 件ごとに分けて送り、それでも 413 なら半分に分けて送り直す（1 件で 413 ならあきらめる）。
/// </summary>
public static class ExmentEvents
{
    public const int MaxBatch = 2000;

    public static async Task<ExmentPostResult> PostAsync(HttpClient client, string url, IEnumerable<object> payload,
        CancellationToken ct = default, int maxBatch = MaxBatch)
    {
        var items = payload.ToList();
        var requests = 0;
        for (var i = 0; i < items.Count; i += maxBatch)
        {
            var (ok, status) = await PostChunkAsync(client, url, items.GetRange(i, Math.Min(maxBatch, items.Count - i)), ct, () => requests++);
            if (!ok) return new ExmentPostResult(false, status, requests);
        }
        return new ExmentPostResult(true, HttpStatusCode.OK, requests);
    }

    private static async Task<(bool Ok, HttpStatusCode Status)> PostChunkAsync(HttpClient client, string url, List<object> chunk,
        CancellationToken ct, Action counted)
    {
        counted();
        using var response = await client.PostAsJsonAsync(url, chunk, ExmentJson.Options, ct);
        if (response.StatusCode != HttpStatusCode.RequestEntityTooLarge || chunk.Count <= 1)
            return (response.IsSuccessStatusCode, response.StatusCode);
        var half = chunk.Count / 2;
        var first = await PostChunkAsync(client, url, chunk.GetRange(0, half), ct, counted);
        if (!first.Ok) return first;
        return await PostChunkAsync(client, url, chunk.GetRange(half, chunk.Count - half), ct, counted);
    }

    /// <summary>Exment の API の HttpClient（<c>Authorization: Bearer &lt;API キー&gt;</c>）。</summary>
    public static HttpClient CreateClient(IHttpClientFactory httpFactory, ZrgOptions options)
    {
        var client = httpFactory.CreateClient();
        if (!string.IsNullOrEmpty(options.ExmentApiToken))
            client.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", options.ExmentApiToken);
        return client;
    }

    /// <summary>承認の一覧の URL（PC の名前を付ける。ほかの PC の承認が来ないように）。</summary>
    public static string ApprovalsUrl(string exmentApiUrl, string machineName) =>
        $"{exmentApiUrl}/zrg/approvals?machine={Uri.EscapeDataString(machineName)}";
}
