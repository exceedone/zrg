using System.IO.Pipes;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using ZRGAgent;
using MonitorClient = ZRGMonitor.LogonVerifyClient;
using MonitorProtocol = ZRGMonitor.LogonVerifyProtocol;
using MonitorRequest = ZRGMonitor.LogonVerifyRequest;
using MonitorResponse = ZRGMonitor.LogonVerifyResponse;
using MonitorStatus = ZRGMonitor.LogonVerifyStatus;
using MonitorText = ZRGMonitor.LogonVerifyText;

namespace ZRG.Tests;

/// <summary>Z-12 の (b): 確かめの窓（ZRGMonitor）とサービスのパイプ。送り手のセッションを確かめ、聞いたことを判定に渡して答えを返す。</summary>
public sealed class LogonVerifyPipeTests
{
    private readonly List<string> _log = [];

    private sealed class FakeSessionReader(int sessionId) : IPipeClientSessionReader
    {
        public bool TryGetClientSessionId(SafePipeHandle pipe, out int id)
        {
            id = sessionId;
            return true;
        }
    }

    private static string NewPipeName() => "ZRG-Verify-test-" + Guid.NewGuid().ToString("N");
    private static SecurityIdentifier CurrentUser => WindowsIdentity.GetCurrent().User!;

    private LogonVerifyPipeServer Start(string pipe, int clientSession, List<LogonVerifyRequest> seen)
    {
        var server = new LogonVerifyPipeServer(pipe, 3, LogonVerifyPipeServer.CreateSecurity(CurrentUser), new FakeSessionReader(clientSession),
            (req, _) =>
            {
                lock (seen) seen.Add(req);
                return Task.FromResult(req.Type == LogonVerifyProtocol.TypeCode
                    ? new LogonVerifyResponse(req.Code == "123456" ? LogonVerifyStatus.Passed : LogonVerifyStatus.Wrong, 40, 4, "答え")
                    : new LogonVerifyResponse(LogonVerifyStatus.Pending, 55, 5, "入れてください"));
            }, m => { lock (_log) _log.Add(m); });
        server.Start();
        return server;
    }

    [Fact]
    public async Task 形_書いて読むと同じ()
    {
        using var ms = new MemoryStream();
        await LogonVerifyProtocol.WriteAsync(ms, new LogonVerifyRequest("code", "123456"), default);
        await LogonVerifyProtocol.WriteAsync(ms, new LogonVerifyResponse("passed", 0, 5, "確認しました。"), default);
        ms.Position = 0;
        // ZRGMonitor の側の同じ形で読める
        var req = await MonitorProtocol.ReadAsync<MonitorRequest>(ms, default);
        var res = await MonitorProtocol.ReadAsync<MonitorResponse>(ms, default);
        Assert.Equal(new MonitorRequest("code", "123456"), req);
        Assert.Equal(new MonitorResponse("passed", 0, 5, "確認しました。"), res);
        Assert.Null(await MonitorProtocol.ReadAsync<MonitorRequest>(ms, default));
    }

    [Fact]
    public async Task 形_長すぎる中身は断る()
    {
        using var ms = new MemoryStream();
        ms.Write(BitConverter.GetBytes(LogonVerifyProtocol.MaxMessageBytes + 1));
        ms.Write(new byte[16]);
        ms.Position = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() => LogonVerifyProtocol.ReadAsync<LogonVerifyRequest>(ms, default));
    }

    [Theory]
    [InlineData("123456", true)]
    [InlineData("000000", true)]
    [InlineData("12345", false)]
    [InlineData("1234567", false)]
    [InlineData("12a456", false)]
    [InlineData("１２３４５６", false)]
    [InlineData(null, false)]
    public void コードの形(string? code, bool ok)
    {
        Assert.Equal(ok, LogonVerifyProtocol.IsCode(code));
        Assert.Equal(ok, MonitorProtocol.IsCode(code));
    }

    [Fact]
    public void パイプの名前とコマンドライン()
    {
        Assert.Equal("ZRG-Verify-3", LogonVerifyProtocol.PipeName(3));
        Assert.Equal("\"C:\\ZRG\\ZRGMonitor.exe\" --logon-verify 3 ZRG-Verify-3",
            SessionLauncher.LogonVerifyCommandLine(@"C:\ZRG\ZRGMonitor.exe", 3, "ZRG-Verify-3"));
    }

    [Fact]
    public async Task 窓から聞いて答えを受ける()
    {
        var pipe = NewPipeName();
        var seen = new List<LogonVerifyRequest>();
        using var server = Start(pipe, 3, seen);
        using var client = MonitorClient.ForPipe(pipe);

        var status = await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeStatus), default);
        Assert.Equal((MonitorStatus.Pending, 55, 5), (status!.Status, status.SecondsLeft, status.AttemptsLeft));
        var wrong = await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeCode, "000000"), default);
        Assert.Equal(MonitorStatus.Wrong, wrong!.Status);
        var ok = await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeCode, "123456"), default);
        Assert.Equal(MonitorStatus.Passed, ok!.Status);
        Assert.Equal(["status", "code", "code"], seen.Select(s => s.Type));
        Assert.Equal(0, server.Rejected);
    }

    [Fact]
    public async Task 別のセッションからは断る()
    {
        var pipe = NewPipeName();
        var seen = new List<LogonVerifyRequest>();
        using var server = Start(pipe, clientSession: 5, seen);
        using var client = MonitorClient.ForPipe(pipe);

        Assert.Null(await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeCode, "123456"), default));
        Assert.Empty(seen);
        Assert.True(server.Rejected >= 1);
        Assert.Contains(_log, l => l.Contains("別のセッション"));
    }

    [Fact]
    public async Task 形のちがう相手は断る()
    {
        var pipe = NewPipeName();
        var seen = new List<LogonVerifyRequest>();
        using var server = Start(pipe, 3, seen);
        using var raw = new NamedPipeClientStream(".", pipe, PipeDirection.InOut);
        raw.Connect(5000);
        raw.Write("ZRG1"u8); // 記録のパイプの印
        raw.Flush();
        var buf = new byte[1];
        var read = await raw.ReadAsync(buf);
        Assert.Equal(0, read);
        Assert.Empty(seen);
        Assert.Equal(1, server.Rejected);
    }

    [Fact]
    public async Task 読めない問い合わせは判定に渡さない()
    {
        var pipe = NewPipeName();
        var seen = new List<LogonVerifyRequest>();
        using var server = Start(pipe, 3, seen);
        using var client = MonitorClient.ForPipe(pipe);
        var a = await client.AskAsync(new MonitorRequest("pass"), default);
        var b = await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeCode, new string('1', 17)), default);
        Assert.Equal(MonitorStatus.NotPending, a!.Status);
        Assert.Equal(MonitorStatus.NotPending, b!.Status);
        Assert.Empty(seen);
        Assert.Equal(2, server.Rejected);
    }

    [Fact]
    public async Task サービスがなければnull()
    {
        using var client = new MonitorClient(() => throw new TimeoutException());
        Assert.Null(await client.AskAsync(new MonitorRequest(MonitorProtocol.TypeStatus), default));
    }

    [Fact]
    public void ほかの利用者はパイプにつなげない権限()
    {
        var sec = LogonVerifyPipeServer.CreateSecurity(CurrentUser);
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();
        Assert.Equal(2, rules.Count);
        Assert.Contains(rules, r => r.IdentityReference.Equals(RecordAcl.SystemSid));
        var user = Assert.Single(rules, r => r.IdentityReference.Equals(CurrentUser));
        Assert.False(user.PipeAccessRights.HasFlag(PipeAccessRights.CreateNewInstance));
        Assert.False(user.PipeAccessRights.HasFlag(PipeAccessRights.ChangePermissions));
    }

    [Fact]
    public void 窓の文()
    {
        Assert.Equal("サービスに接続できません。少し待ってもう一度入力してください。", MonitorText.Describe(null));
        Assert.Equal("コードが違います。（あと 3 回）", MonitorText.Describe(new MonitorResponse(MonitorStatus.Wrong, 30, 3, "コードが違います。")));
        Assert.Equal("確認しました。", MonitorText.Describe(new MonitorResponse(MonitorStatus.Passed, 0, 5, "確認しました。")));
        Assert.Equal("残り 12 秒", MonitorText.Remaining(12));
        Assert.Equal("時間が過ぎました", MonitorText.Remaining(0));
        Assert.True(MonitorStatus.IsFinal(MonitorStatus.Failed));
        Assert.False(MonitorStatus.IsFinal(MonitorStatus.Unavailable));
    }
}
