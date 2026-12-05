using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ZRGAgent;
using MonitorClient = ZRGMonitor.RecordPipeClient;
using MonitorLogWriter = ZRGMonitor.RecordLogWriter;

namespace ZRG.Tests;

/// <summary>記録をパイプでサービスに送り、サービスが SYSTEM・Administrators だけのフォルダーに書く（Z-10 の 2 段目）。</summary>
public sealed class RecordPipeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "zrg-test-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _log = [];

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, true);
    }

    /// <summary>GetNamedPipeClientSessionId の代わり。決めた番号を返す。</summary>
    private sealed class FakeSessionReader(int sessionId) : IPipeClientSessionReader
    {
        public bool TryGetClientSessionId(SafePipeHandle pipe, out int id)
        {
            id = sessionId;
            return true;
        }
    }

    private static string NewPipeName() => "ZRG-Record-test-" + Guid.NewGuid().ToString("N");
    private static SecurityIdentifier CurrentUser => WindowsIdentity.GetCurrent().User!;

    private (RecordStore Store, RecordPipeServer Server) StartServer(string pipe, int sessionId, int clientSession)
    {
        var store = RecordStore.Create(_root, sessionId, new DateTime(2026, 11, 30, 12, 0, 0), protect: false);
        var server = new RecordPipeServer(pipe, sessionId, RecordPipeServer.CreateSecurity(CurrentUser), store,
            new FakeSessionReader(clientSession), m => { lock (_log) _log.Add(m); });
        server.Start();
        return (store, server);
    }

    /// <summary>サービスが書くために開いたままのログを読む。</summary>
    private static string ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return new StreamReader(fs, Encoding.UTF8).ReadToEnd();
    }

    private static void WaitUntil(Func<bool> done)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (!done() && DateTime.UtcNow < until) Thread.Sleep(20);
    }

    // ---- 送る形 ----

    [Fact]
    public async Task 形_書いて読むと同じ()
    {
        using var ms = new MemoryStream();
        ms.Write(RecordProtocol.Encode(RecordKind.Append, "keyboard.log", "12:00:00.000\ta\r\n"u8));
        ms.Write(RecordProtocol.Encode(RecordKind.File, "screenshots/20261130_120000.jpg", new byte[] { 1, 2, 3 }));
        ms.Position = 0;

        var a = await RecordProtocol.ReadAsync(ms, default);
        var b = await RecordProtocol.ReadAsync(ms, default);
        Assert.Equal((RecordKind.Append, "keyboard.log"), (a!.Kind, a.Name));
        Assert.Equal("12:00:00.000\ta\r\n", Encoding.UTF8.GetString(a.Data));
        Assert.Equal(new byte[] { 1, 2, 3 }, b!.Data);
        Assert.Null(await RecordProtocol.ReadAsync(ms, default));
    }

    [Theory]
    [InlineData(1, "keyboard.log", true)]
    [InlineData(1, "notice.log", true)]
    [InlineData(1, "manifest.tsv", false)]
    [InlineData(1, "..\\events_20261130.log", false)]
    [InlineData(2, "screenshots/20261130_120000.jpg", true)]
    [InlineData(2, "screenshots/20261130_120000_2.jpg", true)]
    [InlineData(2, "screenshots/../../x.jpg", false)]
    [InlineData(2, "C:/Windows/x.jpg", false)]
    [InlineData(2, "keyboard.log", false)]
    public void 形_送ってよい名前だけ(byte kind, string name, bool allowed)
    {
        Assert.Equal(allowed, RecordProtocol.IsAllowedName((RecordKind)kind, name));
    }

    [Fact]
    public async Task 形_長さがおかしければ読まない()
    {
        var buf = RecordProtocol.Encode(RecordKind.Append, "keyboard.log", "x"u8);
        buf[^5] = 0xFF; buf[^4] = 0xFF; buf[^3] = 0xFF; buf[^2] = 0x7F; // 中身の長さを 2 GB に
        await Assert.ThrowsAsync<InvalidDataException>(() => RecordProtocol.ReadAsync(new MemoryStream(buf), default));
    }

    // ---- パイプ ----

    [Fact]
    public void パイプ_同じセッションからの記録を書く()
    {
        var pipe = NewPipeName();
        var (store, server) = StartServer(pipe, 3, clientSession: 3);
        using (store)
        using (server)
        {
            using (var client = new MonitorClient(pipe))
            {
                Assert.True(client.TryConnect(out var err), err);
                using (var w = new MonitorLogWriter(client, "keyboard.log"))
                {
                    w.WriteLine("12:00:00.000\ta");
                    w.WriteLine("12:00:00.100\t[パスワードの欄: 8 文字]");
                }
                client.SendFile("screenshots/20261130_120000.jpg", [0xFF, 0xD8, 0xFF]);
                client.SendFile("screenshots/20261130_120000.jpg", [0xFF, 0xD8, 0x00]);
                WaitUntil(() => server.Received >= 4);
            }

            Assert.Equal(4, server.Received);
            Assert.Equal(0, server.Rejected);
            Assert.Equal("12:00:00.000\ta\r\n12:00:00.100\t[パスワードの欄: 8 文字]\r\n",
                ReadShared(Path.Combine(store.FolderPath, "keyboard.log")));
            Assert.Equal(new byte[] { 0xFF, 0xD8, 0xFF }, File.ReadAllBytes(Path.Combine(store.FolderPath, "screenshots", "20261130_120000.jpg")));
            // 同じ名前は上書きしない
            Assert.Equal(new byte[] { 0xFF, 0xD8, 0x00 }, File.ReadAllBytes(Path.Combine(store.FolderPath, "screenshots", "20261130_120000_2.jpg")));
        }
    }

    [Fact]
    public void パイプ_別のセッションからの送り手は断る()
    {
        var pipe = NewPipeName();
        var (store, server) = StartServer(pipe, 3, clientSession: 5);
        using (store)
        using (server)
        {
            using (var client = new MonitorClient(pipe))
            {
                client.TryConnect(out _);
                client.Append("keyboard.log", "偽の記録\r\n");
                WaitUntil(() => server.Rejected >= 1);
            }

            Assert.True(server.Rejected >= 1);
            Assert.Equal(0, server.Received);
            Assert.False(File.Exists(Path.Combine(store.FolderPath, "keyboard.log")));
            lock (_log) Assert.Contains(_log, m => m.Contains("別のセッション（5）"));
        }
    }

    [Fact]
    public void パイプ_書けない名前は断ってほかは書く()
    {
        var pipe = NewPipeName();
        var (store, server) = StartServer(pipe, 3, clientSession: 3);
        using (store)
        using (server)
        {
            // ZRGMonitor の送り手を通さず、直に形を書く（../ の名前を送らせる）
            using (var raw = new NamedPipeClientStream(".", pipe, PipeDirection.Out))
            {
                raw.Connect(5000);
                raw.Write(RecordProtocol.Magic);
                raw.Write(RecordProtocol.Encode(RecordKind.Append, "../evil.log", "x"u8));
                raw.Write(RecordProtocol.Encode(RecordKind.Append, "clipboard.log", "ok\r\n"u8));
                raw.Flush();
                WaitUntil(() => server.Received >= 1);
            }

            Assert.Equal(1, server.Rejected);
            Assert.Equal(1, server.Received);
            Assert.False(File.Exists(Path.Combine(_root, "evil.log")));
            Assert.Equal("ok\r\n", ReadShared(Path.Combine(store.FolderPath, "clipboard.log")));
        }
    }

    [Fact]
    public void パイプ_権限はSYSTEMとそのセッションの利用者だけで新しいインスタンスは作れない()
    {
        var user = new SecurityIdentifier("S-1-5-21-1-2-3-1001");
        var rules = RecordPipeServer.CreateSecurity(user).GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        Assert.Equal(2, rules.Count);
        Assert.Contains(rules, r => r.IdentityReference.Equals(RecordAcl.SystemSid) && r.PipeAccessRights.HasFlag(PipeAccessRights.FullControl));
        var u = Assert.Single(rules, r => r.IdentityReference.Equals(user));
        Assert.True(u.PipeAccessRights.HasFlag(PipeAccessRights.WriteData));
        Assert.False(u.PipeAccessRights.HasFlag(PipeAccessRights.CreateNewInstance));
        Assert.False(u.PipeAccessRights.HasFlag(PipeAccessRights.ReadData));
        Assert.False(u.PipeAccessRights.HasFlag(PipeAccessRights.ChangePermissions));
    }

    [Fact]
    public void 受け口_開いて閉じる()
    {
        using var sessions = new RecordSessions(_root, new FakeSessionReader(7), m => { lock (_log) _log.Add(m); }, protect: false);
        var pipe = sessions.Open(7, CurrentUser, NewPipeName());
        var folder = sessions.FolderOf(7)!;
        Assert.StartsWith("session_7_", Path.GetFileName(folder));
        Assert.Equal(pipe, sessions.Open(7, CurrentUser, pipe)); // 2 度目は同じもの

        using (var client = new MonitorClient(pipe))
        {
            Assert.True(client.TryConnect(out _));
            client.Append("notice.log", "通知を表示しました\r\n");
            WaitUntil(() => File.Exists(Path.Combine(folder, "notice.log")));
        }
        sessions.Close(7);
        Assert.Null(sessions.FolderOf(7));
        Assert.Equal("通知を表示しました\r\n", File.ReadAllText(Path.Combine(folder, "notice.log")));
    }

    // ---- フォルダーの権限 ----

    [Fact]
    public void 権限_session_はSYSTEMとAdministratorsだけで継承なし()
    {
        var store = RecordStore.Create(_root, 3, new DateTime(2026, 11, 30, 12, 0, 0), protect: true);
        using (store)
        {
            store.AppendLog("keyboard.log", "a\r\n"u8);
            store.WriteFile("screenshots/20261130_120000.jpg", [1]);
        }

        var sec = new DirectoryInfo(store.FolderPath).GetAccessControl();
        Assert.True(sec.AreAccessRulesProtected); // 上（C:\ など）からの継承を切っている
        var rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.All(rules, r => Assert.False(r.IsInherited));
        Assert.Equal(
            new[] { RecordAcl.AdministratorsSid.Value, RecordAcl.SystemSid.Value }.Order(),
            rules.Select(r => r.IdentityReference.Value).Distinct().Order());
        Assert.All(rules, r => Assert.Equal(AccessControlType.Allow, r.AccessControlType));
        Assert.All(rules, r => Assert.True(r.FileSystemRights.HasFlag(FileSystemRights.FullControl)));

        // 中のファイル・フォルダーも、その 2 つだけ（Users・Authenticated Users・作った人がない）
        foreach (var path in new[] { Path.Combine(store.FolderPath, "keyboard.log"), Path.Combine(store.FolderPath, "screenshots", "20261130_120000.jpg") })
        {
            var ids = new FileInfo(path).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier))
                .Cast<FileSystemAccessRule>().Select(r => r.IdentityReference.Value).Distinct().Order();
            Assert.Equal(new[] { RecordAcl.AdministratorsSid.Value, RecordAcl.SystemSid.Value }.Order(), ids);
        }
    }

    [Fact]
    public void 権限_ファイルもSYSTEMとAdministratorsだけにできる()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "events_20261130.log");
        File.WriteAllText(path, "x");
        RecordAcl.ProtectFile(path);

        var sec = new FileInfo(path).GetAccessControl();
        Assert.True(sec.AreAccessRulesProtected);
        var ids = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(r => r.IdentityReference.Value).Distinct().Order();
        Assert.Equal(new[] { RecordAcl.AdministratorsSid.Value, RecordAcl.SystemSid.Value }.Order(), ids);
    }

    [Fact]
    public void 書く_ログは決まった名前だけ()
    {
        using var store = RecordStore.Create(_root, 3, DateTime.Now, protect: false);
        Assert.Throws<ArgumentException>(() => store.AppendLog("..\\x.log", "a"u8));
        Assert.Throws<ArgumentException>(() => store.WriteFile("x.exe", [1]));
    }
}
