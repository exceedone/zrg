using System.Text;
using ZRGAgent;
using AgentNotice = ZRGAgent.RecordingNotice;
using MonitorNotice = ZRGMonitor.RecordingNotice;
using ZRGMonitor;

namespace ZRG.Tests;

/// <summary>Z-03: 記録される人への通知（Agent が文を作って渡す・ZRGMonitor は通知を出せたときだけ記録する）。</summary>
public class RecordingNoticeTests
{
    // ---- Agent: 文を決めて渡す ----

    [Fact]
    public void Resolve_Empty_UsesDefault()
    {
        var (title, message) = AgentNotice.Resolve(new ZrgOptions());
        Assert.Equal(AgentNotice.DefaultTitle, title);
        Assert.Equal(AgentNotice.DefaultMessage, message);
    }

    [Fact]
    public void Resolve_Whitespace_UsesDefault()
    {
        var (title, message) = AgentNotice.Resolve(new ZrgOptions { RecordingNoticeTitle = "  ", RecordingNoticeMessage = " \n " });
        Assert.Equal(AgentNotice.DefaultTitle, title);
        Assert.Equal(AgentNotice.DefaultMessage, message);
    }

    [Fact]
    public void Resolve_Custom()
    {
        var (title, message) = AgentNotice.Resolve(new ZrgOptions { RecordingNoticeTitle = "お知らせ", RecordingNoticeMessage = "記録します。\n情報システム部" });
        Assert.Equal("お知らせ", title);
        Assert.Equal("記録します。\n情報システム部", message);
    }

    [Fact]
    public void Encode_RoundTrip_ToMonitor()
    {
        var opt = new ZrgOptions { RecordingNoticeTitle = "題名 \"引用符\"", RecordingNoticeMessage = "1 行目\n2 行目 & < > ' \\ 終わり" };
        var arg = AgentNotice.EncodeArgument(opt);

        Assert.True(MonitorNotice.TryDecode(arg, out var notice, out _));
        Assert.Equal("題名 \"引用符\"", notice.Title);
        Assert.Equal("1 行目\n2 行目 & < > ' \\ 終わり", notice.Message);
    }

    [Fact]
    public void Encode_HasNoSpacesOrQuotes()
    {
        // コマンドラインの 1 つの引数のまま渡せる
        var arg = AgentNotice.EncodeArgument(new ZrgOptions { RecordingNoticeMessage = "空白 \" と 改行\nを含む" });
        Assert.DoesNotContain(' ', arg);
        Assert.DoesNotContain('"', arg);
    }

    [Fact]
    public void CommandLine_IncludesNotice()
    {
        var arg = AgentNotice.EncodeArgument(new ZrgOptions());
        var cmd = SessionLauncher.MonitorCommandLine(@"C:\ZRG\ZRGMonitor.exe", 3, "ZRG-Record-3", 10, arg);
        Assert.Equal($"\"C:\\ZRG\\ZRGMonitor.exe\" 3 ZRG-Record-3 10 {arg}", cmd);
    }

    // ---- ZRGMonitor: 文を戻す ----

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("これは base64 でない")]
    public void Decode_MissingOrBroken_False(string? arg)
    {
        Assert.False(MonitorNotice.TryDecode(arg, out _, out var reason));
        Assert.NotEmpty(reason);
    }

    [Fact]
    public void Decode_NotJson_False()
    {
        var arg = Convert.ToBase64String(Encoding.UTF8.GetBytes("not json"));
        Assert.False(MonitorNotice.TryDecode(arg, out _, out _));
    }

    [Fact]
    public void Decode_EmptyMessage_False()
    {
        var arg = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"title\":\"t\",\"message\":\"  \"}"));
        Assert.False(MonitorNotice.TryDecode(arg, out _, out var reason));
        Assert.Equal("通知の文が空", reason);
    }

    // ---- ZRGMonitor: 通知を出せたときだけ記録する ----

    private sealed class FakePresenter(Func<MonitorNotice, bool> show) : INoticePresenter
    {
        public List<MonitorNotice> Shown { get; } = [];

        public bool Show(MonitorNotice notice)
        {
            Shown.Add(notice);
            return show(notice);
        }
    }

    [Fact]
    public void Gate_Shown_Records()
    {
        var presenter = new FakePresenter(_ => true);
        var log = new List<string>();
        var ok = NoticeGate.TryNotify(AgentNotice.EncodeArgument(new ZrgOptions()), presenter, log.Add);

        Assert.True(ok);
        Assert.Single(presenter.Shown);
        Assert.Equal(AgentNotice.DefaultMessage, presenter.Shown[0].Message);
        Assert.Contains(log, l => l.StartsWith("通知を表示しました"));
    }

    [Fact]
    public void Gate_NotShown_DoesNotRecord()
    {
        var log = new List<string>();
        Assert.False(NoticeGate.TryNotify(AgentNotice.EncodeArgument(new ZrgOptions()), new FakePresenter(_ => false), log.Add));
        Assert.Equal(["記録しません: 通知のウィンドウを表示できない"], log);
    }

    [Fact]
    public void Gate_PresenterThrows_DoesNotRecord()
    {
        var log = new List<string>();
        var presenter = new FakePresenter(_ => throw new InvalidOperationException());
        Assert.False(NoticeGate.TryNotify(AgentNotice.EncodeArgument(new ZrgOptions()), presenter, log.Add));
        Assert.StartsWith("記録しません", Assert.Single(log));
    }

    [Fact]
    public void Gate_NoNotice_DoesNotShowNorRecord()
    {
        // 前の版の Agent（通知の文を渡さない）から起動されたときも記録しない
        var presenter = new FakePresenter(_ => true);
        var log = new List<string>();
        Assert.False(NoticeGate.TryNotify(null, presenter, log.Add));
        Assert.Empty(presenter.Shown);
        Assert.Equal(["記録しません: 通知の文が渡されていない"], log);
    }
}
