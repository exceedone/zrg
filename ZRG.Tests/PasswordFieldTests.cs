using ZRGMonitor;

namespace ZRG.Tests;

/// <summary>Z-04: パスワードの欄の判定の表と、keyboard.log の記録の形。</summary>
public class PasswordFieldTests
{
    private static FocusSnapshot Focus(
        string process = "notepad", string topClass = "Notepad", string title = "無題 - メモ帳",
        string focusClass = "Edit", long style = 0, nint handle = 100, bool? uia = null) =>
        new(process, topClass, title, focusClass, style, handle, uia);

    // ---- 判定の表 ----

    [Theory]
    [InlineData("Edit", 0x0020L, true)]
    [InlineData("Edit", 0x50010080L | 0x0020L, true)]
    [InlineData("Edit", 0x50010080L, false)]
    [InlineData("RichEdit20W", 0x0020L, true)]
    [InlineData("WindowsForms10.EDIT.app.0.141b42a_r6_ad1", 0x0020L, true)]
    [InlineData("WindowsForms10.EDIT.app.0.141b42a_r6_ad1", 0L, false)]
    [InlineData("Button", 0x0020L, false)] // ES_PASSWORD と同じ値でも Edit でなければ違う意味
    public void Classify_EditStyle(string focusClass, long style, bool expected)
    {
        var v = PasswordFieldRules.Classify(Focus(focusClass: focusClass, style: style));
        Assert.Equal(expected, v.IsPassword);
        if (expected) Assert.Equal("ES_PASSWORD", v.Reason);
    }

    [Theory]
    [InlineData("CredentialUIBroker")]
    [InlineData("CredentialUIBroker.exe")]
    [InlineData("consent")]
    [InlineData("LogonUI")]
    [InlineData("logonui")]
    public void Classify_CredentialProcess_AnyField(string process)
    {
        var v = PasswordFieldRules.Classify(Focus(process: process, focusClass: "Edit", style: 0));
        Assert.True(v.IsPassword);
        Assert.StartsWith("資格情報のウィンドウ", v.Reason);
    }

    [Fact]
    public void Classify_CredentialDialogClass()
    {
        var v = PasswordFieldRules.Classify(Focus(process: "explorer", topClass: "Credential Dialog Xaml Host", focusClass: "Windows.UI.Core.CoreWindow"));
        Assert.True(v.IsPassword);
    }

    [Theory]
    [InlineData("Windows セキュリティ", true)]
    [InlineData("資格情報を入力してください", true)]
    [InlineData("Windows Security", true)]
    [InlineData("リモート デスクトップ接続", false)]
    public void Classify_Mstsc(string title, bool expected)
    {
        var v = PasswordFieldRules.Classify(Focus(process: "mstsc", topClass: "#32770", title: title, focusClass: "Edit"));
        Assert.Equal(expected, v.IsPassword);
    }

    [Fact]
    public void Classify_TitleWithoutMstsc_NotCredential()
    {
        // 題名だけで決めるのは mstsc のときだけ（ふつうのアプリの「資格情報」という題名の窓では伏せない）
        var v = PasswordFieldRules.Classify(Focus(process: "notepad", title: "資格情報.txt - メモ帳", focusClass: "Edit"));
        Assert.False(v.IsPassword);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(null, false)]
    public void Classify_Uia(bool? uia, bool expected)
    {
        var v = PasswordFieldRules.Classify(Focus(process: "WpfApp", focusClass: "HwndWrapper[WpfApp;;1]", uia: uia));
        Assert.Equal(expected, v.IsPassword);
    }

    [Fact]
    public void Classify_NoFocus_TreatedAsPassword()
    {
        var v = PasswordFieldRules.Classify(null);
        Assert.True(v.IsPassword);
    }

    [Fact]
    public void Classify_NotPassword_KeepsField()
    {
        var v = PasswordFieldRules.Classify(Focus(handle: 42));
        Assert.False(v.IsPassword);
        Assert.Equal(42, v.Field);
    }

    // ---- UIA に聞くか ----

    [Fact]
    public void Detector_ClassicEdit_DoesNotAskUia()
    {
        var asked = 0;
        var d = new PasswordFieldDetector(() => { asked++; return true; });
        Assert.False(d.Detect(Focus(focusClass: "Edit", style: 0)).IsPassword);
        Assert.True(d.Detect(Focus(focusClass: "Edit", style: 0x20)).IsPassword);
        Assert.Equal(0, asked);
    }

    [Theory]
    [InlineData("HwndWrapper[WpfApp;;1]")]
    [InlineData("Windows.UI.Core.CoreWindow")]
    [InlineData("Chrome_RenderWidgetHostHWND")]
    public void Detector_OtherControl_AsksUia(string focusClass)
    {
        var d = new PasswordFieldDetector(() => true);
        var v = d.Detect(Focus(focusClass: focusClass));
        Assert.True(v.IsPassword);
        Assert.Equal("UIA の IsPassword", v.Reason);

        Assert.False(new PasswordFieldDetector(() => false).Detect(Focus(focusClass: focusClass)).IsPassword);
    }

    [Fact]
    public void Detector_UiaThrows_NotPassword()
    {
        var d = new PasswordFieldDetector(() => throw new InvalidOperationException());
        Assert.False(d.Detect(Focus(focusClass: "HwndWrapper[WpfApp;;1]")).IsPassword);
    }

    [Fact]
    public void Detector_CredentialWindow_DoesNotAskUia()
    {
        var asked = 0;
        var d = new PasswordFieldDetector(() => { asked++; return false; });
        Assert.True(d.Detect(Focus(process: "consent", focusClass: "DirectUIHWND")).IsPassword);
        Assert.Equal(0, asked);
    }

    // ---- 記録の形 ----

    private static readonly DateTime T0 = new(2026, 11, 30, 10, 0, 0, 0);

    private static KeyStroke Key(int ms, char ch, int vk = 0, bool ctrl = false, bool shift = false) =>
        new(T0.AddMilliseconds(ms), vk == 0 ? char.ToUpperInvariant(ch) : vk, ch, ctrl, false, shift);

    private static (KeystrokeRecorder Recorder, StringWriter Log) Recorder() =>
        Recorder(new PasswordFieldDetector(() => null));

    private static (KeystrokeRecorder Recorder, StringWriter Log) Recorder(IPasswordFieldDetector detector)
    {
        var log = new StringWriter { NewLine = "\n" };
        return (new KeystrokeRecorder(log, detector), log);
    }

    private static string[] Lines(StringWriter log) => log.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);

    [Fact]
    public void Record_NormalField_WritesKeys()
    {
        var (r, log) = Recorder();
        var edit = Focus();
        r.OnKey(Key(0, 'a'), edit);
        r.OnKey(Key(100, 'B', shift: true), edit);
        r.OnKey(Key(200, 'C', ctrl: true), edit);
        r.Flush();

        Assert.Equal(["10:00:00.000\ta", "10:00:00.100\tShift+B", "10:00:00.200\tCtrl+C"], Lines(log));
    }

    [Fact]
    public void Record_PasswordField_WritesCountOnly()
    {
        var (r, log) = Recorder();
        var user = Focus(handle: 1);
        var pass = Focus(handle: 2, style: 0x20);

        r.OnKey(Key(0, 'u'), user);
        foreach (var (c, i) in "s3cr3t!".Select((c, i) => (c, i)))
            r.OnKey(Key(100 + i * 10, c, vk: 0x41 + i), pass);
        r.OnKey(Key(500, '\r', vk: KeyStroke.VK_RETURN), pass);

        var lines = Lines(log);
        Assert.Equal(["10:00:00.000\tu", "10:00:00.100\t[パスワードの欄: 7 文字]", "10:00:00.500\t[Enter]"], lines);
        Assert.DoesNotContain("s3cr3t", log.ToString());
    }

    [Fact]
    public void Record_LeavingField_Flushes()
    {
        var (r, log) = Recorder();
        var pass = Focus(handle: 2, style: 0x20);
        r.OnKey(Key(0, 'x'), pass);
        r.OnKey(Key(10, 'y'), pass);
        r.OnKey(Key(20, 'z'), Focus(handle: 3));

        Assert.Equal(["10:00:00.000\t[パスワードの欄: 2 文字]", "10:00:00.020\tz"], Lines(log));
    }

    [Fact]
    public void Record_AnotherPasswordField_SeparateCounts()
    {
        var (r, log) = Recorder();
        r.OnKey(Key(0, 'a'), Focus(handle: 2, style: 0x20));
        r.OnKey(Key(10, 'b'), Focus(handle: 2, style: 0x20));
        r.OnKey(Key(20, 'c'), Focus(handle: 5, style: 0x20));
        r.Flush();

        Assert.Equal(["10:00:00.000\t[パスワードの欄: 2 文字]", "10:00:00.020\t[パスワードの欄: 1 文字]"], Lines(log));
    }

    [Fact]
    public void Record_PasswordField_OtherKeysNotWrittenNorCounted()
    {
        var (r, log) = Recorder();
        var pass = Focus(handle: 2, style: 0x20);
        r.OnKey(Key(0, 'a'), pass);
        r.OnKey(Key(10, '\b', vk: 0x08), pass);          // Backspace
        r.OnKey(Key(20, 'V', ctrl: true), pass);         // 貼り付け
        r.OnKey(new KeyStroke(T0.AddMilliseconds(30), 0x10, '\0', false, false, true), pass); // Shift だけ
        r.OnKey(Key(40, '\t', vk: KeyStroke.VK_TAB), pass);

        Assert.Equal(["10:00:00.000\t[パスワードの欄: 1 文字]", "10:00:00.040\t[Tab]"], Lines(log));
        Assert.DoesNotContain("Ctrl+V", log.ToString());
    }

    [Fact]
    public void Record_NoCharacters_WritesNothing()
    {
        var (r, log) = Recorder();
        r.OnKey(Key(0, '\b', vk: 0x08), Focus(style: 0x20));
        r.Flush();
        Assert.Empty(log.ToString());
    }

    [Fact]
    public void Record_CredentialWindow_CountOnly()
    {
        var (r, log) = Recorder();
        var cred = Focus(process: "CredentialUIBroker", topClass: "Credential Dialog Xaml Host", focusClass: "Windows.UI.Core.CoreWindow");
        foreach (var (c, i) in "P@ss".Select((c, i) => (c, i)))
            r.OnKey(Key(i * 10, c, vk: 0x41 + i), cred);
        r.Flush();

        Assert.Equal(["10:00:00.000\t[パスワードの欄: 4 文字]"], Lines(log));
    }

    [Fact]
    public void Record_UsesInjectedDetector()
    {
        var (r, log) = Recorder(new AlwaysPassword());
        r.OnKey(Key(0, 'a'), Focus());
        r.OnKey(Key(10, 'b'), Focus());
        r.Flush();
        Assert.Equal(["10:00:00.000\t[パスワードの欄: 2 文字]"], Lines(log));
    }

    [Fact]
    public void Record_FlushTwice_WritesOnce()
    {
        var (r, log) = Recorder();
        r.OnKey(Key(0, 'a'), Focus(style: 0x20));
        r.Flush();
        r.Flush();
        Assert.Single(Lines(log));
    }

    private sealed class AlwaysPassword : IPasswordFieldDetector
    {
        public PasswordVerdict Detect(FocusSnapshot? focus) => new(true, "テスト", 1);
    }
}
