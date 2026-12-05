namespace ZRGMonitor;

/// <summary>押したキー 1 つ。<see cref="Char"/> は文字にならないキーなら '\0'。</summary>
internal readonly record struct KeyStroke(DateTime Time, int VirtualKey, char Char, bool Ctrl, bool Alt, bool Shift)
{
    public const int VK_TAB = 0x09;
    public const int VK_RETURN = 0x0D;

    /// <summary>今までの keyboard.log の 1 行の形（時刻・修飾キー・文字か [VK=n]）。</summary>
    public string Display =>
        string.Concat(Ctrl ? "Ctrl+" : "", Alt ? "Alt+" : "", Shift ? "Shift+" : "",
            Char > 0 ? Char.ToString() : $"[VK={VirtualKey}]");

    /// <summary>欄に文字が入るキーか（Ctrl・Alt と一緒のものは数えない）。</summary>
    public bool IsTyping => Char >= ' ' && !Ctrl && !Alt;
}

/// <summary>
/// キー入力を keyboard.log に書く（Z-04）。パスワードの欄では文字を書かず、続けて打った数だけを
/// 「[パスワードの欄: n 文字]」の 1 行にまとめる（欄を出たとき・Enter・Tab・終わるときに書く）。
/// </summary>
internal sealed class KeystrokeRecorder(TextWriter writer, IPasswordFieldDetector detector)
{
    private DateTime _runStart;
    private nint _runField;
    private int _runCount;
    private bool _inRun;

    public void OnKey(KeyStroke key, FocusSnapshot? focus)
    {
        var verdict = detector.Detect(focus);
        if (!verdict.IsPassword)
        {
            Flush();
            Write(key.Time, key.Display);
            return;
        }

        if (_inRun && _runField != verdict.Field) Flush();
        if (!_inRun)
        {
            _inRun = true;
            _runStart = key.Time;
            _runField = verdict.Field;
            _runCount = 0;
        }

        if (key.VirtualKey is KeyStroke.VK_RETURN or KeyStroke.VK_TAB)
        {
            // 確定・次の欄へ。数を書いてから、そのキーはふつうに書く（中身は出ない）
            Flush();
            Write(key.Time, key.VirtualKey == KeyStroke.VK_RETURN ? "[Enter]" : "[Tab]");
            return;
        }

        // 文字・ほかのキー（Backspace・Ctrl+V など）は書かない。文字だけ数える
        if (key.IsTyping) _runCount++;
    }

    /// <summary>まとめている数を書く（1 文字もなければ書かない）。</summary>
    public void Flush()
    {
        if (!_inRun) return;
        _inRun = false;
        if (_runCount > 0) Write(_runStart, $"[パスワードの欄: {_runCount} 文字]");
    }

    private void Write(DateTime time, string text) => writer.WriteLine($"{time:HH:mm:ss.fff}\t{text}");
}
