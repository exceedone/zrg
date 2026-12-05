using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using static ZRGMonitor.NativeMethods;

namespace ZRGMonitor;

/// <summary>
/// キー入力を keyboard.log に記録する。パスワードの欄では文字を残さず数だけにする（Z-04。<see cref="KeystrokeRecorder"/>）。
/// フックの中では、キーと前面の窓（Win32）を読んで渡すだけにし、判定（UIA を含む）と書き込みは別のスレッドでする
/// （フックが遅いと Windows に外されるため）。
/// </summary>
internal sealed class KeyboardHook : IDisposable
{
    private readonly LowLevelKeyboardProc _proc;
    private readonly IntPtr _hookId;
    private readonly TextWriter _writer;
    private readonly KeystrokeRecorder _recorder;
    private readonly BlockingCollection<(KeyStroke Key, FocusSnapshot? Focus)> _queue = new();
    private readonly Thread _worker;

    /// <summary><paramref name="writer"/> は keyboard.log（Z-10 からはパイプでサービスに送る <see cref="RecordLogWriter"/>）。</summary>
    public KeyboardHook(TextWriter writer)
    {
        _writer = writer;
        _recorder = new KeystrokeRecorder(_writer, new PasswordFieldDetector(FocusInspector.QueryUiaIsPassword));
        _worker = new Thread(Work) { IsBackground = true, Name = "ZRG keyboard log" };
        _worker.SetApartmentState(ApartmentState.MTA); // UIA は MTA で呼ぶ
        _worker.Start();

        _proc = HookCallback;
        using var curProcess = Process.GetCurrentProcess();
        using var curModule = curProcess.MainModule!;
        _hookId = SetWindowsHookExW(WH_KEYBOARD_LL, _proc,
            GetModuleHandleW(curModule.ModuleName), 0);
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0 && (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN))
        {
            var vkCode = Marshal.ReadInt32(lParam);
            var shift = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
            var ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
            var alt = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
            var ch = (char)MapVirtualKeyW((uint)vkCode, MAPVK_VK_TO_CHAR);

            var key = new KeyStroke(DateTime.Now, vkCode, ch, ctrl, alt, shift);
            _queue.TryAdd((key, FocusInspector.Capture()));
        }
        return CallNextHookEx(_hookId, nCode, wParam, lParam);
    }

    private void Work()
    {
        foreach (var (key, focus) in _queue.GetConsumingEnumerable())
        {
            try
            {
                _recorder.OnKey(key, focus);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"キー入力の記録でエラー: {ex.GetType().Name}");
            }
        }
        _recorder.Flush();
    }

    public void Dispose()
    {
        UnhookWindowsHookEx(_hookId);
        _queue.CompleteAdding();
        _worker.Join(TimeSpan.FromSeconds(5));
        _queue.Dispose();
        _writer.Dispose();
    }
}
