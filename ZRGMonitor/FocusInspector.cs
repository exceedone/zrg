using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows.Automation;
using static ZRGMonitor.NativeMethods;

namespace ZRGMonitor;

/// <summary>
/// 前面の窓とフォーカスのある部品を Win32 で読む（Z-04）。キーのフックの中で呼ぶので、軽いものだけ。
/// UIA（<see cref="QueryUiaIsPassword"/>）は重いので、記録の側のスレッドで呼ぶ。
/// </summary>
internal static class FocusInspector
{
    private static readonly Dictionary<uint, string> s_processNames = [];

    public static FocusSnapshot? Capture()
    {
        try
        {
            var top = GetForegroundWindow();
            if (top == IntPtr.Zero) return null;

            var threadId = GetWindowThreadProcessId(top, out var pid);
            var info = new GUITHREADINFO { cbSize = Marshal.SizeOf<GUITHREADINFO>() };
            var focus = GetGUIThreadInfo(threadId, ref info) && info.hwndFocus != IntPtr.Zero ? info.hwndFocus : top;

            return new FocusSnapshot(
                ProcessName(pid),
                ClassName(top),
                WindowText(top),
                ClassName(focus),
                GetWindowLongPtrW(focus, GWL_STYLE).ToInt64(),
                focus);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>UIA でフォーカスのある部品の IsPassword を聞く（WPF・UWP・ブラウザーの欄）。取れなければ null。</summary>
    public static bool? QueryUiaIsPassword()
    {
        try
        {
            return AutomationElement.FocusedElement?.Current.IsPassword;
        }
        catch
        {
            return null;
        }
    }

    private static string ProcessName(uint pid)
    {
        lock (s_processNames)
        {
            if (s_processNames.TryGetValue(pid, out var name)) return name;
            try
            {
                using var p = Process.GetProcessById((int)pid);
                name = p.ProcessName;
            }
            catch
            {
                name = "";
            }
            if (s_processNames.Count > 256) s_processNames.Clear();
            s_processNames[pid] = name;
            return name;
        }
    }

    private static unsafe string ClassName(IntPtr hwnd)
    {
        var buf = stackalloc char[256];
        var n = GetClassNameW(hwnd, buf, 256);
        return n > 0 ? new string(buf, 0, n) : "";
    }

    private static unsafe string WindowText(IntPtr hwnd)
    {
        var buf = stackalloc char[256];
        var n = GetWindowTextW(hwnd, buf, 256);
        return n > 0 ? new string(buf, 0, n) : "";
    }
}
