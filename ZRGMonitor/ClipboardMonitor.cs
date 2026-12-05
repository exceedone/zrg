using System.Diagnostics;
using System.Runtime.InteropServices;
using static ZRGMonitor.NativeMethods;

namespace ZRGMonitor;

/// <summary>クリップボードの中身（読んだもの）。ないものは null。FileGroupDescriptor は FileGroupDescriptorW のバイト列のまま。</summary>
internal sealed record ClipboardSnapshot(string? Text, IReadOnlyList<string>? DropFiles, byte[]? FileGroupDescriptor, string? Owner);

/// <summary>クリップボードを読む部分。テストでは差しかえる。</summary>
internal interface IClipboardSource
{
    /// <summary>読む（ロック中などで読めなければ null）。</summary>
    ClipboardSnapshot? Read();
}

/// <summary>本物: 文字・CF_HDROP は WinForms の Clipboard、FileGroupDescriptorW は Win32 で読む。持ち主は GetClipboardOwner の窓のプロセス。</summary>
internal sealed partial class WindowsClipboardSource : IClipboardSource
{
    public ClipboardSnapshot? Read()
    {
        try
        {
            string? text = null;
            IReadOnlyList<string>? files = null;
            byte[]? fgd = null;
            if (System.Windows.Forms.Clipboard.ContainsText())
                text = System.Windows.Forms.Clipboard.GetText();
            if (System.Windows.Forms.Clipboard.ContainsFileDropList())
                files = System.Windows.Forms.Clipboard.GetFileDropList().Cast<string>().ToList();
            else
                fgd = ReadRaw(FileGroupDescriptor.FormatName);
            return new ClipboardSnapshot(text, files, fgd, Owner());
        }
        catch (Exception ex) when (ex is ExternalException or ThreadStateException or InvalidOperationException)
        {
            return null; // クリップボードがロック中のときは無視
        }
    }

    private static string? Owner()
    {
        var hwnd = GetClipboardOwner();
        if (hwnd == IntPtr.Zero) return null;
        if (GetWindowThreadProcessId(hwnd, out var pid) == 0 || pid == 0) return null;
        try
        {
            using var p = Process.GetProcessById((int)pid);
            return p.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    /// <summary>その形のデータ（HGLOBAL）のバイト列。ない・開けないときは null。RDP の遅れて渡す形でも、ここで手元の PC から名前の一覧が来る（中身は来ない）。</summary>
    private static byte[]? ReadRaw(string format)
    {
        var id = RegisterClipboardFormatW(format);
        if (id == 0 || !IsClipboardFormatAvailable(id)) return null;
        for (var attempt = 0; ; attempt++)
        {
            if (OpenClipboard(IntPtr.Zero)) break;
            if (attempt == 4) return null;
            Thread.Sleep(20);
        }
        try
        {
            var h = GetClipboardData(id);
            if (h == IntPtr.Zero) return null;
            var size = (long)(ulong)GlobalSize(h);
            if (size <= 0 || size > 64L * 1024 * 1024) return null;
            var p = GlobalLock(h);
            if (p == IntPtr.Zero) return null;
            try
            {
                var buf = new byte[size];
                Marshal.Copy(p, buf, 0, buf.Length);
                return buf;
            }
            finally
            {
                GlobalUnlock(h);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetClipboardOwner();

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormatW(string lpszFormat);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(IntPtr hWndNewOwner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetClipboardData(uint uFormat);

    [LibraryImport("kernel32.dll")]
    private static partial UIntPtr GlobalSize(IntPtr hMem);

    [LibraryImport("kernel32.dll")]
    private static partial IntPtr GlobalLock(IntPtr hMem);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(IntPtr hMem);
}

/// <summary>
/// クリップボードが変わったときに書く。clipboard.log はいままでどおり（文字の先頭・ファイルの名前）に、仮想のファイル（VFILES）を足した。
/// ファイルのコピーの記録（filecopy.log。Z-09）は <see cref="FileCopyRecorder"/> に渡す。
/// </summary>
internal sealed class ClipboardRecorder(TextWriter clipboardLog, FileCopyRecorder? fileCopy, IClock clock)
{
    public void OnChanged(ClipboardSnapshot s)
    {
        var time = clock.Now.ToString("HH:mm:ss.fff");
        var virtualFiles = s.DropFiles == null && s.FileGroupDescriptor != null ? FileGroupDescriptor.Parse(s.FileGroupDescriptor) : null;
        if (s.Text != null)
        {
            var preview = s.Text.Length > 200 ? s.Text[..200] + "..." : s.Text;
            preview = preview.Replace("\r", "\\r").Replace("\n", "\\n").Replace("\t", "\\t");
            clipboardLog.WriteLine($"{time}\tTEXT\t{preview}");
        }
        else if (s.DropFiles is { Count: > 0 } files)
        {
            clipboardLog.WriteLine($"{time}\tFILES\t{string.Join(", ", files.Take(10))}");
        }
        else if (virtualFiles is { Count: > 0 })
        {
            clipboardLog.WriteLine($"{time}\tVFILES\t{string.Join(", ", virtualFiles.Take(10).Select(f => f.Name))}");
        }

        if (fileCopy == null) return;
        if (s.DropFiles is { Count: > 0 } drop) fileCopy.OnDropFiles(drop);
        else if (virtualFiles is { Count: > 0 }) fileCopy.OnVirtualFiles(virtualFiles, s.Owner);
    }
}

internal sealed class ClipboardWatcher : System.Windows.Forms.NativeWindow, IDisposable
{
    private readonly TextWriter _writer;
    private readonly IClipboardSource _source;
    private readonly ClipboardRecorder _recorder;

    /// <summary><paramref name="writer"/> は clipboard.log（Z-10 からはパイプでサービスに送る <see cref="RecordLogWriter"/>）。</summary>
    public ClipboardWatcher(TextWriter writer, FileCopyRecorder? fileCopy = null, IClipboardSource? source = null)
    {
        _writer = writer;
        _source = source ?? new WindowsClipboardSource();
        _recorder = new ClipboardRecorder(writer, fileCopy, SystemClock.Instance);
        CreateHandle(new System.Windows.Forms.CreateParams());
        AddClipboardFormatListener(Handle);
    }

    protected override void WndProc(ref System.Windows.Forms.Message m)
    {
        if (m.Msg == WM_CLIPBOARDUPDATE)
        {
            try
            {
                if (_source.Read() is { } snapshot) _recorder.OnChanged(snapshot);
            }
            catch (Exception ex) when (ex is IOException or ExternalException or InvalidOperationException)
            {
                // 記録できなくても、クリップボードの窓は止めない
            }
        }
        base.WndProc(ref m);
    }

    public void Dispose()
    {
        RemoveClipboardFormatListener(Handle);
        DestroyHandle();
        _writer.Dispose();
    }
}

/// <summary>持ちこみを見るフォルダーの FileSystemWatcher（下のフォルダーも。できた・名前を変えたファイル）。</summary>
internal sealed partial class PasteFolderWatcher : IDisposable
{
    private readonly List<FileSystemWatcher> _watchers = [];

    public IReadOnlyList<string> Folders { get; }

    public PasteFolderWatcher(IReadOnlyList<string> folders, Action<string> onCreated)
    {
        var ok = new List<string>();
        foreach (var folder in folders)
        {
            try
            {
                var w = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName,
                    InternalBufferSize = 64 * 1024,
                };
                w.Created += (_, e) => onCreated(e.FullPath);
                w.Renamed += (_, e) => onCreated(e.FullPath);
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
                ok.Add(folder);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // 見られないフォルダーは飛ばす
            }
        }
        Folders = ok;
    }

    /// <summary>その利用者のデスクトップ・ドキュメント・ダウンロード（既定で見るもの）。</summary>
    public static IEnumerable<string?> DefaultFolders()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        yield return DownloadsFolder();
    }

    private static readonly Guid FolderIdDownloads = new("374DE290-123F-4565-9164-39C4925E467B");

    private static string? DownloadsFolder()
    {
        if (SHGetKnownFolderPath(in FolderIdDownloads, 0, IntPtr.Zero, out var p) == 0 && p != IntPtr.Zero)
        {
            try { return Marshal.PtrToStringUni(p); }
            finally { Marshal.FreeCoTaskMem(p); }
        }
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return profile.Length == 0 ? null : Path.Combine(profile, "Downloads");
    }

    [LibraryImport("shell32.dll")]
    private static partial int SHGetKnownFolderPath(in Guid rfid, uint dwFlags, IntPtr hToken, out IntPtr ppszPath);

    public void Dispose()
    {
        foreach (var w in _watchers) w.Dispose();
        _watchers.Clear();
    }
}
