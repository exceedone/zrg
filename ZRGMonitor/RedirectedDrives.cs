using System.Runtime.InteropServices;

namespace ZRGMonitor;

/// <summary>そのセッションで見えるリダイレクトのドライブ（\\tsclient\&lt;名前&gt;）。テストでは差しかえる。</summary>
internal interface IRedirectedDriveSource
{
    /// <summary>見えるもの（<c>\\tsclient\C</c> の形）。読めないときは null。</summary>
    IReadOnlyList<string>? List();
}

/// <summary>
/// 本物: RDP のネットワークのプロバイダー（\\tsclient）の共有を WNetOpenEnum で数える（<c>net view \\tsclient</c> と同じ）。
/// 数えられないときは、ドライブの文字（A〜Z）を 1 つずつ確かめる。RDP のセッションでないときは数えない（\\tsclient の名前を探しに行って待たないように）。
/// </summary>
internal sealed partial class TsClientDriveSource : IRedirectedDriveSource
{
    public const string Root = @"\\tsclient";

    public IReadOnlyList<string>? List()
    {
        if (!System.Windows.Forms.SystemInformation.TerminalServerSession) return [];
        return Enumerate() ?? Probe();
    }

    private static List<string> Probe()
    {
        var list = new List<string>();
        for (var c = 'A'; c <= 'Z'; c++)
        {
            var path = $@"{Root}\{c}";
            try
            {
                if (Directory.Exists(path)) list.Add(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
        return list;
    }

    private const int RESOURCE_GLOBALNET = 2;
    private const int RESOURCETYPE_DISK = 1;
    private const int NO_ERROR = 0;
    private const int ERROR_MORE_DATA = 234;
    private const int ERROR_NO_MORE_ITEMS = 259;

    [StructLayout(LayoutKind.Sequential)]
    private struct NETRESOURCEW
    {
        public int dwScope;
        public int dwType;
        public int dwDisplayType;
        public int dwUsage;
        public IntPtr lpLocalName;
        public IntPtr lpRemoteName;
        public IntPtr lpComment;
        public IntPtr lpProvider;
    }

    private static unsafe List<string>? Enumerate()
    {
        var remote = Marshal.StringToHGlobalUni(Root);
        try
        {
            var container = new NETRESOURCEW { dwScope = RESOURCE_GLOBALNET, dwType = RESOURCETYPE_DISK, lpRemoteName = remote };
            if (WNetOpenEnumW(RESOURCE_GLOBALNET, RESOURCETYPE_DISK, 0, &container, out var handle) != NO_ERROR) return null;
            try
            {
                var list = new List<string>();
                var size = 16 * 1024;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    while (true)
                    {
                        var count = -1;
                        var bufSize = size;
                        var rc = WNetEnumResourceW(handle, ref count, buffer, ref bufSize);
                        if (rc == ERROR_NO_MORE_ITEMS) break;
                        if (rc == ERROR_MORE_DATA)
                        {
                            Marshal.FreeHGlobal(buffer);
                            size = Math.Max(bufSize, size * 2);
                            buffer = Marshal.AllocHGlobal(size);
                            continue;
                        }
                        if (rc != NO_ERROR) return list.Count > 0 ? list : null;
                        for (var i = 0; i < count; i++)
                        {
                            var nr = Marshal.PtrToStructure<NETRESOURCEW>(buffer + i * Marshal.SizeOf<NETRESOURCEW>());
                            var name = Marshal.PtrToStringUni(nr.lpRemoteName);
                            if (!string.IsNullOrEmpty(name)) list.Add(name);
                        }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
                return list;
            }
            finally
            {
                WNetCloseEnum(handle);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(remote);
        }
    }

    [LibraryImport("mpr.dll")]
    private static unsafe partial int WNetOpenEnumW(int dwScope, int dwType, int dwUsage, NETRESOURCEW* lpNetResource, out IntPtr lphEnum);

    [LibraryImport("mpr.dll")]
    private static partial int WNetEnumResourceW(IntPtr hEnum, ref int lpcCount, IntPtr lpBuffer, ref int lpBufferSize);

    [LibraryImport("mpr.dll")]
    private static partial int WNetCloseEnum(IntPtr hEnum);
}

/// <summary>
/// リダイレクトのドライブの一覧を filecopy.log に書く（Z-09。設計メモ の 4 章）。はじめ（つないだとき。なくても「なし」と書く）と、
/// 変わったとき（つなぎ直して、手元の PC のドライブが変わったなど）だけ。中を通るファイルの一つずつは記録しない。
/// </summary>
internal sealed class RedirectedDriveRecorder(IRedirectedDriveSource source, IClock clock, TextWriter log)
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(60);
    private List<string>? _last;

    /// <summary>確かめる。書いたら true。</summary>
    public bool Check()
    {
        var current = source.List();
        if (current == null) return false;
        var sorted = current.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        lock (this)
        {
            if (_last != null && _last.SequenceEqual(sorted, StringComparer.OrdinalIgnoreCase)) return false;
            _last = sorted;
        }
        log.WriteLine(FileCopyLog.Format(new DriveRedirectionEntry(clock.Now, sorted)));
        return true;
    }
}
