using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ZRGMonitor;

/// <summary>
/// ファイルを、最終アクセス日時を変えずに読む（ファイルのコピーの記録で SHA-256 を計算するとき）。
/// ハンドルに <c>SetFileTime</c> で最終アクセス日時として 0xFFFFFFFF_FFFFFFFF を渡すと、
/// そのハンドルでの操作では最終アクセス日時を更新しない（Windows の SetFileTime の説明のとおり）。
/// 属性を書く権限がない（または失敗した）ときは、ふつうに読む。
/// </summary>
internal static class QuietRead
{
    private const uint GenericRead = 0x80000000;
    private const uint FileWriteAttributes = 0x00000100;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, FileShare dwShareMode,
        IntPtr lpSecurityAttributes, FileMode dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileTime(SafeFileHandle hFile, IntPtr lpCreationTime, ref long lpLastAccessTime, IntPtr lpLastWriteTime);

    /// <summary>読むだけで開く。<paramref name="options"/> の値は CreateFile のフラグと同じ（SequentialScan・Asynchronous など）。</summary>
    public static FileStream OpenRead(string path, int bufferSize, FileOptions options)
    {
        const FileShare share = FileShare.ReadWrite | FileShare.Delete;
        var handle = CreateFileW(path, GenericRead | FileWriteAttributes, share, IntPtr.Zero, FileMode.Open, (uint)options, IntPtr.Zero);
        if (!handle.IsInvalid)
        {
            long keep = -1;     // 0xFFFFFFFF_FFFFFFFF: このハンドルでは最終アクセス日時を変えない
            if (SetFileTime(handle, IntPtr.Zero, ref keep, IntPtr.Zero))
                return new FileStream(handle, FileAccess.Read, bufferSize, (options & FileOptions.Asynchronous) != 0);
            handle.Dispose();
        }
        else
        {
            handle.Dispose();
        }
        // 属性を書けない（読むだけの権限・共有の設定など）: ふつうに開く
        return new FileStream(path, FileMode.Open, FileAccess.Read, share, bufferSize, options);
    }
}
