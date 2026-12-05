using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ZRGAgent;

internal static partial class SessionLauncher
{
    private static readonly Dictionary<int, Process> s_monitors = new();

    /// <summary>
    /// ZRGMonitor のコマンドライン。記録はファイルに書かず、<paramref name="pipeName"/> のパイプでサービスに送る（Z-10 の 2 段目）。
    /// <paramref name="noticeArgument"/> は <see cref="RecordingNotice.EncodeArgument"/>、<paramref name="fileCopyArgument"/> は
    /// <see cref="FileCopySettings.Encode"/>（どちらも base64 なので引用符は要らない。Z-09 の設定は空なら付けない）。
    /// </summary>
    public static string MonitorCommandLine(string monitorExePath, int sessionId, string pipeName, int captureIntervalSec, string noticeArgument,
        string fileCopyArgument = "") =>
        $"\"{monitorExePath}\" {sessionId} {pipeName} {captureIntervalSec} {noticeArgument}" + (fileCopyArgument.Length > 0 ? " " + fileCopyArgument : "");

    /// <summary>そのセッションの利用者の SID（記録のパイプに書くのを許す相手）。取れなければ null。</summary>
    public static SecurityIdentifier? GetSessionUserSid(int sessionId, ILogger logger)
    {
        if (!WTSQueryUserToken((uint)sessionId, out var token))
        {
            logger.LogWarning("Session {Id} のユーザートークン取得に失敗: {Err}",
                sessionId, new Win32Exception(Marshal.GetLastWin32Error()).Message);
            return null;
        }
        try
        {
            using var identity = new WindowsIdentity(token);
            return identity.User;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>ZRGMonitor を確かめの形で起動する印（はじめの引数）。</summary>
    public const string LogonVerifyArgument = "--logon-verify";

    /// <summary>
    /// ログオンの確かめ（Z-12 の (b)）の窓のコマンドライン。ZRGMonitor を確かめの形で起動する（記録はしない。<paramref name="pipeName"/> で 6 桁をサービスに渡すだけ）。
    /// </summary>
    public static string LogonVerifyCommandLine(string monitorExePath, int sessionId, string pipeName) =>
        $"\"{monitorExePath}\" {LogonVerifyArgument} {sessionId} {pipeName}";

    public static bool LaunchMonitor(int sessionId, string monitorExePath, string pipeName, int captureIntervalSec, string noticeArgument,
        string fileCopyArgument, ILogger logger)
    {
        lock (s_monitors)
        {
            if (s_monitors.TryGetValue(sessionId, out var existing) && !existing.HasExited)
            {
                logger.LogInformation("Session {Id} の Monitor は既に起動中", sessionId);
                return true;
            }
        }
        return LaunchAsUser(sessionId, MonitorCommandLine(monitorExePath, sessionId, pipeName, captureIntervalSec, noticeArgument, fileCopyArgument),
            s_monitors, "Monitor", logger);
    }

    private static readonly Dictionary<int, Process> s_verifiers = new();

    /// <summary>ログオンの確かめの窓を、そのセッションの利用者の権限で起動する（前の窓が残っていれば止めてから）。</summary>
    public static bool LaunchLogonVerify(int sessionId, string monitorExePath, string pipeName, ILogger logger)
    {
        StopLogonVerify(sessionId, logger);
        return LaunchAsUser(sessionId, LogonVerifyCommandLine(monitorExePath, sessionId, pipeName), s_verifiers, "確認のウィンドウ", logger);
    }

    public static void StopLogonVerify(int sessionId, ILogger logger) => Stop(s_verifiers, sessionId, "確認のウィンドウ", logger);

    private static bool LaunchAsUser(int sessionId, string args, Dictionary<int, Process> table, string label, ILogger logger)
    {
        var token = IntPtr.Zero;
        var envBlock = IntPtr.Zero;
        try
        {
            if (!WTSQueryUserToken((uint)sessionId, out token))
            {
                logger.LogWarning("Session {Id} のユーザートークン取得に失敗: {Err}",
                    sessionId, new Win32Exception(Marshal.GetLastWin32Error()).Message);
                return false;
            }

            if (!CreateEnvironmentBlock(out envBlock, token, false))
                envBlock = IntPtr.Zero;

            var si = new STARTUPINFOW { cb = Marshal.SizeOf<STARTUPINFOW>() };
            si.lpDesktop = Marshal.StringToHGlobalUni(@"winsta0\default");

            var flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;

            if (!CreateProcessAsUserW(token, null, args, IntPtr.Zero, IntPtr.Zero,
                    false, flags, envBlock, null, ref si, out var pi))
            {
                logger.LogError("Session {Id} で {Label} の起動に失敗: {Err}",
                    sessionId, label, new Win32Exception(Marshal.GetLastWin32Error()).Message);
                Marshal.FreeHGlobal(si.lpDesktop);
                return false;
            }

            Marshal.FreeHGlobal(si.lpDesktop);
            CloseHandle(pi.hThread);

            var proc = Process.GetProcessById((int)pi.dwProcessId);
            CloseHandle(pi.hProcess);
            lock (table) { table[sessionId] = proc; }

            logger.LogInformation("Session {Id} で {Label} を起動しました (PID {Pid})",
                sessionId, label, pi.dwProcessId);
            return true;
        }
        finally
        {
            if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
            if (token != IntPtr.Zero) CloseHandle(token);
        }
    }

    public static void StopMonitor(int sessionId, ILogger logger) => Stop(s_monitors, sessionId, "Monitor", logger);

    private static void Stop(Dictionary<int, Process> table, int sessionId, string label, ILogger logger)
    {
        lock (table)
        {
            if (!table.Remove(sessionId, out var proc)) return;
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill();
                    logger.LogInformation("Session {Id} の {Label} を停止しました", sessionId, label);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
            {
                // もう終わっていた
            }
            proc.Dispose();
        }
    }

    public static void StopAllMonitors(ILogger logger)
    {
        foreach (var (table, label) in new[] { (s_monitors, "Monitor"), (s_verifiers, "確認のウィンドウ") })
        {
            lock (table)
            {
                foreach (var (sid, proc) in table)
                {
                    try
                    {
                        if (!proc.HasExited) proc.Kill();
                    }
                    catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
                    {
                        // もう終わっていた
                    }
                    proc.Dispose();
                    logger.LogInformation("Session {Id} の {Label} を停止しました", sid, label);
                }
                table.Clear();
            }
        }
    }

    public static List<(int SessionId, string UserName)> GetActiveSessions(ILogger logger)
    {
        var sessions = new List<(int, string)>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var pSessions, out var count))
        {
            logger.LogWarning("セッション一覧の取得に失敗");
            return sessions;
        }

        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFO>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFO>(pSessions + i * size);
                // Active なユーザーセッションのみ（Session 0 はサービス）
                if (info.State == WTS_CONNECTSTATE_CLASS.WTSActive && info.SessionId > 0)
                {
                    var userName = "";
                    if (WTSQuerySessionInformationW(IntPtr.Zero, (uint)info.SessionId, 5 /* WTSUserName */, out var pName, out _))
                    {
                        userName = Marshal.PtrToStringUni(pName) ?? "";
                        WTSFreeMemory(pName);
                    }
                    sessions.Add((info.SessionId, userName));
                }
            }
        }
        finally
        {
            WTSFreeMemory(pSessions);
        }

        return sessions;
    }

    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint CREATE_NO_WINDOW = 0x08000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct STARTUPINFOW
    {
        public int cb;
        public IntPtr lpReserved;
        public IntPtr lpDesktop;
        public IntPtr lpTitle;
        public int dwX, dwY, dwXSize, dwYSize;
        public int dwXCountChars, dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessAsUserW(
        IntPtr hToken, string? lpApplicationName, string lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment,
        string? lpCurrentDirectory, ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken,
        [MarshalAs(UnmanagedType.Bool)] bool bInherit);

    [LibraryImport("userenv.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr hObject);

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSEnumerateSessionsW(IntPtr hServer, uint Reserved, uint Version,
        out IntPtr ppSessionInfo, out int pCount);

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformationW(IntPtr hServer, uint SessionId, int WTSInfoClass,
        out IntPtr ppBuffer, out uint pBytesReturned);

    [LibraryImport("wtsapi32.dll")]
    private static partial void WTSFreeMemory(IntPtr pMemory);

    private enum WTS_CONNECTSTATE_CLASS
    {
        WTSActive,
        WTSConnected,
        WTSConnectQuery,
        WTSShadow,
        WTSDisconnected,
        WTSIdle,
        WTSListen,
        WTSReset,
        WTSDown,
        WTSInit,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }
}
