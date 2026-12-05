using System.Security.AccessControl;
using System.Security.Principal;

namespace ZRGAgent;

/// <summary>
/// 記録（session_* のフォルダーと events_*.log）の権限（Z-10 の 2 段目）。SYSTEM と Administrators だけがさわれる。
/// 上のフォルダーからの継承は切る（既定の C:\ZRG\logs は C:\ の継承で Authenticated Users に「変更」があるため）。
/// 記録されている利用者は、読めず・消せず・変えられない。管理者からは守れない（消せる）ので、それは manifest の鎖で見つける。
/// </summary>
public static class RecordAcl
{
    public static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    public static readonly SecurityIdentifier AdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public static DirectorySecurity DirectorySecurity()
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        return sec;
    }

    public static FileSecurity FileSecurity()
    {
        var sec = new FileSecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(AdministratorsSid, FileSystemRights.FullControl, AccessControlType.Allow));
        return sec;
    }

    /// <summary>フォルダーを、はじめから SYSTEM・Administrators だけの権限で作る（作ってから変えるあいだの隙をつくらない）。あれば権限を付けなおす。</summary>
    public static DirectoryInfo CreateProtectedDirectory(string path)
    {
        var info = new DirectoryInfo(path);
        if (info.Exists) info.SetAccessControl(DirectorySecurity());
        else info.Create(DirectorySecurity());
        return info;
    }

    /// <summary>ファイルの権限を SYSTEM・Administrators だけにする（events_*.log。上のフォルダーは利用者が書ける場所かもしれないため）。</summary>
    public static void ProtectFile(string path) => new FileInfo(path).SetAccessControl(FileSecurity());
}
