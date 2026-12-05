using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ZRGAgent;

/// <summary>許可していない接続を見つけたときの動き（Z-05。appsettings の <c>Mode</c>）。</summary>
public enum ProtectionMode
{
    /// <summary>知らせるだけ（ログ・Exment へ送る）。既定。</summary>
    Detect,

    /// <summary>止める（その IP を Firewall で閉じる・セッションを切る）。知らせもする。</summary>
    Block,
}

public static class ProtectionModes
{
    /// <summary>"Detect"・"Block"（大文字小文字は問わない）。空・ほかの字は Detect（安全側＝勝手に切らない）で、valid が false。</summary>
    public static ProtectionMode Parse(string? text, out bool valid)
    {
        var t = text?.Trim() ?? "";
        if (t.Length == 0 || t.Equals("Detect", StringComparison.OrdinalIgnoreCase))
        {
            valid = true;
            return ProtectionMode.Detect;
        }
        if (t.Equals("Block", StringComparison.OrdinalIgnoreCase))
        {
            valid = true;
            return ProtectionMode.Block;
        }
        valid = false;
        return ProtectionMode.Detect;
    }
}

/// <summary>許可していない接続の種類。</summary>
public enum UnauthorizedKind
{
    /// <summary>つながった（4624 の RDP・LocalSessionManager の 21・25）。</summary>
    Connected,

    /// <summary>つなごうとして失敗した（4625 の RDP）。</summary>
    Attempted,
}

/// <summary>見つけた許可していない接続と、したこと。</summary>
public sealed record GuardFinding(
    RdpSessionEvent Event,
    UnauthorizedKind Kind,
    ProtectionMode Mode,
    bool AddressBlocked,
    bool SessionDisconnected,
    bool ViaGateway = false,
    bool UserMismatch = false)
{
    /// <summary>ログ・Exment に出す、したことの短い文。</summary>
    public string ActionText =>
        Mode == ProtectionMode.Detect
            ? (ViaGateway ? "知らせただけ（Detect。ゲートウェイ経由で、承認のない利用者）"
                : UserMismatch ? "知らせただけ（Detect。承認の利用者と違う）" : "知らせただけ（Detect）")
            : string.Join("・", new[]
            {
                // ゲートウェイの IP を閉じると全員が入れなくなるので閉じない（Z-11。切るのはセッションだけ）
                ViaGateway ? "ゲートウェイ経由なので IP は閉じない" : AddressBlocked ? "Firewall で閉じた" : "Firewall で閉じられなかった",
                Kind == UnauthorizedKind.Connected
                    ? (Event.SessionId > 0 ? (SessionDisconnected ? "セッションを切った" : "セッションを切れなかった") : null)
                    : null,
            }.Where(s => s != null));
}

/// <summary>止める処理。テストでは差しかえる（本物の Firewall・セッションに触らない）。</summary>
public interface IConnectionBlocker
{
    bool BlockAddress(string sourceAddress);
    bool DisconnectSession(int sessionId);
}

/// <summary>本物: Firewall（<see cref="FirewallService.BlockRdpForAddress"/>）と WTSDisconnectSession・WTSLogoffSession（Z-12 の LogoffAndBlock）。</summary>
public sealed partial class ConnectionBlocker(FirewallService firewall, ILogger logger) : IConnectionBlocker, ISessionLogoff
{
    public bool LogoffSession(int sessionId)
    {
        if (WTSLogoffSession(IntPtr.Zero, (uint)sessionId, false)) return true;
        logger.LogError("Session {Id} をログオフできませんでした: {Err}", sessionId,
            new Win32Exception(Marshal.GetLastWin32Error()).Message);
        return false;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSLogoffSession(IntPtr hServer, uint sessionId, [MarshalAs(UnmanagedType.Bool)] bool bWait);

    public bool BlockAddress(string sourceAddress) => firewall.BlockRdpForAddress(sourceAddress);

    public bool DisconnectSession(int sessionId)
    {
        if (WTSDisconnectSession(IntPtr.Zero, (uint)sessionId, false)) return true;
        logger.LogError("Session {Id} を切れませんでした: {Err}", sessionId,
            new Win32Exception(Marshal.GetLastWin32Error()).Message);
        return false;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSDisconnectSession(IntPtr hServer, uint sessionId, [MarshalAs(UnmanagedType.Bool)] bool bWait);
}

/// <summary>
/// 許可していない接続（whitelist・承認にない IP からの RDP）を見つけ、Mode に合わせて知らせる・止める（Z-05）。
/// <paramref name="gateway"/>（Z-11。appsettings の GatewayAddresses）の IP から来た接続は、IP でなく利用者で判定する:
/// whitelist・承認の IP では許さず、<paramref name="isUserApproved"/>（Exment の承認の user_name）が true の利用者だけを許す。
/// <paramref name="isUserApproved"/> が null（スタンドアロン）なら、ゲートウェイから来た接続はすべて許可していないものとする。
/// gateway が空（既定）なら、今までとまったく同じ。
/// <paramref name="approvalUser"/>（Z-12。設定 ApprovalRequiresUser が true のときだけ渡す。既定は null で今までと同じ）は、
/// IP では許した直接の接続（ログオン・再接続）で、ログオンした人が承認の user_name と合うかを返す（<see cref="ApprovalHandler.CheckApprovalUser"/>）。
/// false なら許可していない接続とする（null は IP の判定のまま）。
/// </summary>
public sealed class ConnectionGuard(
    ProtectionMode mode,
    Func<string, bool> isAllowed,
    IConnectionBlocker blocker,
    Action<string>? eventLog,
    ILogger logger,
    GatewayList? gateway = null,
    Func<string, bool>? isUserApproved = null,
    Func<string, string, bool?>? approvalUser = null)
{
    public ProtectionMode Mode => mode;

    /// <summary>
    /// 1 つのイベントが許可していない接続か（純粋な関数）。RDP のイベントで、接続元が IP で、許可していないものだけ。
    /// 接続元が IP でないもの（ローカル・"LOCAL"・"-"・空）は見ない。
    /// </summary>
    public static UnauthorizedKind? Judge(RdpSessionEvent ev, Func<string, bool> isAllowed) =>
        Judge(ev, isAllowed, null, null);

    /// <summary>
    /// <see cref="Judge(RdpSessionEvent, Func{string, bool})"/> に、ゲートウェイの判定（Z-11）を足したもの。
    /// 接続元が <paramref name="gateway"/> に入るなら、<paramref name="isAllowed"/>（IP）は見ず、<paramref name="isUserApproved"/> に
    /// 利用者（<see cref="UserOf"/>）を渡す。null・false なら許可していない。
    /// </summary>
    public static UnauthorizedKind? Judge(RdpSessionEvent ev, Func<string, bool> isAllowed, GatewayList? gateway, Func<string, bool>? isUserApproved)
    {
        UnauthorizedKind? kind = ev.EventType switch
        {
            "LogonSuccess_RDP" or "SessionLogon" or "SessionReconnect" => UnauthorizedKind.Connected,
            "LogonFailed_RDP" => UnauthorizedKind.Attempted,
            _ => null,
        };
        if (kind == null) return null;
        if (!IpRange.TryParseSource(ev.SourceAddress, out _)) return null;
        if (gateway?.Contains(ev.SourceAddress) == true)
        {
            var user = UserOf(ev);
            return user.Length > 0 && isUserApproved?.Invoke(user) == true ? null : kind;
        }
        return isAllowed(ev.SourceAddress) ? null : kind;
    }

    /// <summary>
    /// <see cref="Judge(RdpSessionEvent, Func{string, bool}, GatewayList?, Func{string, bool}?)"/> に、承認の利用者の照合（Z-12 の ApprovalRequiresUser）を足したもの。
    /// IP で許した直接の接続（ログオン・再接続。試み〈4625〉は見ない）で、<paramref name="approvalUser"/> が false を返したら、許可していない接続（<c>userMismatch</c> が true）。
    /// <paramref name="approvalUser"/> が null なら、もとの判定とまったく同じ。
    /// </summary>
    public static UnauthorizedKind? Judge(RdpSessionEvent ev, Func<string, bool> isAllowed, GatewayList? gateway, Func<string, bool>? isUserApproved,
        Func<string, string, bool?>? approvalUser, out bool userMismatch)
    {
        userMismatch = false;
        var kind = Judge(ev, isAllowed, gateway, isUserApproved);
        if (kind != null || approvalUser == null) return kind;
        if (ev.EventType is not ("LogonSuccess_RDP" or "SessionLogon" or "SessionReconnect")) return null;
        if (!IpRange.TryParseSource(ev.SourceAddress, out _) || gateway?.Contains(ev.SourceAddress) == true) return null;
        if (approvalUser(ev.SourceAddress, UserOf(ev)) != false) return null;
        userMismatch = true;
        return UnauthorizedKind.Connected;
    }

    /// <summary>イベントの利用者。4624・4625 はドメインが別の項目なので <c>DOMAIN\user</c> にする（21・25 は User が <c>DOMAIN\user</c>）。</summary>
    public static string UserOf(RdpSessionEvent ev)
    {
        var user = ev.UserName.Trim();
        if (user.Length == 0 || user == "-") return "";
        var domain = ev.UserDomain.Trim();
        return user.Contains('\\') || domain.Length == 0 || domain == "-" ? user : $"{domain}\\{user}";
    }

    public List<GuardFinding> Check(IEnumerable<RdpSessionEvent> events)
    {
        var findings = new List<GuardFinding>();
        foreach (var ev in events)
        {
            if (Judge(ev, isAllowed, gateway, isUserApproved, approvalUser, out var userMismatch) is not { } kind) continue;
            var viaGateway = gateway?.Contains(ev.SourceAddress) == true;

            var blocked = false;
            var disconnected = false;
            if (mode == ProtectionMode.Block)
            {
                // ゲートウェイの IP は閉じない（閉じると承認のある利用者も含めて全員が入れなくなる）。セッションは切る
                if (!viaGateway) blocked = blocker.BlockAddress(ev.SourceAddress);
                if (kind == UnauthorizedKind.Connected && ev.SessionId > 0)
                    disconnected = blocker.DisconnectSession(ev.SessionId);
            }

            var finding = new GuardFinding(ev, kind, mode, blocked, disconnected, viaGateway, userMismatch);
            findings.Add(finding);

            var what = (kind == UnauthorizedKind.Connected ? "許可していない接続" : "許可していない接続の試み") + (viaGateway ? "（ゲートウェイ経由）" : "")
                + (userMismatch ? "（承認の利用者と違う）" : "");
            eventLog?.Invoke($"{what}: {ev.EventType} {ev.UserName} from {ev.SourceAddress} Session={ev.SessionId} → {finding.ActionText}");
            logger.LogWarning("{What}: {Type} {User} from {Addr} (Session {Id}) → {Action}",
                what, ev.EventType, ev.UserName, ev.SourceAddress, ev.SessionId, finding.ActionText);
        }
        return findings;
    }
}
