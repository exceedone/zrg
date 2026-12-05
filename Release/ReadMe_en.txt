========================================================================

Agent for monitoring, controlling and recording RDP

Zero-trust RDP Guard (ZRG)  ver 0.9.0 (beta)

Software production and sales: Exceed One Co., Ltd.

========================================================================

This document explains "Zero-trust RDP Guard" ("ZRG"), how to use it,
and other important information.
For the latest information, see the website of Exceed One Co., Ltd.
("Exceed One").

ZRG is a beta version. Before using it in a real environment, try it on
a test PC (such as a virtual machine).


------------------------------------------------------------------------
Table of contents
------------------------------------------------------------------------

1. Overview
2. System requirements
3. License
4. Install
5. Uninstall
6. Settings
7. Notice to the people being recorded
8. Contact
9. Others
10. Update history


------------------------------------------------------------------------
1. Overview
------------------------------------------------------------------------

ZRG is an agent for Windows PCs and servers that accept RDP (Remote
Desktop) connections. It runs as a Windows service (ZRGAgent) and
monitors, controls and records RDP and local sessions.

[Features]

 - Monitors RDP sessions (logon, connect, disconnect, etc.)
 - Accepts RDP only from allowed IP addresses (ZRG opens and closes
   Windows Firewall rules)
   - Standalone: a file listing the allowed IP addresses (whitelist.txt)
   - With Exment: IP addresses and expiry approved in Exment (closed when
     the approval expires). A "connect now" approval of Exment is closed
     when nobody logs on by its start limit (15 minutes by default)
 - Unauthorized connections are reported (Detect) or blocked (Block)
 - Checks right after an RDP logon that it is the user, by the 6 digits
   of an authenticator app (with Exment; off by default). When it fails,
   reported (Detect) or disconnected (Block)
 - Checks this PC's RDP settings for policy violations (e.g. NLA turned
   off) by reading them only, and reports them
 - Limits on connection time (allowed hours and maximum session length;
   no limits by default)
 - Session recording (screen captures, keystrokes, clipboard, file
   copies; off by default). In password fields, keystrokes are not kept,
   only their count. For file copies, only name, size and SHA-256 are
   kept, not the contents.
 - Protected records (users being recorded cannot read or delete their
   own records; a hash chain shows whether records were deleted or
   changed)

To use ZRG with Exment, the Exment plugin (ExmentZRG) is needed on the
Exment side. ExmentZRG is not included in this zip (it is distributed as
a separate zip).


------------------------------------------------------------------------
2. System requirements
------------------------------------------------------------------------

OS
  - 64-bit Windows (x64)

.NET
  This zip does not include the .NET runtime. The PC needs both of:
  - .NET 10 Runtime (Microsoft.NETCore.App 10.0) ... used by the service
    (ZRGAgent)
  - .NET 10 Desktop Runtime (Windows Desktop Runtime,
    Microsoft.WindowsDesktop.App 10.0) ... used by the recorder (ZRGMonitor,
    which uses Windows Forms and WPF)
  * Installing ".NET Desktop Runtime 10" (Windows x64) from
    https://dotnet.microsoft.com/download/dotnet/10.0 installs both.
  * To check, run "dotnet --list-runtimes" in PowerShell.

Permissions
  - Install, uninstall and settings are done in PowerShell as administrator.

Exment (when used)
  - Install ExmentZRG (separate zip) in Exment and prepare an API key.


------------------------------------------------------------------------
3. License
------------------------------------------------------------------------

ZRG is open source software under the Apache License 2.0 (see LICENSE).
The Exment plugins (exment-plugin) are under the GNU GPL version 3.
NOTICE lists the licenses of the third-party software shipped with ZRG.

ZRG is a beta version and is provided without warranty, as the license says.
For deployment help, paid support or the hosted Exment service, contact
Exceed One.


------------------------------------------------------------------------
4. Install
------------------------------------------------------------------------

  1. Extract the zip (a folder zrg_0_9_0 is created).
  2. In PowerShell as administrator, go to the extracted folder and run:
       Get-ChildItem -Recurse | Unblock-File
       powershell -ExecutionPolicy Bypass -File .\tools\install.ps1
     (This unblocks the files downloaded from the internet and allows the
     script for this run only.)
  3. The files are placed in C:\ZRG, and the service ZRGAgent (automatic
     start) is registered and started.

  - To use another folder, add -InstallDir:
       powershell -ExecutionPolicy Bypass -File .\tools\install.ps1 -InstallDir D:\ZRG
  - If appsettings.json already exists in the folder, it is not
    overwritten (your settings and protected token are kept). Use the
    same steps to update to a new version (the service is stopped and
    replaced).
  - Allow only administrators and SYSTEM to read C:\ZRG.


------------------------------------------------------------------------
5. Uninstall
------------------------------------------------------------------------

  In PowerShell as administrator, run from the extracted folder:
       powershell -ExecutionPolicy Bypass -File .\tools\uninstall.ps1

  - Stops and removes the service ZRGAgent, re-enables the Windows
    "Remote Desktop" inbound rules that ZRG disabled, removes ZRG's
    firewall rules (ZRG-RDP-*), and deletes C:\ZRG.
  - To keep the records and logs (C:\ZRG\logs), add -KeepLogs.
  - If you installed with -InstallDir, add the same -InstallDir.


------------------------------------------------------------------------
6. Settings
------------------------------------------------------------------------

Settings are in the "ZRG" section of C:\ZRG\appsettings.json. After
changing them, run "Restart-Service ZRGAgent" in PowerShell as
administrator.

[Main settings]
  ExmentApiUrl            URL of the Exment API. Empty: no Exment
                          (standalone)
  ExmentApiTokenProtected Exment API token (protected). Written by
                          set-token.ps1 (below)
  RdpPort                 RDP port (default 3389)
  AutoBlockOnStart        true: at start, disables the Windows "Remote
                          Desktop" inbound rules and lets only allowed IP
                          addresses in (default false). Restored when the
                          service stops
  Mode                    For unauthorized connections: Detect (report
                          only, default) or Block (close the IP address
                          and disconnect the session)
  ApprovalRequiresUser    true: a connection from an approved IP address is
                          unauthorized when the user who logged on is not
                          the user of the approval (default false: judged
                          by IP address only, as before. Exment only)
  LogonVerification       The check right after a logon. Off (default: no
                          check) or Totp (at each RDP logon and reconnect,
                          a window asks for the 6 digits of an
                          authenticator app, checked by Exment; the secret
                          stays in Exment, never on this PC. Exment only.
                          The app is registered on the Exment page "ZRG:
                          connect now"). Asked also for connections from
                          whitelisted IP addresses. Fails after 5 wrong
                          codes or when the time runs out. When Exment
                          cannot be reached: Detect lets the user in and
                          records it, Block does not (whitelisted IP
                          addresses and exempt users are let in)
  LogonVerificationSeconds  Seconds to wait for the check (default 60,
                          15 to 600)
  LogonVerificationExemptUsers  Users or groups not asked (separated by
                          commas; for maintenance)
  LogonVerificationFailAction  What Block does when the check fails:
                          Disconnect (default, the same disconnect as
                          Block today) or LogoffAndBlock (log off and close
                          the source IP address)
  GatewayAddresses        IP addresses / CIDRs of the RDP gateway (such as
                          RD Gateway), separated by commas. Empty: no
                          change (default). Connections from these
                          addresses are judged by user, not by IP address
                          (only users with an Exment approval are allowed;
                          in standalone mode all of them are treated as
                          unauthorized), and RDP is opened to the gateway.
                          If RDP is also open to other addresses, policy
                          violation P-07 is reported (not fixed)
  PolicyCheckIntervalMinutes  Interval of the policy check (minutes,
                          default 60)
  EnableMonitor           true: record sessions (default false)
  MonitorOutputDir        Folder for records and logs (default C:\ZRG\logs)
  CaptureIntervalSeconds  Screen capture interval (seconds, default 10;
                          kept only when the screen changed)
  RecordRetentionDays, RecordMaxTotalMB
                          Days to keep records (default 90), total size
                          limit in MB (default 10240)
  RecordingNoticeTitle, RecordingNoticeMessage
                          Title and text of the recording notice (empty:
                          default text; see 7.)
  AllowedHours, MaxSessionMinutes
                          Allowed hours (e.g. Mon-Fri 08:00-20:00), maximum
                          session length (minutes). Empty / 0: no limit
  TimeLimitExemptUsers    Users and groups not limited by time (for
                          maintenance)

[Allowed IP addresses (standalone)]
  When ExmentApiUrl is empty, write the allowed IP addresses in
  C:\ZRG\whitelist.txt (the folder above MonitorOutputDir), one per line
  (IPv4, IPv6 or CIDR; lines starting with # are comments). Entries that
  open to everyone, such as "any" or "/0", are rejected.
  Before setting Mode to Block, add the IP address you use yourself
  (otherwise your own connection is disconnected too).

[Exment API token]
  Do not write the token in appsettings.json as plain text. Write it with
  the following (the input is not shown on the screen):
       powershell -ExecutionPolicy Bypass -File .\tools\set-token.ps1
       Restart-Service ZRGAgent
  - The token is protected with Windows DPAPI (for this PC) and written to
    ExmentApiTokenProtected. A copy of appsettings.json on another PC
    cannot be used (write the token again on that PC).
  - If ZRG is installed elsewhere, add -ConfigPath D:\ZRG\appsettings.json.


------------------------------------------------------------------------
7. Notice to the people being recorded
------------------------------------------------------------------------

  - When EnableMonitor is true, before recording a session (screen,
    keystrokes, clipboard, file copies) ZRG shows a notice window on that
    session's screen (topmost, closed with OK).
  - If the window cannot be shown or there is no text, nothing is
    recorded.
  - Recording starts when the window is shown (it does not wait for OK).
    There is no "do not agree" choice.
  - The text can be changed with RecordingNoticeTitle and
    RecordingNoticeMessage (use \n for a line break). When empty, the
    default text (in Japanese) is shown.
  - Showing and closing the notice are logged in notice.log in the record
    folder (session_<number>_<date and time>).
  - Before turning recording on, tell the people being recorded that they
    are recorded and why.


------------------------------------------------------------------------
8. Contact
------------------------------------------------------------------------
For inquiries about ZRG, see the Exceed One website.

Software production and sales: Exceed One Co., Ltd.

[Website]
https://exceedone.co.jp/


------------------------------------------------------------------------
9. Others
------------------------------------------------------------------------

Company names and product names in this document are trademarks or
registered trademarks of their respective owners.


------------------------------------------------------------------------
10. Update history
------------------------------------------------------------------------
ver 0.9.0 (not released yet)
  - First beta version
