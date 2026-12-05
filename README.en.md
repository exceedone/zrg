# ZRG (Zero-trust RDP Guard)

[日本語](README.md)

> **This is a beta release.** Behaviour and setting names may change before 1.0. Try it in a test environment before using it in production. ZRG is provided without warranty, as stated in the license.

ZRG is an open-source Windows agent that limits RDP (Remote Desktop) connections to Windows PCs and servers to **approved people and approved times**, and records what happens inside the session.

- **Keeps the RDP port closed and opens it only for approved IP addresses** (Windows Firewall). Approvals come from an allow-list file (standalone) or from an [Exment](https://exment.net/) workflow (Exment integration).
- **Closes the port again when the approval expires.** Session time and time-of-day limits, and a start-by deadline ("connect now").
- **Detects or blocks unauthorized connections** (Detect / Block mode), including connections through an RD Gateway.
- **Verification right after logon** with an authenticator app (6-digit TOTP). The TOTP secret stays in Exment, not on the PC.
- **Records the session**: screen (only when it changes), keystrokes (only the number of characters in password fields), clipboard and file copies. Records are chained with hashes so that tampering can be detected.
- **ZRG Vault** (work in progress): keeps connection credentials encrypted with a per-PC key.

## Notify people before you record them

ZRG can record the **screen, keystrokes, clipboard and file copies** of RDP sessions. When you use it on employees' or contractors' PCs, **tell the people who will be recorded, before you start, what is recorded, why, how long it is kept and who can see it.** Depending on your country or region, laws on privacy, labour or the secrecy of communications may require you to put this in your work rules or internal policies, or to obtain consent.

ZRG shows a notice window on the user's screen at the start of every recorded session (and does not record if it cannot show it). Prior notice and internal rules remain the responsibility of the organization using ZRG.

## Contents

| Folder | Contents | License |
|---|---|---|
| `ZRGAgent/` | Windows service: watches RDP sessions, opens and closes Windows Firewall rules, applies approvals, receives and stores records, sends them to Exment | Apache-2.0 |
| `ZRGMonitor/` | Recorder that runs inside the session (screen, keystrokes, clipboard, file copies, recording notice, logon verification window) | Apache-2.0 |
| `ZRGVault/` | ZRG Vault crypto parts (work in progress) | Apache-2.0 |
| `ZRG.Tests/` | Tests (xUnit) | Apache-2.0 |
| `exment-plugin/` | Exment plugins (record storage, approvals, logon verification, "connect now" page) | **GPL-3.0** |
| `tools/` | PowerShell scripts to install, uninstall and store the Exment API token securely | Apache-2.0 |
| `Release/` | Script that builds the release zip | Apache-2.0 |
| `docs/reference.md` | Detailed description of each feature and setting (Japanese) | Apache-2.0 |

## Requirements

- 64-bit Windows (x64) on the machine that accepts RDP
- To install from source: the **.NET 10 SDK** (`tools\install.ps1` builds ZRG). The service then runs on the .NET 10 Runtime and Windows Desktop Runtime, which the SDK includes.
- Administrator rights to install, uninstall and configure
- For Exment integration: Exment with the `exment-plugin` plugins installed

## Build and test

```powershell
dotnet build ZRG.slnx -c Release
dotnet test ZRG.slnx
# Exment plugins (PHP 8.2 or later)
php exment-plugin/tests/ConnectNowTest.php
php exment-plugin/tests/GatewayIngestTest.php
php exment-plugin/tests/LogonTotpTest.php
```

- Requires the .NET 10 SDK (`net10.0-windows`, `win-x64`). The solution is `ZRG.slnx` (the new format).
- Tests never touch the real firewall, registry, event log or sessions. IP addresses in tests are documentation ranges (`192.0.2.0/24` and so on); accounts are fictional (`CONTOSO\taro` and so on).

## Install (for evaluation)

1. Download the source code of the latest release from [Releases](https://github.com/exceedone/zrg/releases) (or clone the repository) and extract it.
2. Open **PowerShell as administrator** in the extracted folder and run:

   ```powershell
   Get-ChildItem -Recurse | Unblock-File                              # only for a downloaded zip
   powershell -ExecutionPolicy Bypass -File .\tools\install.ps1       # builds, places files in C:\ZRG and registers the ZRGAgent service
   powershell -ExecutionPolicy Bypass -File .\tools\set-token.ps1     # Exment integration only: stores the API token in C:\ZRG\appsettings.json, protected with DPAPI
   ```

   Use `-InstallDir` with `install.ps1` to choose another folder. An existing `appsettings.json` is not overwritten.
3. Settings are in the `ZRG` section of `C:\ZRG\appsettings.json`. Start in Detect mode (`Mode: Detect`, the default), confirm that ZRG behaves as you expect, and only then switch to Block mode. Make `C:\ZRG` readable only by Administrators and SYSTEM. Each setting is described in [docs/reference.md](docs/reference.md).
4. To uninstall: `powershell -ExecutionPolicy Bypass -File .\tools\uninstall.ps1` (also restores the Windows RDP firewall rules).

With the default settings ZRG blocks nothing and records nothing (`Mode=Detect`, `AutoBlockOnStart=false`, `EnableMonitor=false`, `LogonVerification=Off`).

## Rules

- Never write token, password or key values into the repository's `appsettings.json` (keep them empty). Use `tools\set-token.ps1` on the installed machine.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute (license split, DCO sign-off). Report bugs and feature requests in [Issues](https://github.com/exceedone/zrg/issues). Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## Support

This software is free and comes without warranty. Deployment help, paid support and a hosted Exment service (SaaS) are available from Exceedone Co., Ltd. (https://exceedone.co.jp/).

## License

- ZRG (everything except `exment-plugin/`): [Apache License 2.0](LICENSE)
- `exment-plugin/`: [GNU General Public License v3.0](exment-plugin/LICENSE) (the plugins run inside Exment, which is GPL-3.0)
- Third-party software distributed with ZRG: [NOTICE](NOTICE)

Copyright 2026 Exceedone Co., Ltd.
