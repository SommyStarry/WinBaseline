# WinBaseline

Audit and apply the **Microsoft Security Compliance Toolkit** baselines for Windows 11 on a single computer. PowerShell 5.1 module with a WinForms window (English / Ukrainian / Russian).

Settings are taken from Microsoft's packages **unchanged**. Nothing is hand-copied into this repository.

> **Test in a virtual machine first.** Apply and Restore have been run end to end with the 26H2 baseline in one VirtualBox VM (Windows 11 build 26300): 425 of 425 settings passed after Apply, and after Restore and a reboot the registry values, security policy and audit policy matched the backup. AppLocker audit, enforcement, removal and the collected publisher and hash rules were also run in that VM. **Not tested:** applying 24H2 or 25H2, physical hardware, domain members, rolling back through System Restore, and Credential Guard actually running.

![WinBaseline window](docs/screenshot.png)

*Check result on a Windows 11 virtual machine without the baseline applied.*

Plain-language docs (Russian): project overview ([md](docs/overview-ru.md), [pdf](docs/overview-ru.pdf)), quick-start guide ([md](docs/quickstart-ru.md), [pdf](docs/quickstart-ru.pdf)).

## Run it (portable)

Nothing is installed. Use a fresh copy for each audit.

1. Right before the audit, download `WinBaseline-<version>.zip` and `WinBaseline-<version>.zip.sha256` from [Releases](https://github.com/SommyStarry/WinBaseline/releases).
2. Check the archive: `Get-FileHash .\WinBaseline-<version>.zip` must show the same value as the `.sha256` file.
3. Right-click the archive, **Properties**, tick **Unblock**. Otherwise Windows may warn about files from the internet.
4. Unpack into a **new empty folder** and run `Run GUI.bat`. For a security audit, a write-protected USB drive is better.
5. When you are done, delete the folder.

**Why a fresh copy:** the window runs with administrator rights, and anything able to change the scripts before that gets those rights too. The checksum detects a changed download, not files changed after unpacking. The scripts are not code-signed; `Run GUI.bat` starts them with `-ExecutionPolicy Bypass`.

**What stays on the computer:** `%ProgramData%\WinBaseline` (downloaded Microsoft packages, logs and backups) and the reports you saved. Keep the backups while a baseline is applied: without them it cannot be restored.

## Features

- Baselines 24H2, 25H2 and 26H2 (v2), downloaded from `download.microsoft.com` and verified against pinned SHA-256 hashes. `LGPO.exe` must also carry a valid Microsoft signature.
- **Check** (read-only): registry policies, services, account policy, user rights and advanced audit policy, each marked pass / fail / unknown with its source GPO. The HTML report for administrators shows totals and a table by category first, then the settings that are not configured; CSV keeps all rows. Treat reports as confidential.
- **Security audit** (read-only, part of the HTML report; `Get-WBAudit`): inventory and installed software, Secure Boot and its 2023 certificate, TPM, BitLocker, firewall, Defender and its exclusions, local accounts and administrators, LAPS, automatic sign-in, number of saved credentials (never their content), AppLocker, update age, UAC, Remote Desktop, SMB1 and shares; Windows and Office licence status (not activated, grace period, non-genuine), signs of unofficial activation (KMS), third-party and suspicious scheduled tasks, unsigned programs that start or run, traces of Sysinternals tools, listening TCP ports and the scripts that tasks and autoruns launch. Microsoft-signed Edge and OneDrive updaters in their usual folders are listed for information rather than as warnings (a library planted next to them would not be noticed). These are indicators to review, not verdicts: HWID and KMS38 activation tricks are not detected, only loaded user profiles are searched, and the lists live in `data\indicators.json`. Run elevated; what cannot be read is reported as not checked. The saved-credentials check needs a run under the signed-in account.
- **Outdated software** (contacts the internet, part of every HTML report): `winget upgrade` against the community repository only; software winget does not know is not covered.
- **Compare reports**: lists changed settings, findings and software versions between two HTML reports (`Export-WBComparison`, not in the window).
- **Report without names**: removes computer, user and domain names, SIDs and IP addresses (`Export-WBReport -Anonymize`, not in the window). It reduces what the report reveals but cannot guarantee that nothing is left; read it before sending.
- **Apply**: the same steps as Microsoft's `Baseline-LocalInstall.ps1` (templates, group policy extensions, Xbox task, all GPOs including Internet Explorer 11, non-domain-joined delta). Stops at the first failed step.
- **Restore point first**: Apply creates a Windows System Restore point (storage limit 10 GB) and stops before applying anything if that fails. It is a fallback for when Restore is not enough: run `rstrui.exe`, also available from the recovery environment. A smaller existing limit is raised and a larger one lowered, which can delete older points.
- **Restore**: returns to a state saved before Apply, not to "Windows defaults". The window lists the backups and preselects the original (the oldest one not yet rolled back).
- **Verified restore**: Restore then compares registry values, security policy, user rights, audit policy, policy folders and templates with the backup and reports every difference. `Compare-WBBackup -BackupPath <folder>` repeats the check, for example after the reboot.
- **Windows updates** (`Get-WBWindowsUpdate`, `Install-WBWindowsUpdate`; not part of the Microsoft baseline): searches Windows Update, lists what is available with its size and whether a restart is needed, and downloads and installs the ones ticked, all without leaving the window. The size shown is the maximum Windows reports for the package, which for cumulative updates can be far more than what is actually downloaded. Administrator rights are required.

## Usage

```text
Run GUI.bat
```

```powershell
Import-Module .\WinBaseline.psm1
Install-WBBaseline -Version 25H2
Test-WBCompliance -Version 25H2 | Where-Object Status -eq Fail

# elevated
$backup = Invoke-WBBaseline -Version 25H2
Restore-WBState -BackupPath $backup
```

Data (downloads, extracted packages, backups) lives in `%ProgramData%\WinBaseline`. The window writes a monthly log to `logs` in that folder when elevated, otherwise to `%LOCALAPPDATA%\WinBaseline\logs`.

## Optional: AppLocker

The Microsoft baseline does not restrict which programs users may run. This separate module does, and only when you ask for it.

```powershell
# elevated
Enable-WBAppLocker              # audit: logs only
Get-WBAppLockerEvent            # what would have been blocked
Enable-WBAppLocker -Mode Enforce
Disable-WBAppLocker             # back to the policy that existed before
```

In the window: the **AppLocker** button.

### Allowing what you need

1. Turn on audit mode and work as usual **under standard accounts** for a few days. Programs run by administrators match the administrators rule and are not reported.
2. **Collect rules from events** lists what would have been blocked. Nothing is preselected: tick only what you know and trust.
3. Signed files are allowed by publisher and product, with one rule for each certificate in the file (Windows may check a different one than `Get-AppLockerFileInformation` shows) (updates keep working; for files that are part of Windows only that one program). Unsigned files, and signed ones without a product name, are allowed by hash and need a new rule after every update. Files that are already gone are listed but cannot be allowed. A single file can also be added with **Allow a program from a file**.
4. Turn audit or blocking on again: collected rules take effect only then.

**Save rules to a file** and **Load rules from a file** move them to another computer. Only publisher and hash rules that allow Everyone are accepted from a file, and whoever wrote the file decides what standard users may run: load only your own. The rules are kept in `%ProgramData%\WinBaseline\applocker-rules.xml`, also after the policy is removed.

```powershell
Get-WBAppLockerCandidate | Out-GridView -PassThru | ForEach-Object { Add-WBAppLockerRule -Candidate $_ }
Export-WBAppLockerRule -Path .\rules.xml    # on the other computer: Import-WBAppLockerRule -Path .\rules.xml
```

Standard users may run programs from Windows and Program Files (without the known user-writable folders) and from the Microsoft Defender platform folder, installers from the Windows Installer cache and signed Store apps. Administrators may run anything. DLL rules are not used.

- **Give people standard accounts.** In the test VM, a member of the Administrators group could start any `.exe` even without elevation (the administrators rule matched), while scripts were blocked.
- OneDrive installed per user lives in the profile and would be blocked for standard users.
- Removing the policy leaves the Application Identity service running until a reboot.

- This policy is the project's own, **not** a Microsoft baseline.
- Programs installed in the user profile are blocked when enforced. Review audit events first.
- The list of writable folders is not guaranteed complete; check the target image.
- It replaces the local AppLocker policy and is restored separately from the baseline.

## Before you apply

- The baseline is strict: 14-character passwords, account lockout, restrictions on elevation and remote access.
- **On a workgroup computer, it blocks Remote Desktop logon for every local account** (`Deny log on through Remote Desktop Services` includes `Local account`). This is meant for domain members, where domain accounts are used instead; it is not undone by the non-domain-joined delta. The audit report flags this as a problem when the computer is not domain-joined. If RDP with local accounts has to keep working, either use the **"RDP for local accounts"** button (admin only) in the app after Apply — it has **Allow** and **Deny (back to the baseline)**, so the same computer can be switched back later if it no longer needs local-account RDP — or do it by hand in `secpol.msc` → Local Policies → User Rights Assignment, by adding or removing `Local account` from that right. Either way, this is a separate, explicit step on every computer where it matters, not something `Apply` does on its own. It does not turn Remote Desktop itself on, require Network Level Authentication, or add anyone to the `Remote Desktop Users` group — those are still up to you.
- It enables **Credential Guard and LSA protection with UEFI lock** (`LsaCfgFlags=1`, `RunAsPPL=1`). Restoring the registry does **not** turn these off; follow Microsoft's documented removal procedure.
- It is written for managed computers. On a domain member, domain GPOs take precedence.
- It turns on **Administrator protection** (`TypeOfAdminApprovalMode=2`). After the reboot, elevated programs run under a separate system-managed account (`ADMIN_<name>`) with its own Desktop, Documents and `HKCU`. WinBaseline still checks, backs up and restores the signed-in user's settings, and saves reports to that user's Desktop by default.
- Standard users can no longer elevate, even with an administrator password (`ConsentPromptBehaviorUser=0`).
- **On top of the Microsoft package, it also hides the last signed-in user at sign-in** (`DontDisplayLastUserName=1`): the sign-in and lock screens show "Other user" instead of a name, and the name has to be typed by hand. This is not part of the baseline itself (Microsoft's 26H2 package does not set it); `Invoke-WBBaseline` sets it anyway because it was asked for, and `Restore-WBState` reverts it with everything else.
- A reboot is required.

## Limits

- User settings are applied to, checked for and restored for the signed-in user's view only. Other existing profiles may keep values after a restore.
- Restore does not unregister anything Windows created on its own in response to the policies (for example BitLocker or Credential Guard state).
- Without elevation, account policy, user rights and audit settings are reported as unknown.
- Exploit Protection XML and Windows 10 / Server baselines are not handled.
- A new Microsoft package needs a new entry in `data\sources.json`.

## Tests

```powershell
Invoke-Pester .\tests     # Pester 3.4, shipped with Windows PowerShell 5.1
```

## Licensing

The code in this repository is released under the [MIT License](LICENSE).

The baselines and LGPO are Microsoft's and are subject to Microsoft's terms. They are downloaded by the user and not redistributed here. This project is not affiliated with Microsoft.
