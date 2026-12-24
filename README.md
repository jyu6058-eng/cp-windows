# CyberPatriot Windows scripts

[![Windows script test](https://github.com/jyu6058-eng/cp-windows/actions/workflows/windows-script-test.yml/badge.svg)](https://github.com/jyu6058-eng/cp-windows/actions/workflows/windows-script-test.yml)

Windows scripts for **CyberPatriot practice images** and for learning:

> **Practice only, never in a competition round.** These scripts were made with AI assistance. The CyberPatriot 19 Rules Book
> does not allow such scripts in any round (3010.4.D).

| Script | What it does |
|---|---|
| **Audit.ps1** | Read-only. Lists everything that looks wrong as `[!]` lines and saves a report on the Desktop. |
| **Users.ps1** | Compares the computer's users and admins with the README lists. Dry run by default; with `-Apply` it asks y/N before every change. |
| **Harden.ps1** | Applies security settings: account and audit policy, security options, firewall, Defender, SMB, RDP security, updates, risky features. `-DryRun` shows the changes first. |

There are two versions. **START-HERE picks the right one for you:**

| Folder | For |
|---|---|
| `windows-10-11\` | Windows 10 and Windows 11 workstations |
| `windows-server\` | Windows Server (tuned for Server 2022, including domain controllers) |

**Nothing to install, nothing to download.** Everything uses only Windows PowerShell 5.1, which is built into every Windows 10, Windows 11 and Windows Server 2016+ computer. You need an administrator account. No internet connection is needed while the scripts run.

## Quick start on a new computer

1. Open **https://github.com/jyu6058-eng/cp-windows/releases/latest** and download **cp-windows.zip**
   (or on the main page: **Code > Download ZIP**).
2. Right-click the ZIP > **Extract All** > Extract. Do not run anything from inside the ZIP.
3. In the extracted folder, right-click **START-HERE.cmd** > **Run as administrator**.
   - If Windows shows "Windows protected your PC": click **More info** > **Run anyway**.
   - If it asks "Do you want to allow this app to make changes": click **Yes**.
4. Pick from the menu:

```
 1  Audit            read-only report of problems
 2  Users dry run    compare accounts with the README (changes nothing)
 3  Users apply      same, asks y/N before each change
 4  Harden dry run   show what Harden would change (changes nothing)
 5  Harden apply     apply the security settings (backup first)
 6  Playbook         open the team playbook
 7  Desktop          open the folder with the reports and backups
 H  Help             the order to do things in
```

For Users, the menu opens Notepad with a `README-users.txt` file on the Desktop. Paste the README's
**Authorized Administrators** and **Authorized Users** lists into it, save, and close Notepad.

## Order on a practice image

1. Read the README. **Answer the Forensics Questions first.** Changes can destroy the evidence they ask about.
2. Take a VM snapshot.
3. **Audit** (read-only).
4. **Users** dry run, then apply. Answer `n` whenever you are not sure, and check the README.
5. **Harden** dry run, read it, then **Harden** apply.
6. Reboot (LSA protection and feature removal need it), run **Audit** again, and fix the remaining `[!]` lines by hand with the playbook.

## What the scripts never do on their own

- Harden never deletes users, changes passwords or removes group members. That is Users.ps1, and it asks first.
- Harden never turns Remote Desktop on or off (it only secures it), never blocks ports, never removes Defender exclusions (a practice-image scorer may need one) and never touches SMBv2/v3.
- The Windows 10/11 Harden never stops or disables services. The server Harden disables only Remote Registry, SSDP, UPnP host and Simple TCP/IP, plus the Print Spooler on a domain controller with no shared printers (`-KeepServices` skips all of these).
- Nothing is downloaded and nothing outside Windows is installed.
- The server scripts stop on a Windows 10/11 computer unless you add `-Force` (use the `windows-10-11` scripts there instead).

## Switches

The menu asks for optional switches and only accepts ones the script really has.

| Script | Switch | Meaning |
|---|---|---|
| Audit | `-Quick` | skip the slow disk-wide file searches (good for re-checks) |
| Audit | `-Deep` | also check signatures of System32 executables (slow) |
| Users | `-ResetPasswords` | give every authorized user except you a new random password. The list is saved in a `CP-new-passwords-*.txt` file on your Desktop: **delete that file when you are done**. |
| Harden | `-SkipFeatures` | do not remove SMB1 / PowerShell 2.0 / Telnet / TFTP |
| Harden | `-SkipUserFlags` | do not touch per-user flags (password expiry, delegation, ...) |
| Harden | `-ExploitProtection` | also turn on system DEP, CFG, SEHOP and ASLR. Test first: very old README apps can crash. |
| Harden (server) | `-KeepServices` | do not disable Remote Registry, SSDP, UPnP, Simple TCP/IP or the DC Print Spooler |
| server scripts | `-Force` | run a server script on a Windows 10/11 computer anyway (not recommended) |

## Running a script without the menu

In an elevated PowerShell window, in the extracted folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-10-11\Audit.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-10-11\Users.ps1 -ListFile "$HOME\Desktop\README-users.txt"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-10-11\Harden.ps1 -DryRun
```

Use `.\windows-server\` on a server. `-NoProfile` matters on practice images: it stops a planted PowerShell profile from running inside the script's window.

## Reports, backups and undo

- Audit saves `CP-Audit-<date>.txt` on the Desktop.
- Harden saves a `CP-Backup-<date>` folder on the Desktop **before** it changes anything: the old security policy, audit policy, firewall settings and every registry key it edits. Use it to put a setting back by hand.
- When practicing, a VM snapshot is the fastest undo.

## Folders

| Path | What |
|---|---|
| `START-HERE.cmd`, `START-HERE.ps1` | the launcher and menu |
| `windows-10-11\`, `windows-server\` | the scripts |
| `playbook\` | the team playbook (open `playbook.html`) and the one-page checklist PDF |
| `docs\` | review notes, including why the third-party Atlant `.cmd` should not be run as-is |
| `tests\`, `.github\workflows\` | the automatic test: on every change, GitHub plants CyberPatriot-style vulnerabilities on a fresh Windows Server 2022 machine, runs Audit / Users / Harden, and checks the results |
| `images\` | the practice-image test harness (boots community practice images under QEMU) |

## Safety

These scripts change security settings. Practice on a VM snapshot first, and only run them on computers you own or are allowed to administer, such as your own practice VMs. Never run them on an image of a competition round.
