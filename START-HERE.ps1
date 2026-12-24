<#
.SYNOPSIS
  Menu for the CyberPatriot Windows scripts (Audit / Users / Harden).

.DESCRIPTION
  Normally started by START-HERE.cmd (right-click > Run as administrator).
  Needs only what Windows already has: Windows PowerShell 5.1 and an administrator
  account. Nothing is installed and nothing is downloaded.

  It picks the scripts that match this computer:
    Windows 10 / 11 (workstation)          -> windows-10-11\
    Windows Server / domain controller     -> windows-server\
  and runs each one in this window, so you can read the output and answer its questions.

  Manual alternative (elevated PowerShell, in the extracted folder):
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows-10-11\Audit.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$Here = $PSScriptRoot
$PS   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Notepad  = Join-Path $env:SystemRoot 'System32\notepad.exe'
$Explorer = Join-Path $env:SystemRoot 'explorer.exe'

function Write-Title([string]$t) { Write-Host ''; Write-Host ('=' * 72) -ForegroundColor DarkCyan; Write-Host "  $t" -ForegroundColor Cyan; Write-Host ('=' * 72) -ForegroundColor DarkCyan }
function Wait-Enter { Read-Host 'Press Enter to go back to the menu' | Out-Null }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'This needs administrator rights. Right-click START-HERE.cmd and choose Run as administrator.' -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

# Files extracted from a ZIP downloaded with a browser carry the "downloaded from the internet" mark.
# Remove it from this package's own files only (nothing outside this folder is touched).
Get-ChildItem -LiteralPath $Here -Recurse -File -Force -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

# ------------------------------------------------------------------ which scripts fit this computer
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$productType = [int]$os.ProductType          # 1 workstation, 2 domain controller, 3 server
$role = switch ($productType) { 1 { 'workstation' } 2 { 'domain controller' } 3 { 'server' } default { 'unknown' } }
$folderName = if ($productType -eq 1) { 'windows-10-11' } else { 'windows-server' }
$Scripts = Join-Path $Here $folderName
if (-not (Test-Path -LiteralPath (Join-Path $Scripts 'Audit.ps1'))) {
    Write-Host "The folder $Scripts is missing. Extract the whole ZIP (right-click > Extract All) and run START-HERE.cmd from the extracted folder." -ForegroundColor Red
    Read-Host 'Press Enter to close' | Out-Null
    exit 1
}

$desktop = [Environment]::GetFolderPath('Desktop')
if (-not $desktop -or -not (Test-Path -LiteralPath $desktop)) { $desktop = $Here }   # never fall back to the Public desktop (every user can read it)

# Switches each script accepts, read from its own param() block (the menu sets -DryRun, -Apply and -ListFile itself).
function Get-ScriptSwitches([string]$path) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if (-not $ast.ParamBlock) { return @() }
    return @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } | Where-Object { $_ -notin 'DryRun', 'Apply', 'ListFile' })
}

function Invoke-TeamScript([string]$Name, [string[]]$Fixed, [string]$Note) {
    $path = Join-Path $Scripts $Name
    $allowed = Get-ScriptSwitches $path
    Write-Title "$Name  ($folderName)"
    if ($Note) { Write-Host $Note -ForegroundColor Yellow }
    $extra = @()
    if ($allowed.Count) {
        Write-Host ('Optional switches: ' + (($allowed | ForEach-Object { "-$_" }) -join '  ')) -ForegroundColor Gray
        Write-Host '(see the README for what each one does)' -ForegroundColor DarkGray
        while ($true) {
            $answer = Read-Host 'Type switches separated by spaces, or just press Enter for none'
            $extra = @($answer -split '\s+' | Where-Object { $_ })
            $bad = @($extra | Where-Object { $_.TrimStart('-') -notin $allowed -or $_ -notmatch '^-' })
            if (-not $bad.Count) { break }
            Write-Host ("Not a switch of ${Name}: " + ($bad -join ' ')) -ForegroundColor Red
        }
        if ($extra -contains '-Force') { Write-Host '-Force runs a script on a computer it was not written for. Only do this if you know why.' -ForegroundColor Yellow }
    }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $path) + $Fixed + $extra
    Write-Host ''
    Write-Host ('Running: powershell.exe ' + (($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')) -ForegroundColor DarkGray
    Write-Host ''
    & $PS @argList
    $code = $LASTEXITCODE
    Write-Host ''
    Write-Host "$Name finished (exit code $code). Reports and backups are on the Desktop: $desktop" -ForegroundColor Cyan
    Wait-Enter
}

function Get-UsersListFile {
    $file = Join-Path $desktop 'README-users.txt'
    if (-not (Test-Path -LiteralPath $file)) {
        $template = @(
            '# Paste the README lists under the headers below, then save (Ctrl+S) and close Notepad.',
            '# The README''s own headers ("Authorized Administrators:" / "Authorized Users:") also work as-is.',
            '# Lines starting with # or with "password" are ignored. "(you)" after a name is fine.',
            '',
            '[admins]',
            '',
            '[users]',
            ''
        )
        Set-Content -LiteralPath $file -Value $template -Encoding UTF8
    }
    Write-Host "Notepad opens $file." -ForegroundColor Yellow
    Write-Host 'Paste the Authorized Administrators and Authorized Users lists from the README, save, and close Notepad.' -ForegroundColor Yellow
    Start-Process -FilePath $Notepad -ArgumentList ('"' + $file + '"') -Wait
    Read-Host 'When the list is saved, press Enter' | Out-Null   # newer Notepad can return before you close it
    $names = @(Get-Content -LiteralPath $file | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') -and $_ -notmatch '^(?i)(\[(admins?|users?)\]|authorized\b.*)$' })
    if (-not $names.Count) { Write-Host 'The list is still empty. Nothing was run.' -ForegroundColor Red; return $null }
    return $file
}

function Show-Help {
    Write-Title 'How to use this on a practice image'
    Write-Host '  PRACTICE ONLY, never in a competition round: these scripts were made with AI' -ForegroundColor Yellow
    Write-Host '  assistance, and the CyberPatriot 19 Rules Book (3010.4.D) does not allow that.' -ForegroundColor Yellow
    Write-Host ''
    @(
        '  1. Read the README. Answer the Forensics Questions FIRST (changes can destroy the evidence).',
        '     Take a VM snapshot first.',
        '  2. Audit (1): read-only. It lists problems as [!] and saves a report on the Desktop.',
        '  3. Users (2, then 3): paste the README user lists. The dry run only reports;',
        '     apply asks y/N before every change (delete, demote, promote, create, enable).',
        '  4. Harden dry run (4): shows every change it would make, changes nothing.',
        '  5. Harden (5): applies the settings. It saves a backup folder on the Desktop first.',
        '     It never deletes users, never turns Remote Desktop on/off and never blocks ports.',
        '  6. Reboot, run Audit again, and fix the remaining [!] lines by hand using the playbook (6).',
        '',
        "  This computer is a $role, so the menu uses the $folderName scripts.",
        '  Every script also runs on its own:',
        "    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\$folderName\Audit.ps1",
        '  Full details: README.md in this folder.'
    ) | ForEach-Object { Write-Host $_ }
    Wait-Enter
}

# ------------------------------------------------------------------ menu
while ($true) {
    Clear-Host
    Write-Title 'CyberPatriot Windows scripts'
    Write-Host ("  Computer : {0}  ({1}, build {2})" -f $env:COMPUTERNAME, $os.Caption, $os.BuildNumber)
    Write-Host ("  Role     : {0}{1}" -f $role, $(if ($cs.PartOfDomain) { ", domain $($cs.Domain)" } else { ', not in a domain' }))
    Write-Host ("  Scripts  : {0}" -f $Scripts)
    if ($productType -ne 1 -and [int]$os.BuildNumber -lt 20348) { Write-Host '  Note     : the server scripts are tuned for Server 2022; on this older server try the dry runs first.' -ForegroundColor Yellow }
    Write-Host ''
    Write-Host '  Practice images only, never in a competition round (H explains why).' -ForegroundColor Yellow
    Write-Host '  Answer the Forensics Questions before running anything that changes the system.' -ForegroundColor Yellow
    Write-Host ''
    Write-Host '   1  Audit            read-only report of problems'
    Write-Host '   2  Users dry run    compare accounts with the README (changes nothing)'
    Write-Host '   3  Users apply      same, asks y/N before each change'
    Write-Host '   4  Harden dry run   show what Harden would change (changes nothing)'
    Write-Host '   5  Harden apply     apply the security settings (backup first)'
    Write-Host '   6  Playbook         open the team playbook'
    Write-Host '   7  Desktop          open the folder with the reports and backups'
    Write-Host '   H  Help             the order to do things in'
    Write-Host '   Q  Quit'
    Write-Host ''
    $choice = (Read-Host 'Choose').Trim().ToUpperInvariant()
    switch ($choice) {
        '1' { Invoke-TeamScript 'Audit.ps1' @() 'Read-only: it changes nothing.' }
        '2' { $f = Get-UsersListFile; if ($f) { Invoke-TeamScript 'Users.ps1' @('-ListFile', $f) 'Dry run: it only reports.' } else { Wait-Enter } }
        '3' {
            $f = Get-UsersListFile
            if ($f) { Invoke-TeamScript 'Users.ps1' @('-ListFile', $f, '-Apply') 'It asks y/N before EVERY change. Answer n when unsure; check the README first.' } else { Wait-Enter }
        }
        '4' { Invoke-TeamScript 'Harden.ps1' @('-DryRun') 'Dry run: it changes nothing.' }
        '5' {
            Write-Host ''
            Write-Host 'Harden changes security settings on this computer.' -ForegroundColor Yellow
            Write-Host 'Forensics Questions answered? Snapshot taken (when practicing)? Dry run read?' -ForegroundColor Yellow
            if ((Read-Host 'Type YES to apply') -ceq 'YES') { Invoke-TeamScript 'Harden.ps1' @() 'Applying. Reboot when it finishes.' }
            else { Write-Host 'Not applied.'; Wait-Enter }
        }
        '6' { Start-Process -FilePath (Join-Path $Here 'playbook\playbook.html') }
        '7' { Start-Process -FilePath $Explorer -ArgumentList ('"' + $desktop + '"') }
        'H' { Show-Help }
        'Q' { exit 0 }
        default { }
    }
}
