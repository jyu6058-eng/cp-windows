<#
.SYNOPSIS
  Offline tests for windows-server\Read-Readme.ps1, using the sample READMEs in tests\readme-samples.

.DESCRIPTION
  For each sample it runs, in a new powershell.exe (as START-HERE does):
    Read-Readme.ps1 -Path <sample> -OutDir <work folder>\<case>\out
  and checks the exit code, readme-parsed.json (schema, sourceKind, you, admins, users, critical services
  listed / mentioned, warnings) and readme-parsed-users.txt. It also checks that no password written in a
  sample shows up in any output (console, JSON, list), and that a failed run leaves no readme-parsed-*
  file behind (old ones are planted in the output folder before every run).
  Then it dot-sources Read-Readme.ps1 to test the parser directly: README files that disagree, a note
  that never closes, where a list ends, "none" critical services, non-ASCII names, hidden passwords, and the
  web README rules (HTTPS only, no redirect, 2 MB, no credentials) with Invoke-WebRequest replaced by a fake.

  It never searches the Desktops, never uses -AllowOnline and never touches the network, so it is safe
  on any computer. It only writes in the work folder. Prints PASS/FAIL lines; exit code 1 if any failed.

.USAGE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\test-readme.ps1 [-OutDir <work folder>]
  Default work folder: a new folder in %TEMP%, deleted at the end when everything passed.
#>
param([string]$OutDir)

$ErrorActionPreference = 'Continue'
$here    = $PSScriptRoot
$reader  = Join-Path $here '..\windows-server\Read-Readme.ps1'
$samples = Join-Path $here 'readme-samples'
$PS      = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$keep    = [bool]$OutDir
if (-not $OutDir) { $OutDir = Join-Path ([IO.Path]::GetTempPath()) ('cp-test-readme-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
$work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
[void][IO.Directory]::CreateDirectory($work)
$reader  = (Resolve-Path -LiteralPath $reader).ProviderPath
$samples = (Resolve-Path -LiteralPath $samples).ProviderPath

$script:pass = 0; $script:fail = 0
function Check([string]$case, [string]$what, [bool]$ok, [string]$detail = '') {
    if ($ok) { $script:pass++; Write-Host "PASS  $case : $what" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL  $case : $what$(if ($detail) { "  ($detail)" })" -ForegroundColor Red }
}
function Same($a, $b) { return ((@($a) | ForEach-Object { "$_" }) -join '|') -ceq ((@($b) | ForEach-Object { "$_" }) -join '|') }
function Get-Passwords([string]$file) {
    # Every "password: X" value written in a sample (raw and with HTML entities decoded).
    if (-not (Test-Path -LiteralPath $file)) { return @() }
    $raw = [IO.File]::ReadAllText($file)   # detects UTF-8 / UTF-16 BOMs
    $out = @()
    foreach ($t in @($raw, [Net.WebUtility]::HtmlDecode($raw))) {
        foreach ($m in [regex]::Matches($t, '(?im)password\s*:\s*(\S+?)\s*(<|$)')) { $out += $m.Groups[1].Value }
    }
    return @($out | Select-Object -Unique)
}

# ---------------------------------------------------------------- expected results per sample
$b = @{ You = 'tcobalt'; Admins = @('tcobalt', 'jindigo'); Users = @('mcopper', 'sjade', 'lsilver'); Listed = @(); Mentioned = @('SMB', 'FTP') }
$a = @{ You = 'nlarkspur'; Admins = @('nlarkspur', 'qfenwick', 'vbramble'); Users = @('okestrel', 'pwillowby', 'hthistle', 'rmarsh'); Listed = @('RDP', 'DNS'); Mentioned = @('IIS')
        NotNames = @('scriptghost', 'commentghost', 'ends', 'ends Friday)', 'ends Friday') }
$cases = @(
    @{ Name = 'a official CCS README (html)';    File = 'a-ccs-official.html';        Exit = 0; Kind = 'html' } + $a
    @{ Name = 'b aeacus ReadMe.html (p/br)';     File = 'b-aeacus-local.html';        Exit = 0; Kind = 'html' } + $b
    @{ Name = 'c same, UTF-16 LE + CRLF';        File = 'c-aeacus-utf16le-crlf.html'; Exit = 0; Kind = 'html'; Utf16 = $true } + $b
    @{ Name = 'd plain [admins]/[users] txt';    File = 'd-plain-list.txt';           Exit = 0; Kind = 'txt'; You = 'gquartz'; Admins = @('gquartz', 'bslate'); Users = @('kamber', 'wonyx', 'dpearl'); Listed = @(); Mentioned = @(); Warn = 'none found' }
    @{ Name = 'e CI trap list';                  File = 'e-ci-trap-list.txt';         Exit = 0; Kind = 'txt'; You = 'cpoperator'; Admins = @('cpoperator', 'mlee'); Users = @('akim', 'bwong', 'carol', 'stanley.stevenson'); Listed = @(); Mentioned = @()
       NotNames = @('Also', "Also, didn't you already get an image? - Ian)", 'Authorized Administrators and Users') }
    @{ Name = 'f no Authorized Administrators header'; File = 'f-no-admin-header.html'; Exit = 2 }
    @{ Name = 'g .url to file:/// (rewritten)';  File = 'g-file-shortcut.url';        Exit = 0; Kind = 'url-file'; Rewrite = $true; Source = (Join-Path $samples 'b-aeacus-local.html') } + $b
    @{ Name = 'g .url placeholder not a local file'; File = 'g-file-shortcut.url';    Exit = 3 }
    @{ Name = 'h admin listed again as user';    File = 'h-admin-also-user.htm';      Exit = 0; Kind = 'html'; You = 'ycedar'; Admins = @('ycedar', 'xmaple'); Users = @('upine', 'ialder'); Listed = @('SQL', 'WinRM'); Mentioned = @(); Warn = 'xmaple is listed under both' }
    @{ Name = 'i DC README, domain accounts';    File = 'i-dc-domain.html';           Exit = 0; Kind = 'html'; You = 'ehawthorn'; Admins = @('ehawthorn', 'fjuniper', 'gsorrel'); Users = @('b.okafor', 'c.reyes', 'd.nakamura'); Listed = @('AD', 'DNS', 'DHCP'); Mentioned = @(); Warn = 'Domain part removed' }
    @{ Name = 'j web .url without -AllowOnline'; File = 'j-web-shortcut.url';         Exit = 3 }
    @{ Name = 'k .lnk to the official README';   File = 'a-ccs-official.html';        Exit = 0; Kind = 'lnk'; Lnk = $true; Source = (Join-Path $samples 'a-ccs-official.html') } + $a
    @{ Name = 'l .url to a \\server share';      File = '';                           Exit = 3; Unc = $true }
    @{ Name = 'm file that does not exist';      File = 'no-such-readme.html';        Exit = 3 }
)

$i = 0
foreach ($c in $cases) {
    $i++
    $case = $c.Name
    $dir = Join-Path $work ('case{0:D2}' -f $i)
    $in = Join-Path $dir 'in'; $out = Join-Path $dir 'out'
    [void][IO.Directory]::CreateDirectory($in); [void][IO.Directory]::CreateDirectory($out)
    $path = Join-Path $samples $c.File
    if ($c.Rewrite) {
        # The sample holds a placeholder; point it at the real sample folder for this run.
        $path = Join-Path $in $c.File
        $t = [IO.File]::ReadAllText((Join-Path $samples $c.File)).Replace('file:///{FIXTURES}/', ([Uri]($samples.TrimEnd('\') + '\')).AbsoluteUri)
        [IO.File]::WriteAllText($path, $t)
    }
    if ($c.Lnk) {
        $path = Join-Path $in 'ReadMe.lnk'
        $sh = New-Object -ComObject WScript.Shell
        $lnk = $sh.CreateShortcut($path); $lnk.TargetPath = (Join-Path $samples $c.File); $lnk.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($sh)
    }
    if ($c.Unc) {
        $path = Join-Path $in 'ReadMe.url'
        [IO.File]::WriteAllText($path, "[InternetShortcut]`r`nURL=file://cp-test-host.invalid/share/ReadMe.html`r`n")
    }
    if ($c.Utf16) {
        $bytes = [IO.File]::ReadAllBytes($path)
        Check $case 'sample is UTF-16 LE with BOM and CRLF' ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE -and [Text.Encoding]::Unicode.GetString($bytes).Contains("`r`n"))
    }
    # Old results from an earlier run: every run must delete them first.
    [IO.File]::WriteAllText((Join-Path $out 'readme-parsed-users.txt'), "[admins]`r`nstale-admin`r`n")
    [IO.File]::WriteAllText((Join-Path $out 'readme-parsed.json'), '{"schema":1,"admins":["stale-admin"]}')

    $console = & $PS -NoProfile -ExecutionPolicy Bypass -File $reader -Path $path -OutDir $out 2>&1 | Out-String
    $code = $LASTEXITCODE
    Check $case "exit code $($c.Exit)" ($code -eq $c.Exit) "got $code"
    $txtFile = Join-Path $out 'readme-parsed-users.txt'; $jsonFile = Join-Path $out 'readme-parsed.json'
    $txt = ''; $jsonText = ''
    if ($c.Exit -ne 0) {
        Check $case 'failed run leaves no readme-parsed-* file' (-not (Test-Path -LiteralPath $txtFile) -and -not (Test-Path -LiteralPath $jsonFile))
    } else {
        $okFiles = (Test-Path -LiteralPath $txtFile) -and (Test-Path -LiteralPath $jsonFile)
        Check $case 'both output files written' $okFiles
        if ($okFiles) {
            $txt = [IO.File]::ReadAllText($txtFile)
            $jb = [IO.File]::ReadAllBytes($jsonFile)
            Check $case 'JSON is UTF-8 without BOM' (-not ($jb.Length -ge 3 -and $jb[0] -eq 0xEF -and $jb[1] -eq 0xBB -and $jb[2] -eq 0xBF))
            $jsonText = [Text.Encoding]::UTF8.GetString($jb)
            $j = $null; try { $j = $jsonText | ConvertFrom-Json } catch { }
            Check $case 'JSON parses' ($null -ne $j)
            if ($j) {
                Check $case 'schema 1, fields present' ($j.schema -eq 1 -and @('source', 'sourceKind', 'you', 'admins', 'users', 'criticalServices', 'warnings' | Where-Object { -not $j.PSObject.Properties[$_] }).Count -eq 0)
                Check $case "sourceKind $($c.Kind)" ($j.sourceKind -eq $c.Kind) "got $($j.sourceKind)"
                if ($c.Source) { Check $case 'source is the shortcut target' ($j.source -eq $c.Source) "got $($j.source)" }
                Check $case "you = $($c.You)" ($j.you -ceq $c.You) "got $($j.you)"
                Check $case "admins = $($c.Admins -join ', ')" (Same $j.admins $c.Admins) "got $(@($j.admins) -join ', ')"
                Check $case "users = $($c.Users -join ', ')" (Same $j.users $c.Users) "got $(@($j.users) -join ', ')"
                $listed = @($j.criticalServices | Where-Object { $_.how -eq 'listed' } | ForEach-Object { $_.name })
                $mentioned = @($j.criticalServices | Where-Object { $_.how -eq 'mentioned' } | ForEach-Object { $_.name })
                Check $case "critical services listed = $(if ($c.Listed.Count) { $c.Listed -join ', ' } else { '(none)' })" (Same $listed $c.Listed) "got $($listed -join ', ')"
                Check $case "critical services mentioned = $(if ($c.Mentioned.Count) { $c.Mentioned -join ', ' } else { '(none)' })" (Same $mentioned $c.Mentioned) "got $($mentioned -join ', ')"
                if ($c.Warn) { Check $case "warning mentions '$($c.Warn)'" (@($j.warnings | Where-Object { $_ -like "*$($c.Warn)*" }).Count -gt 0) }
                foreach ($bad in @($c.NotNames)) { if ($bad) { Check $case "'$bad' is not read as a name" (-not (@($j.admins) + @($j.users) | Where-Object { $_ -ieq $bad })) } }
            }
            # readme-parsed-users.txt in Users.ps1's format: [admins] / [users], "(you)" kept, old content gone
            $lines = @($txt -split "`r`n" | Where-Object { $_ -and -not $_.StartsWith('#') })
            $expect = @('[admins]') + @($c.Admins | ForEach-Object { if ($_ -ceq $c.You) { "$_ (you)" } else { $_ } }) + @('[users]') + @($c.Users | ForEach-Object { if ($_ -ceq $c.You) { "$_ (you)" } else { $_ } })
            Check $case 'readme-parsed-users.txt has the lists in Users.ps1 format' (Same $lines $expect) "got $($lines -join ' / ')"
            Check $case 'old results were replaced' ($txt -notmatch 'stale-admin' -and $jsonText -notmatch 'stale-admin')
        }
    }
    if ($c.File) {
        $pws = @(Get-Passwords (Join-Path $samples $c.File))
        if ($c.File -match '^[a-i]-' -and $c.File -notmatch '\.url$') { Check $case "sample has passwords to look for ($($pws.Count))" ($pws.Count -gt 0) }
        $leaks = @($pws | Where-Object { $_ -and ($console.Contains($_) -or $txt.Contains($_) -or $jsonText.Contains($_)) })
        if ($pws.Count) { Check $case 'no password from the sample in any output' ($leaks.Count -eq 0) "leaked: $($leaks -join ' ')" }
    }
}

# ---------------------------------------------------------------- parser functions (dot-sourced: nothing runs)
$u = & {
    . $reader
    $r = @{}
    $pa = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'a-ccs-official.html')))
    $pb = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'b-aeacus-local.html')))
    $pc = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml (Read-ReadmeFile (Join-Path $samples 'c-aeacus-utf16le-crlf.html')))
    $r.Differ = (Get-ReadmeListKey $pa) -ne (Get-ReadmeListKey $pb)
    $r.Same = (Get-ReadmeListKey $pb) -eq (Get-ReadmeListKey $pc)
    $r.Note = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann (a note that never closes`nx one`nx two`nx three`nzed"
    $r.Prose = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`n`nThanks for reading this file."
    $r.Gap = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`n`nsecond`n`nAuthorized Users:`nann"
    $r.Head = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`nCompetition Guidelines`nfoo"
    $r.None = ConvertFrom-ReadmeText "Critical Services: (none)`nAuthorized Administrators:`nboss (you)`nAuthorized Users:`nann"
    $r.Utf = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml "<pre><b>Authorized Administrators:</b>`njos&#233; (you)`n<b>Authorized Users:</b>`nann</pre>")
    $r.Mask = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nsecret: Hunt3r-Two = yes`nAuthorized Users:`nann"
    $r.Script = ConvertFrom-ReadmeText (ConvertFrom-ReadmeHtml "<script>var a='<pre>Authorized Administrators:\nevil</pre>';</script><p>Authorized Administrators:<br>boss (you)</p>")
    # Choosing between README files, as after a Desktop search (local samples only; the web .url is never fetched here).
    $cand = @{}
    foreach ($k in 'a-ccs-official.html', 'b-aeacus-local.html', 'c-aeacus-utf16le-crlf.html', 'd-plain-list.txt', 'f-no-admin-header.html', 'j-web-shortcut.url') { $cand[$k] = Read-ReadmeCandidate (Join-Path $samples $k) $false }
    $r.SelConflict = Select-ReadmeCandidate @($cand['a-ccs-official.html'], $cand['b-aeacus-local.html']) $false
    $r.SelSame     = Select-ReadmeCandidate @($cand['b-aeacus-local.html'], $cand['c-aeacus-utf16le-crlf.html']) $false
    $r.SelWebPlus  = Select-ReadmeCandidate @($cand['j-web-shortcut.url'], $cand['b-aeacus-local.html']) $false
    $r.SelWebOnly  = Select-ReadmeCandidate @($cand['j-web-shortcut.url']) $false
    $r.SelNoAuth   = Select-ReadmeCandidate @($cand['d-plain-list.txt']) $false
    $r.SelNoAuthP  = Select-ReadmeCandidate @($cand['d-plain-list.txt']) $true
    $r.SelNoLists  = Select-ReadmeCandidate @($cand['f-no-admin-header.html'], $cand['a-ccs-official.html']) $false
    $r.SelRedirect = Select-ReadmeCandidate @([pscustomobject]@{ File = 'x.url'; Kind = 'url-web'; Source = 'https://x.invalid/'; Status = 'redirect'; Text = $null; Message = 'redirect to https://y.invalid/'; Url = 'https://x.invalid/' }, $cand['a-ccs-official.html']) $false
    $r.WebStatus   = $cand['j-web-shortcut.url'].Status
    # A "name" with a password word is never written; mail words map to Harden's name SMTP.
    $r.PwName = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`njdoe password Summer1`nlree Password1!`nAuthorized Users:`nann`npassmore"
    $r.Smtp   = ConvertFrom-ReadmeText "Authorized Administrators:`nboss (you)`nAuthorized Users:`nann`n`nThe company mail server (hMailServer) must keep running."
    # The web README logic, with Invoke-WebRequest replaced by a fake (a function is found before the cmdlet), so nothing
    # goes on the network. Mode picks what the fake "server" answers; Calls counts how often it was asked.
    $iwr = @{ Mode = ''; Calls = 0; Args = $null }
    function Invoke-WebRequest {
        [CmdletBinding()] param([string]$Uri, [switch]$UseBasicParsing, [int]$MaximumRedirection = -1, [int]$TimeoutSec = -1, [string]$OutFile, $Credential, [switch]$UseDefaultCredentials)
        $iwr.Calls += 1
        $iwr.Args = @{ Uri = $Uri; Basic = [bool]$UseBasicParsing; MaxRedir = $MaximumRedirection; Timeout = $TimeoutSec; OutFile = $OutFile; Cred = ($null -ne $Credential -or $UseDefaultCredentials) }
        switch ($iwr.Mode) {
            'redirect51'    { Write-Error 'The maximum redirection count has been exceeded.'; return [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = 'https://elsewhere.invalid/x' }; Content = ''; RawContentLength = 0 } }
            'redirectThrow' { throw 'The maximum redirection count has been exceeded. To increase the number of redirections allowed, supply a higher value to the -MaximumRedirection parameter.' }
            'offline'       { throw "The remote name could not be resolved: 'readme.example.invalid'" }
            'html'          { $h = [IO.File]::ReadAllText((Join-Path $samples 'a-ccs-official.html')); return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'text/html; charset=utf-8' }; Content = $h; RawContentLength = $h.Length } }
            'big'           { $h = 'x' * (2MB + 1); return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'text/html' }; Content = $h; RawContentLength = $h.Length } }
            'binary'        { return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'application/octet-stream' }; Content = [byte[]](1, 2, 3); RawContentLength = 3 } }
        }
    }
    $wu = 'https://readme.example.invalid/windows-server-2022.html'
    $iwr.Mode = 'html';          $r.WebOk     = Get-WebReadme $wu; $r.WebArgs = $iwr.Args
    $r.Tls12 = (([int][Net.ServicePointManager]::SecurityProtocol) -band ([int][Net.SecurityProtocolType]::Tls12)) -ne 0
    $iwr.Mode = 'redirect51';    $r.WebRedir1 = Get-WebReadme $wu
    $iwr.Mode = 'redirectThrow'; $r.WebRedir2 = Get-WebReadme $wu
    $iwr.Mode = 'offline';       $r.WebOff    = Get-WebReadme $wu
    $iwr.Mode = 'big';           $r.WebBig    = Get-WebReadme $wu
    $iwr.Mode = 'binary';        $r.WebBin    = Get-WebReadme $wu
    $iwr.Calls = 0; $iwr.Mode = 'html'
    $r.WebHttp = Get-WebReadme 'http://readme.example.invalid/windows-server-2022.html'
    $r.WebCred = Get-WebReadme 'https://student:Hunt3r-Two@readme.example.invalid/windows-server-2022.html'
    $credUrl = Join-Path $work 'cred-ReadMe.url'
    [IO.File]::WriteAllText($credUrl, "[InternetShortcut]`r`nURL=https://student:Hunt3r-Two@readme.example.invalid/r.html`r`n")
    $r.CredShortcut = Read-ReadmeCandidate $credUrl $true
    $r.WebRefusedCalls = $iwr.Calls
    # A web .url read with -AllowOnline, through the whole choice
    $r.SelWebOk = Select-ReadmeCandidate @(Read-ReadmeCandidate (Join-Path $samples 'j-web-shortcut.url') $true) $false
    $iwr.Mode = 'redirect51'
    $r.SelWebRedir = Select-ReadmeCandidate @((Read-ReadmeCandidate (Join-Path $samples 'j-web-shortcut.url') $true), $cand['a-ccs-official.html']) $false
    $r
}
Check 'parser' 'README files with different lists are told apart (a vs b)' ([bool]$u.Differ)
Check 'parser' 'the same README as UTF-8 and UTF-16 gives the same lists (b vs c)' ([bool]$u.Same)
Check 'parser' 'a "(" note that never closes stops after 3 lines (names after it are read again)' ((Same $u.Note.Users @('ann', 'zed')) -and @($u.Note.Warnings | Where-Object { $_ -like '*not closed*' }).Count -gt 0) "got $($u.Note.Users -join ', ')"
Check 'parser' 'a blank line followed by prose ends the list' (Same $u.Prose.Admins @('boss')) "got $($u.Prose.Admins -join ', ')"
Check 'parser' 'a blank line followed by a name does not end the list (with a warning)' ((Same $u.Gap.Admins @('boss', 'second')) -and @($u.Gap.Warnings | Where-Object { $_ -like '*after a blank line*' }).Count -gt 0) "got $($u.Gap.Admins -join ', ')"
Check 'parser' 'a README section title ends the list in a .txt' (Same $u.Head.Users @('ann')) "got $($u.Head.Users -join ', ')"
Check 'parser' '"Critical Services: (none)" gives no services and a warning' ($u.None.Services.Count -eq 0 -and @($u.None.Warnings | Where-Object { $_ -like '*no critical services*' }).Count -gt 0)
Check 'parser' 'HTML entity names decode (jos&#233;)' ((Same $u.Utf.Admins @("jos$([char]0xE9)")) -and $u.Utf.You -ceq "jos$([char]0xE9)")
Check 'parser' 'an ignored line that may hold a password is not shown' (@($u.Mask.Warnings | Where-Object { $_ -like '*Hunt3r*' }).Count -eq 0 -and @($u.Mask.Warnings | Where-Object { $_ -like '*not shown*' }).Count -gt 0 -and (Same $u.Mask.Admins @('boss')))
Check 'parser' 'a <script> block is never read as a list' ((Same $u.Script.Admins @('boss')) -and -not (@($u.Script.Admins) -contains 'evil'))
Check 'choose' 'two README files with DIFFERENT lists: exit 2, both listed' ($u.SelConflict.Code -eq 2 -and ($u.SelConflict.Message -join "`n") -match 'DIFFERENT' -and ($u.SelConflict.Message -join "`n") -match 'a-ccs-official' -and ($u.SelConflict.Message -join "`n") -match 'b-aeacus-local') "code $($u.SelConflict.Code)"
Check 'choose' 'two README files with the same lists: used, with a note' ($u.SelSame.Code -eq 0 -and (Same $u.SelSame.Pick.P.Admins @('tcobalt', 'jindigo')) -and @($u.SelSame.Warnings | Where-Object { $_ -like '*same lists are also in*' }).Count -eq 1)
Check 'choose' 'web .url not read + a local README: local one used, with a warning' ($u.WebStatus -eq 'web-declined' -and $u.SelWebPlus.Code -eq 0 -and @($u.SelWebPlus.Warnings | Where-Object { $_ -like '*points to the web page*' }).Count -eq 1)
Check 'choose' 'only a web .url, not allowed online: exit 3 with the save-as-.html hint' ($u.SelWebOnly.Code -eq 3 -and ($u.SelWebOnly.Message -join ' ') -match 'Ctrl\+S')
Check 'choose' 'search: a file without "authorized" is not a README (exit 2)' ($u.SelNoAuth.Code -eq 2)
Check 'choose' '-Path: the same file is read (no "authorized" needed)' ($u.SelNoAuthP.Code -eq 0 -and (Same $u.SelNoAuthP.Pick.P.Admins @('gquartz', 'bslate')))
Check 'choose' 'a README with no lists next to a good one: good one used, the other noted' ($u.SelNoLists.Code -eq 0 -and $u.SelNoLists.Pick.C.File -like '*a-ccs-official.html' -and @($u.SelNoLists.Warnings | Where-Object { $_ -like '*no usable lists*' }).Count -eq 1)
Check 'choose' 'a web redirect stops everything (exit 2), even with a good local README' ($u.SelRedirect.Code -eq 2 -and ($u.SelRedirect.Message -join ' ') -match 'redirect to https://y\.invalid/')
$pwWarn = @($u.PwName.Warnings) -join ' '
Check 'parser' 'a line with a password word is never read as a name, and not shown (passmore still is a name)' ((Same $u.PwName.Admins @('boss')) -and (Same $u.PwName.Users @('ann', 'passmore')) -and -not $pwWarn.Contains('Summer1') -and -not $pwWarn.Contains('Password1')) "got $($u.PwName.Admins -join ', ') / $($u.PwName.Users -join ', ')"
Check 'parser' 'mail server words give SMTP (the Harden name), mentioned' (@($u.Smtp.Services | Where-Object { $_.name -ceq 'SMTP' -and $_.how -eq 'mentioned' }).Count -eq 1) "got $(@($u.Smtp.Services | ForEach-Object { "$($_.name)/$($_.how)" }) -join ', ')"
$wa = $u.WebArgs
Check 'web' 'a text/html page is read, with -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 20, no -OutFile, no credentials' ($u.WebOk.Status -eq 'ok' -and $u.WebOk.Text -match 'nlarkspur' -and $wa.Basic -and $wa.MaxRedir -eq 0 -and $wa.Timeout -eq 20 -and -not $wa.OutFile -and -not $wa.Cred) "status $($u.WebOk.Status), args $(($wa.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')"
Check 'web' 'TLS 1.2 is enabled for Windows PowerShell 5.1' ([bool]$u.Tls12)
Check 'web' 'a redirect answer (PS 5.1: 302 response + error) is reported with its target' ($u.WebRedir1.Status -eq 'redirect' -and $u.WebRedir1.Message -match 'elsewhere\.invalid') "status $($u.WebRedir1.Status): $($u.WebRedir1.Message)"
Check 'web' 'a redirect thrown as an error is a redirect too' ($u.WebRedir2.Status -eq 'redirect') "status $($u.WebRedir2.Status)"
Check 'web' 'no answer: offline' ($u.WebOff.Status -eq 'offline') "status $($u.WebOff.Status)"
Check 'web' 'a page over 2 MB is not used' ($u.WebBig.Status -eq 'error' -and -not $u.WebBig.Text) "status $($u.WebBig.Status)"
Check 'web' 'a non-text answer is not used' ($u.WebBin.Status -eq 'error' -and -not $u.WebBin.Text) "status $($u.WebBin.Status)"
Check 'web' 'http:// and user:password@ links are refused before any request' ($u.WebHttp.Status -eq 'web-refused' -and $u.WebCred.Status -eq 'web-refused' -and $u.WebRefusedCalls -eq 0 -and $u.WebCred.Message -notmatch 'Hunt3r') "calls $($u.WebRefusedCalls), $($u.WebHttp.Status)/$($u.WebCred.Status)"
$cs = $u.CredShortcut
Check 'web' 'a README shortcut with user:password@ is refused and the password is never shown' ($cs.Status -eq 'web-refused' -and "$($cs.Url) $($cs.Source) $($cs.Message)" -notmatch 'Hunt3r' -and $cs.Url -match '<hidden>@') "status $($cs.Status), url $($cs.Url)"
Check 'web' 'a web .url read with -AllowOnline is used: sourceKind url-web, source = the URL' ($u.SelWebOk.Code -eq 0 -and $u.SelWebOk.Pick.C.Kind -eq 'url-web' -and $u.SelWebOk.Pick.C.Source -eq 'https://readme.example.invalid/windows-server-2022.html' -and (Same $u.SelWebOk.Pick.P.Admins $a.Admins)) "code $($u.SelWebOk.Code)"
Check 'web' 'a web .url that redirects stops everything (exit 2), even with a good local README' ($u.SelWebRedir.Code -eq 2 -and ($u.SelWebRedir.Message -join ' ') -match 'elsewhere\.invalid' -and ($u.SelWebRedir.Message -join ' ') -match 'Ctrl\+S') "code $($u.SelWebRedir.Code)"

# A folder where an output file should be: stop (exit 2) instead of asking to delete it, and write nothing.
$dOut = Join-Path $work 'case-folder\out'
[void][IO.Directory]::CreateDirectory((Join-Path $dOut 'readme-parsed.json'))
[IO.File]::WriteAllText((Join-Path $dOut 'readme-parsed-users.txt'), "[admins]`r`nstale-admin`r`n")
$null = & $PS -NoProfile -ExecutionPolicy Bypass -File $reader -Path (Join-Path $samples 'd-plain-list.txt') -OutDir $dOut 2>&1 | Out-String
$dCode = $LASTEXITCODE
Check 'n folder named readme-parsed.json' 'exit code 2, stale list gone, folder left alone' ($dCode -eq 2 -and -not (Test-Path -LiteralPath (Join-Path $dOut 'readme-parsed-users.txt')) -and (Test-Path -LiteralPath (Join-Path $dOut 'readme-parsed.json') -PathType Container)) "got $dCode"

Write-Host ''
Write-Host "test-readme: $script:pass passed, $script:fail failed  (work folder: $work)" -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
if (-not $script:fail -and -not $keep) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
if ($script:fail) { exit 1 }
exit 0
