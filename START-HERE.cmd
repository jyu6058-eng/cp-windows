@echo off
setlocal DisableDelayedExpansion
rem ===========================================================================
rem  CyberPatriot Windows scripts - launcher
rem  Right-click this file > Run as administrator (or double-click; it asks).
rem  Needs nothing but Windows: it starts the built-in Windows PowerShell 5.1.
rem ===========================================================================
set "CP_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "CP_HERE=%~dp0"

if not exist "%CP_HERE%START-HERE.ps1" (
    echo.
    echo  START-HERE.ps1 is missing next to this file.
    echo  If you opened the ZIP without extracting it: close this window,
    echo  right-click the ZIP ^> Extract All, then run START-HERE.cmd from the extracted folder.
    echo.
    pause
    exit /b 1
)

rem fltmc only works for administrators: use it to test for elevation.
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if errorlevel 1 goto elevate

"%CP_PS%" -NoProfile -ExecutionPolicy Bypass -File "%CP_HERE%START-HERE.ps1"
exit /b %errorlevel%

:elevate
echo Asking for administrator rights...
rem The folder path is passed through environment variables, so spaces, parentheses, ^& or ! in it are safe.
"%CP_PS%" -NoProfile -ExecutionPolicy Bypass -Command "$q = [char]34; try { Start-Process -FilePath $env:CP_PS -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File ' + $q + $env:CP_HERE + 'START-HERE.ps1' + $q) -Verb RunAs -ErrorAction Stop } catch { Write-Host 'Administrator rights are needed. Right-click START-HERE.cmd and choose Run as administrator.' -ForegroundColor Red; Read-Host 'Press Enter to close' | Out-Null; exit 1 }"
exit /b %errorlevel%
