@echo off
setlocal

rem Thin Windows wrapper that forwards setup arguments to the PowerShell helper.
set "SCRIPT_DIR=%~dp0"
where powershell.exe >nul 2>nul
if errorlevel 1 (
    echo Error: Windows PowerShell is not available on PATH. 1>&2
    exit /b 127
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%create_output.ps1" %*
exit /b %ERRORLEVEL%
