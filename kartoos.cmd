@echo off
setlocal EnableExtensions
set "SCRIPT_DIR=%~dp0"

if defined KARTOOS_IMAGE (
    set "IMAGE=%KARTOOS_IMAGE%"
) else (
    set "IMAGE=kartoos:latest"
)

set "OUT_DIR="
set "HAS_HELP=0"
set "TARGET="
set "MODE=standard"
set "MODE_SET=0"
set "NO_VULN=0"
set "NO_PORTSCAN=0"
set "NO_SCREENSHOTS=0"
set "LOW_BANDWIDTH=0"
set "BAD_HOST_ARGS=0"
set "FORWARD_ARGS="

:parse_loop
if [%1]==[] goto parse_done

set "CUR_ARG=%~1"
if /I "%CUR_ARG%"=="-h" goto handle_help
if /I "%CUR_ARG%"=="--help" goto handle_help
if "%CUR_ARG%"=="-o" goto handle_out_flag
if "%CUR_ARG%"=="--output" goto handle_out_flag
if "%CUR_ARG:~0,9%"=="--output=" goto handle_out_eq_long
if "%CUR_ARG:~0,3%"=="-o=" goto handle_out_eq_short
if "%CUR_ARG%"=="--quick" goto handle_quick
if "%CUR_ARG%"=="--deep" goto handle_deep
if "%CUR_ARG%"=="--no-vuln" goto handle_novuln
if "%CUR_ARG%"=="--no-portscan" goto handle_noportscan
if "%CUR_ARG%"=="--no-screenshots" goto handle_noscreenshots
if "%CUR_ARG%"=="--low-bandwidth" goto handle_lowbandwidth
if "%CUR_ARG:~0,1%"=="-" goto handle_unknown_flag

if not defined TARGET (
    set "TARGET=%CUR_ARG%"
) else (
    set "BAD_HOST_ARGS=1"
)
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_help
set "HAS_HELP=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_quick
if "%MODE_SET%"=="1" if not "%MODE%"=="quick" set "BAD_HOST_ARGS=1"
set "MODE=quick"
set "MODE_SET=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_deep
if "%MODE_SET%"=="1" if not "%MODE%"=="deep" set "BAD_HOST_ARGS=1"
set "MODE=deep"
set "MODE_SET=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_novuln
set "NO_VULN=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_noportscan
set "NO_PORTSCAN=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_noscreenshots
set "NO_SCREENSHOTS=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_lowbandwidth
set "LOW_BANDWIDTH=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_unknown_flag
set "BAD_HOST_ARGS=1"
set "FORWARD_ARGS=%FORWARD_ARGS% %1"
shift /1
goto parse_loop

:handle_out_flag
if [%2]==[] (
    echo Error: %CUR_ARG% requires a directory path.>&2
    exit /b 1
)
set "OUT_DIR=%~2"
if "%OUT_DIR%"=="" (
    echo Error: %CUR_ARG% requires a directory path.>&2
    exit /b 1
)
shift /1
shift /1
goto parse_loop

:handle_out_eq_long
set "OUT_DIR=%CUR_ARG:~9%"
if "%OUT_DIR%"=="" (
    echo Error: --output= requires a directory path.>&2
    exit /b 1
)
shift /1
goto parse_loop

:handle_out_eq_short
set "OUT_DIR=%CUR_ARG:~3%"
if "%OUT_DIR%"=="" (
    echo Error: -o= requires a directory path.>&2
    exit /b 1
)
shift /1
goto parse_loop

:parse_done
set "OUT_MOUNT="
if "%HAS_HELP%"=="1" goto build_env

if not defined OUT_DIR set "OUT_DIR=%SCRIPT_DIR%"

for %%I in ("%OUT_DIR%") do set "ABS_OUT_DIR=%%~fI"
if not "%ABS_OUT_DIR:~3,1%"=="" if "%ABS_OUT_DIR:~-1%"=="\" set "ABS_OUT_DIR=%ABS_OUT_DIR:~0,-1%"

if exist "%ABS_OUT_DIR%" if not exist "%ABS_OUT_DIR%\" (
    echo Error: Output path "%ABS_OUT_DIR%" exists and is not a directory.>&2
    exit /b 1
)

if not exist "%ABS_OUT_DIR%\" (
    mkdir "%ABS_OUT_DIR%" 2>nul
    if errorlevel 1 (
        echo Error: Cannot create output directory "%ABS_OUT_DIR%".>&2
        exit /b 1
    )
)

set "PROBE_FILE=%ABS_OUT_DIR%\.kartoos_write_test.%RANDOM%"
type nul > "%PROBE_FILE%" 2>nul
if errorlevel 1 (
    echo Error: Output directory "%ABS_OUT_DIR%" is not writable.>&2
    exit /b 1
)
del /q "%PROBE_FILE%" >nul 2>nul

if not exist "%SCRIPT_DIR%output_creation\create_output.cmd" (
    echo Error: cant create output struct ^(missing "%SCRIPT_DIR%output_creation\create_output.cmd"^)>&2
    exit /b 1
)

for /f "usebackq delims=" %%S in (`powershell -NoProfile -Command "[DateTime]::UtcNow.ToString('yyyy-MM-dd_HH-mm-ss')"`) do set "RUN_TIMESTAMP=%%S"
set "CREATE_EXTRA="
if "%BAD_HOST_ARGS%"=="0" if defined TARGET (
    powershell -NoProfile -Command "function Test-IdnLabelChars([string]$L){if([string]::IsNullOrEmpty($L) -or $L.StartsWith('-') -or $L.EndsWith('-')){return $false};$okCats=@('UppercaseLetter','LowercaseLetter','TitlecaseLetter','ModifierLetter','OtherLetter','NonSpacingMark','SpacingCombiningMark','DecimalDigitNumber');$mCats=@('NonSpacingMark','SpacingCombiningMark','EnclosingMark');for($i=0;$i -lt $L.Length;){$c=$L[$i];$step=1;if([char]::IsSurrogate($c)){if(-not [char]::IsSurrogatePair($L,$i)){return $false};$cat=[System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($L,$i).ToString();$step=2}else{$cp=[int][char]$c;if($cp -lt 0x80){if(-not(($cp -ge 0x41 -and $cp -le 0x5A) -or ($cp -ge 0x61 -and $cp -le 0x7A) -or ($cp -ge 0x30 -and $cp -le 0x39) -or $cp -eq 0x2D)){return $false};$i+=1;continue};$cat=[System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($L,$i).ToString()};if($i -eq 0 -and ($mCats -contains $cat)){return $false};if(-not($okCats -contains $cat)){return $false};$i+=$step};return $true}; $d=$env:TARGET; $ok=$true; if([string]::IsNullOrEmpty($d)){$ok=$false}; if($ok){for($i=0;$i -lt $d.Length;$i++){$ch=$d[$i];if([char]::IsWhiteSpace($ch) -or [int][char]$ch -lt 0x20 -or [int][char]$ch -eq 0x7F){$ok=$false;break}}}; if($ok -and (-not $d.Contains('.') -or $d.StartsWith('.') -or $d.EndsWith('.') -or $d.Contains('..'))){$ok=$false}; $ls=if($ok){$d.Split('.')}else{@()}; if($ls.Count -lt 2){$ok=$false}; $idn=New-Object System.Globalization.IdnMapping; $idn.UseStd3AsciiRules=$true; $al=@(); $dt=''; $re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'; if($ok){for($idx=0;$idx -lt $ls.Count;$idx++){$l=$ls[$idx];if([string]::IsNullOrEmpty($l)){$ok=$false;break};$asc=$true;for($k=0;$k -lt $l.Length;$k++){if([int][char]$l[$k] -ge 0x80){$asc=$false;break}};if($asc){if($l.Length -gt 63 -or ($l -notmatch $re)){$ok=$false;break};$lw=$l.ToLowerInvariant();if($lw.StartsWith('xn--')){if($lw.Length -le 4){$ok=$false;break};try{$u=$idn.GetUnicode($lw);$a=$idn.GetAscii($u).ToLowerInvariant()}catch{$ok=$false;break};if($a -ne $lw){$ok=$false;break};$ua=$true;for($k=0;$k -lt $u.Length;$k++){if([int][char]$u[$k] -ge 0x80){$ua=$false;break}};if($ua -or -not(Test-IdnLabelChars $u)){$ok=$false;break};if($idx -eq $ls.Count-1){$dt=$u}};$al+=$lw}else{if($l.ToLowerInvariant().StartsWith('xn--') -or -not(Test-IdnLabelChars $l)){$ok=$false;break};try{$a=$idn.GetAscii($l).ToLowerInvariant();$u=$idn.GetUnicode($a);$a2=$idn.GetAscii($u).ToLowerInvariant()}catch{$ok=$false;break};if($a -ne $a2 -or $a.Length -lt 1 -or $a.Length -gt 63 -or ($a -notmatch $re)){$ok=$false;break};if($idx -eq $ls.Count-1){$dt=$u};$al+=$a}}}; if($ok -and (($al -join '.').Length -gt 253)){$ok=$false}; if($ok){$t=$al[$al.Count-1];if($t.StartsWith('xn--')){if([string]::IsNullOrEmpty($dt)){$ok=$false}else{$lc=@('UppercaseLetter','LowercaseLetter','TitlecaseLetter','ModifierLetter','OtherLetter');$hl=$false;for($i=0;$i -lt $dt.Length;){if($lc -contains [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($dt,$i).ToString()){$hl=$true;break};$i+=if([char]::IsSurrogatePair($dt,$i)){2}else{1}};if(-not $hl){$ok=$false}}}elseif($t -notmatch '^[a-z]{2,63}$'){$ok=$false}}; if(-not $ok){exit 1}"
    if not errorlevel 1 (
        set "CREATE_EXTRA="%TARGET%" --timestamp "%RUN_TIMESTAMP%""
        if "%MODE%"=="quick" set "CREATE_EXTRA="%TARGET%" --timestamp "%RUN_TIMESTAMP%" --quick"
        if "%MODE%"=="deep" set "CREATE_EXTRA="%TARGET%" --timestamp "%RUN_TIMESTAMP%" --deep"
    )
)
if defined CREATE_EXTRA if "%NO_VULN%"=="1" set "CREATE_EXTRA=%CREATE_EXTRA% --no-vuln"
if defined CREATE_EXTRA if "%NO_PORTSCAN%"=="1" set "CREATE_EXTRA=%CREATE_EXTRA% --no-portscan"
if defined CREATE_EXTRA if "%NO_SCREENSHOTS%"=="1" set "CREATE_EXTRA=%CREATE_EXTRA% --no-screenshots"

cmd /c ""%SCRIPT_DIR%output_creation\create_output.cmd" "%ABS_OUT_DIR%" %CREATE_EXTRA%"
if errorlevel 1 (
    echo Error: cant create output struct>&2
    exit /b 1
)

set "HOST_OUT_ENV=%ABS_OUT_DIR%"
if "%HOST_OUT_ENV:~-1%"=="\" set "HOST_OUT_ENV=%HOST_OUT_ENV%."
set "OUT_MOUNT=-v "%ABS_OUT_DIR%:/output" -e "KARTOOS_HOST_OUT=%HOST_OUT_ENV%" -e "KARTOOS_RUN_TIMESTAMP=%RUN_TIMESTAMP%""

:build_env
set "ENV_ARG="
if exist "%SCRIPT_DIR%api.env" set "ENV_ARG=--env-file "%SCRIPT_DIR%api.env""

set "WS_MOUNT=%CD%"
if "%WS_MOUNT:~-1%"=="\" set "WS_MOUNT=%WS_MOUNT%."
set "DOCKER_TTY=-i"
powershell -NoProfile -Command "if (-not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected)) { exit 0 } else { exit 1 }" 2>nul
if %ERRORLEVEL%==0 set "DOCKER_TTY=-it"
docker run --rm --detach-keys=ctrl-] %DOCKER_TTY% -v "%WS_MOUNT%:/workspace" %OUT_MOUNT% %ENV_ARG% "%IMAGE%"%FORWARD_ARGS%
exit /b %ERRORLEVEL%
