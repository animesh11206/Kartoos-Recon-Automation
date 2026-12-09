@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "OUT_ROOT="
set "TARGET="
set "MODE=standard"
set "MODE_SET=0"
set "NO_VULN=0"
set "NO_PORTSCAN=0"
set "NO_SCREENSHOTS=0"
set "TIMESTAMP=%KARTOOS_RUN_TIMESTAMP%"

:parse_args
if [%1]==[] goto args_done

set "CUR=%~1"
if /I "%CUR%"=="-h" goto show_help
if /I "%CUR%"=="--help" goto show_help
if "%CUR%"=="--quick" goto flag_quick
if "%CUR%"=="--deep" goto flag_deep
if "%CUR%"=="--no-vuln" goto flag_novuln
if "%CUR%"=="--no-portscan" goto flag_noportscan
if "%CUR%"=="--no-screenshots" goto flag_noscreenshots
if "%CUR%"=="--timestamp" goto flag_ts
if "%CUR:~0,12%"=="--timestamp=" goto flag_ts_eq
if "%CUR:~0,1%"=="-" goto err_unknown

if not defined OUT_ROOT (
    set "OUT_ROOT=%CUR%"
) else if not defined TARGET (
    set "TARGET=%CUR%"
) else (
    echo Error: Unexpected extra argument "%CUR%".>&2
    exit /b 1
)
shift /1
goto parse_args

:show_help
echo Usage:
echo   create_output.cmd ^<output_root^> [^<target^>] [--quick ^| --deep] [--no-vuln] [--no-portscan] [--no-screenshots] [--timestamp ^<YYYY-MM-DD_HH-MM-SS^>]
echo   create_output.cmd -h ^| --help
echo.
echo Creates the Kartoos base output directory structure on the host filesystem.
echo When ^<target^> is omitted, only ensures ^<output_root^> exists.
exit /b 0

:flag_quick
if "%MODE_SET%"=="1" if not "%MODE%"=="quick" (
    echo Error: --quick and --deep cannot be used together.>&2
    exit /b 1
)
set "MODE=quick"
set "MODE_SET=1"
shift /1
goto parse_args

:flag_deep
if "%MODE_SET%"=="1" if not "%MODE%"=="deep" (
    echo Error: --quick and --deep cannot be used together.>&2
    exit /b 1
)
set "MODE=deep"
set "MODE_SET=1"
shift /1
goto parse_args

:flag_novuln
set "NO_VULN=1"
shift /1
goto parse_args

:flag_noportscan
set "NO_PORTSCAN=1"
shift /1
goto parse_args

:flag_noscreenshots
set "NO_SCREENSHOTS=1"
shift /1
goto parse_args

:flag_ts
if [%2]==[] (
    echo Error: --timestamp requires a value.>&2
    exit /b 1
)
set "TIMESTAMP=%~2"
if "%TIMESTAMP%"=="" (
    echo Error: --timestamp requires a value.>&2
    exit /b 1
)
shift /1
shift /1
goto parse_args

:flag_ts_eq
set "TIMESTAMP=%CUR:~12%"
if "%TIMESTAMP%"=="" (
    echo Error: --timestamp= requires a value.>&2
    exit /b 1
)
shift /1
goto parse_args

:err_unknown
echo Error: Unknown flag "%CUR%". Run with -h or --help for usage.>&2
exit /b 1

:args_done
if not defined OUT_ROOT (
    echo Error: Missing output root directory.>&2
    exit /b 1
)

for %%I in ("%OUT_ROOT%") do set "ABS_OUT_ROOT=%%~fI"
if not "%ABS_OUT_ROOT:~3,1%"=="" if "%ABS_OUT_ROOT:~-1%"=="\" set "ABS_OUT_ROOT=%ABS_OUT_ROOT:~0,-1%"

if exist "%ABS_OUT_ROOT%" if not exist "%ABS_OUT_ROOT%\" (
    echo Error: Output root "%ABS_OUT_ROOT%" exists and is not a directory.>&2
    exit /b 1
)

if not exist "%ABS_OUT_ROOT%\" (
    mkdir "%ABS_OUT_ROOT%" 2>nul
    if errorlevel 1 (
        echo Error: Cannot create output root "%ABS_OUT_ROOT%".>&2
        exit /b 1
    )
)

if not defined TARGET exit /b 0

set "LOWER_TARGET="
for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "function Test-IdnLabelChars([string]$L){if([string]::IsNullOrEmpty($L) -or $L.StartsWith('-') -or $L.EndsWith('-')){return $false};$okCats=@('UppercaseLetter','LowercaseLetter','TitlecaseLetter','ModifierLetter','OtherLetter','NonSpacingMark','SpacingCombiningMark','DecimalDigitNumber');$mCats=@('NonSpacingMark','SpacingCombiningMark','EnclosingMark');for($i=0;$i -lt $L.Length;){$c=$L[$i];$step=1;if([char]::IsSurrogate($c)){if(-not [char]::IsSurrogatePair($L,$i)){return $false};$cat=[System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($L,$i).ToString();$step=2}else{$cp=[int][char]$c;if($cp -lt 0x80){if(-not(($cp -ge 0x41 -and $cp -le 0x5A) -or ($cp -ge 0x61 -and $cp -le 0x7A) -or ($cp -ge 0x30 -and $cp -le 0x39) -or $cp -eq 0x2D)){return $false};$i+=1;continue};$cat=[System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($L,$i).ToString()};if($i -eq 0 -and ($mCats -contains $cat)){return $false};if(-not($okCats -contains $cat)){return $false};$i+=$step};return $true}; $d=$env:TARGET; $ok=$true; if([string]::IsNullOrEmpty($d)){$ok=$false}; if($ok){for($i=0;$i -lt $d.Length;$i++){$ch=$d[$i];if([char]::IsWhiteSpace($ch) -or [int][char]$ch -lt 0x20 -or [int][char]$ch -eq 0x7F){$ok=$false;break}}}; if($ok -and (-not $d.Contains('.') -or $d.StartsWith('.') -or $d.EndsWith('.') -or $d.Contains('..'))){$ok=$false}; $ls=if($ok){$d.Split('.')}else{@()}; if($ls.Count -lt 2){$ok=$false}; $idn=New-Object System.Globalization.IdnMapping; $idn.UseStd3AsciiRules=$true; $al=@(); $dt=''; $re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'; if($ok){for($idx=0;$idx -lt $ls.Count;$idx++){$l=$ls[$idx];if([string]::IsNullOrEmpty($l)){$ok=$false;break};$asc=$true;for($k=0;$k -lt $l.Length;$k++){if([int][char]$l[$k] -ge 0x80){$asc=$false;break}};if($asc){if($l.Length -gt 63 -or ($l -notmatch $re)){$ok=$false;break};$lw=$l.ToLowerInvariant();if($lw.StartsWith('xn--')){if($lw.Length -le 4){$ok=$false;break};try{$u=$idn.GetUnicode($lw);$a=$idn.GetAscii($u).ToLowerInvariant()}catch{$ok=$false;break};if($a -ne $lw){$ok=$false;break};$ua=$true;for($k=0;$k -lt $u.Length;$k++){if([int][char]$u[$k] -ge 0x80){$ua=$false;break}};if($ua -or -not(Test-IdnLabelChars $u)){$ok=$false;break};if($idx -eq $ls.Count-1){$dt=$u}};$al+=$lw}else{if($l.ToLowerInvariant().StartsWith('xn--') -or -not(Test-IdnLabelChars $l)){$ok=$false;break};try{$a=$idn.GetAscii($l).ToLowerInvariant();$u=$idn.GetUnicode($a);$a2=$idn.GetAscii($u).ToLowerInvariant()}catch{$ok=$false;break};if($a -ne $a2 -or $a.Length -lt 1 -or $a.Length -gt 63 -or ($a -notmatch $re)){$ok=$false;break};if($idx -eq $ls.Count-1){$dt=$u};$al+=$a}}}; if($ok -and (($al -join '.').Length -gt 253)){$ok=$false}; if($ok){$t=$al[$al.Count-1];if($t.StartsWith('xn--')){if([string]::IsNullOrEmpty($dt)){$ok=$false}else{$lc=@('UppercaseLetter','LowercaseLetter','TitlecaseLetter','ModifierLetter','OtherLetter');$hl=$false;for($i=0;$i -lt $dt.Length;){if($lc -contains [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($dt,$i).ToString()){$hl=$true;break};$i+=if([char]::IsSurrogatePair($dt,$i)){2}else{1}};if(-not $hl){$ok=$false}}}elseif($t -notmatch '^[a-z]{2,63}$'){$ok=$false}}; if($ok){$d.ToLowerInvariant()}"`) do set "LOWER_TARGET=%%T"
if not defined LOWER_TARGET (
    echo Error: Invalid target "%TARGET%". Expected a valid domain name like example.com.>&2
    exit /b 1
)

if not defined TIMESTAMP (
    for /f "usebackq delims=" %%S in (`powershell -NoProfile -Command "[DateTime]::UtcNow.ToString('yyyy-MM-dd_HH-mm-ss')"`) do set "TIMESTAMP=%%S"
    if not defined TIMESTAMP (
        echo Error: Unable to generate UTC timestamp.>&2
        exit /b 1
    )
) else (
    powershell -NoProfile -Command "if (($env:TIMESTAMP -notmatch '^[A-Za-z0-9_.-]+$') -or $env:TIMESTAMP.Contains('..')) { exit 1 }"
    if errorlevel 1 (
        echo Error: Invalid timestamp "%TIMESTAMP%".>&2
        exit /b 1
    )
)

set "RUN_DIR=%ABS_OUT_ROOT%\%LOWER_TARGET%\%TIMESTAMP%"

for %%D in (
    "recon\01-subdomains"
    "recon\01-subdomains\logs"
    "recon\02-infrastructure"
    "recon\02-infrastructure\logs"
    "recon\03-scans"
    "recon\03-scans\hosts"
    "recon\03-scans\logs"
    "recon\04-urls"
    "recon\04-urls\hosts"
    "recon\04-urls\logs"
    "recon\05-content-discovery"
    "recon\05-content-discovery\hosts"
    "recon\05-content-discovery\logs"
    "recon\06-httpx"
    "recon\06-httpx\hosts"
    "recon\06-httpx\logs"
    "javascript\beautified"
    "javascript\hosts"
    "javascript\logs"
) do (
    if not exist "%RUN_DIR%\%%~D\" (
        mkdir "%RUN_DIR%\%%~D" 2>nul
        if errorlevel 1 (
            echo Error: Unable to create directory "%RUN_DIR%\%%~D".>&2
            exit /b 1
        )
    )
)

if "%NO_SCREENSHOTS%"=="0" (
    for %%S in ("screenshots" "screenshots\hosts" "screenshots\logs") do (
        if not exist "%RUN_DIR%\%%~S\" (
            mkdir "%RUN_DIR%\%%~S" 2>nul
            if errorlevel 1 (
                echo Error: Unable to create directory "%RUN_DIR%\%%~S".>&2
                exit /b 1
            )
        )
    )
)

if "%NO_VULN%"=="0" (
    for %%V in ("vuln-analysis" "vuln-analysis\hosts" "vuln-analysis\logs") do (
        if not exist "%RUN_DIR%\%%~V\" (
            mkdir "%RUN_DIR%\%%~V" 2>nul
            if errorlevel 1 (
                echo Error: Unable to create directory "%RUN_DIR%\%%~V".>&2
                exit /b 1
            )
        )
    )
)

echo [create_output] Output tree ready: %RUN_DIR%
exit /b 0
