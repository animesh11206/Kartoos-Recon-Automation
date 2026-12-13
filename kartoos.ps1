$ErrorActionPreference = "Stop"

# Windows host launcher: validate the Unicode target, prepare the host output
# directory, then forward scan arguments to the container entrypoint.
$Image = if ($env:KARTOOS_IMAGE) { $env:KARTOOS_IMAGE } else { "kartoos:latest" }

function Test-IdnLabelChars {
    # IDNs must contain valid Unicode letter/mark/digit categories; leading
    # combining marks and malformed UTF-16 surrogate pairs are rejected.
    param([string]$Label)

    if ([string]::IsNullOrEmpty($Label) -or $Label.StartsWith('-') -or $Label.EndsWith('-')) {
        return $false
    }

    # Letters, combining marks after the first code point, and decimal digits
    # are valid IDN content; punctuation is limited to the DNS hyphen rules.
    $allowedCats = @(
        [System.Globalization.UnicodeCategory]::UppercaseLetter,
        [System.Globalization.UnicodeCategory]::LowercaseLetter,
        [System.Globalization.UnicodeCategory]::TitlecaseLetter,
        [System.Globalization.UnicodeCategory]::ModifierLetter,
        [System.Globalization.UnicodeCategory]::OtherLetter,
        [System.Globalization.UnicodeCategory]::NonSpacingMark,
        [System.Globalization.UnicodeCategory]::SpacingCombiningMark,
        [System.Globalization.UnicodeCategory]::DecimalDigitNumber
    )
    $markCats = @(
        [System.Globalization.UnicodeCategory]::NonSpacingMark,
        [System.Globalization.UnicodeCategory]::SpacingCombiningMark,
        [System.Globalization.UnicodeCategory]::EnclosingMark
    )

    # PowerShell strings use UTF-16, so supplementary code points must consume
    # a valid surrogate pair as one Unicode character.
    for ($i = 0; $i -lt $Label.Length; ) {
        $ch = $Label[$i]
        $step = 1
        if ([char]::IsSurrogate($ch)) {
            if (-not [char]::IsSurrogatePair($Label, $i)) {
                return $false
            }
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Label, $i)
            $step = 2
        } else {
            $cp = [int][char]$ch
            if ($cp -lt 0x80) {
                if (-not (($cp -ge 0x41 -and $cp -le 0x5A) -or ($cp -ge 0x61 -and $cp -le 0x7A) -or ($cp -ge 0x30 -and $cp -le 0x39) -or $cp -eq 0x2D)) {
                    return $false
                }
                $i += 1
                continue
            }
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Label, $i)
        }

        if ($i -eq 0 -and ($markCats -contains $cat)) {
            return $false
        }
        if (-not ($allowedCats -contains $cat)) {
            return $false
        }
        $i += $step
    }

    return $true
}

function Test-ValidDomain {
    # Convert each IDN label with STD3 rules and validate DNS limits before any
    # output directory is created or scan request is sent.
    param([string]$Domain)

    if ([string]::IsNullOrEmpty($Domain)) {
        return $false
    }
    for ($i = 0; $i -lt $Domain.Length; $i++) {
        $ch = $Domain[$i]
        if ([char]::IsWhiteSpace($ch)) {
            return $false
        }
        $cp = [int][char]$ch
        if ($cp -lt 0x20 -or $cp -eq 0x7F) {
            return $false
        }
    }
    if (-not $Domain.Contains('.') -or $Domain.StartsWith('.') -or $Domain.EndsWith('.') -or $Domain.Contains('..')) {
        return $false
    }

    $labels = $Domain.Split('.')
    if ($labels.Count -lt 2) {
        return $false
    }

    $idn = New-Object System.Globalization.IdnMapping
    $idn.UseStd3AsciiRules = $true
    $asciiLabels = @()
    $decodedTld = ''
    $asciiLabelRegex = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'

    # Normalize every label to ASCII for DNS length checks, then round-trip
    # Punycode/Unicode labels to reject noncanonical or invalid encodings.
    for ($idx = 0; $idx -lt $labels.Count; $idx++) {
        $label = $labels[$idx]
        if ([string]::IsNullOrEmpty($label)) {
            return $false
        }

        $isAscii = $true
        for ($k = 0; $k -lt $label.Length; $k++) {
            if ([int][char]$label[$k] -ge 0x80) {
                $isAscii = $false
                break
            }
        }

        if ($isAscii) {
            if ($label.Length -gt 63 -or ($label -notmatch $asciiLabelRegex)) {
                return $false
            }
            $lower = $label.ToLowerInvariant()
            if ($lower.StartsWith('xn--')) {
                if ($lower.Length -le 4) {
                    return $false
                }
                try {
                    $u = $idn.GetUnicode($lower)
                    $a = $idn.GetAscii($u).ToLowerInvariant()
                } catch {
                    return $false
                }
                if ($a -ne $lower) {
                    return $false
                }
                $uAscii = $true
                for ($k = 0; $k -lt $u.Length; $k++) {
                    if ([int][char]$u[$k] -ge 0x80) {
                        $uAscii = $false
                        break
                    }
                }
                if ($uAscii -or -not (Test-IdnLabelChars -Label $u)) {
                    return $false
                }
                if ($idx -eq $labels.Count - 1) {
                    $decodedTld = $u
                }
            }
            $asciiLabels += $lower
        } else {
            if ($label.ToLowerInvariant().StartsWith('xn--') -or -not (Test-IdnLabelChars -Label $label)) {
                return $false
            }
            try {
                $a = $idn.GetAscii($label).ToLowerInvariant()
                $u = $idn.GetUnicode($a)
                $a2 = $idn.GetAscii($u).ToLowerInvariant()
            } catch {
                return $false
            }
            if ($a -ne $a2 -or $a.Length -lt 1 -or $a.Length -gt 63 -or ($a -notmatch $asciiLabelRegex)) {
                return $false
            }
            if ($idx -eq $labels.Count - 1) {
                $decodedTld = $u
            }
            $asciiLabels += $a
        }
    }

    $asciiDomain = $asciiLabels -join '.'
    if ($asciiDomain.Length -gt 253) {
        return $false
    }

    # ASCII TLDs must be letters; an IDN TLD must decode to at least one
    # Unicode letter rather than only digits or combining marks.
    $tld = $asciiLabels[$asciiLabels.Count - 1]
    if ($tld.StartsWith('xn--')) {
        if ([string]::IsNullOrEmpty($decodedTld)) {
            return $false
        }
        $letterCats = @(
            [System.Globalization.UnicodeCategory]::UppercaseLetter,
            [System.Globalization.UnicodeCategory]::LowercaseLetter,
            [System.Globalization.UnicodeCategory]::TitlecaseLetter,
            [System.Globalization.UnicodeCategory]::ModifierLetter,
            [System.Globalization.UnicodeCategory]::OtherLetter
        )
        $hasLetter = $false
        for ($i = 0; $i -lt $decodedTld.Length; ) {
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($decodedTld, $i)
            if ($letterCats -contains $cat) {
                $hasLetter = $true
                break
            }
            $i += if ([char]::IsSurrogatePair($decodedTld, $i)) { 2 } else { 1 }
        }
        if (-not $hasLetter) {
            return $false
        }
    } elseif ($tld -notmatch '^[a-z]{2,63}$') {
        return $false
    }

    return $true
}

$OutDir = $null
$HasHelp = $false
$Target = $null
$Mode = "standard"
$ModeSet = $false
$NoVuln = $false
$NoPortscan = $false
$NoScreenshots = $false
$LowBandwidth = $false
$BadHostArgs = $false
$ForwardArgs = @()

# Strip host-only options and retain the scan arguments for Docker. This lets
# -o choose a Windows folder without teaching the Linux container that path.
for ($i = 0; $i -lt $args.Count; $i++) {
    $arg = [string]$args[$i]
    switch -Regex ($arg) {
        '^(-h|--help)$' {
            $HasHelp = $true
            $ForwardArgs += $arg
            break
        }
        '^(-o|--output)$' {
            if ($i + 1 -ge $args.Count -or [string]::IsNullOrWhiteSpace([string]$args[$i + 1])) {
                [Console]::Error.WriteLine("Error: $arg requires a directory path.")
                exit 1
            }
            $i++
            $OutDir = [string]$args[$i]
            break
        }
        '^--output=(.*)$' {
            $OutDir = $Matches[1]
            if ([string]::IsNullOrWhiteSpace($OutDir)) {
                [Console]::Error.WriteLine("Error: --output= requires a directory path.")
                exit 1
            }
            break
        }
        '^-o=(.*)$' {
            $OutDir = $Matches[1]
            if ([string]::IsNullOrWhiteSpace($OutDir)) {
                [Console]::Error.WriteLine("Error: -o= requires a directory path.")
                exit 1
            }
            break
        }
        '^--quick$' {
            if ($ModeSet -and $Mode -ne "quick") {
                $BadHostArgs = $true
            }
            $Mode = "quick"
            $ModeSet = $true
            $ForwardArgs += $arg
            break
        }
        '^--deep$' {
            if ($ModeSet -and $Mode -ne "deep") {
                $BadHostArgs = $true
            }
            $Mode = "deep"
            $ModeSet = $true
            $ForwardArgs += $arg
            break
        }
        '^--no-vuln$' {
            $NoVuln = $true
            $ForwardArgs += $arg
            break
        }
        '^--no-portscan$' {
            $NoPortscan = $true
            $ForwardArgs += $arg
            break
        }
        '^--no-screenshots$' {
            $NoScreenshots = $true
            $ForwardArgs += $arg
            break
        }
        '^--low-bandwidth$' {
            $LowBandwidth = $true
            $ForwardArgs += $arg
            break
        }
        '^-' {
            $BadHostArgs = $true
            $ForwardArgs += $arg
            break
        }
        default {
            if ([string]::IsNullOrEmpty($Target)) {
                $Target = $arg
            } else {
                $BadHostArgs = $true
            }
            $ForwardArgs += $arg
            break
        }
    }
}

if ($HasHelp) {
    $HelpFile = Join-Path $PSScriptRoot "src\lib\help.txt"
    if (Test-Path -LiteralPath $HelpFile -PathType Leaf) {
        Get-Content -LiteralPath $HelpFile
    } else {
        [Console]::Error.WriteLine("Error: Help text is missing: $HelpFile")
        exit 1
    }
    exit 0
}

# Reject invalid targets and unavailable Docker/image conditions up front.
if ($BadHostArgs) {
    [Console]::Error.WriteLine("Error: Conflicting, unknown, or extra arguments. Run kartoos.ps1 --help for usage.")
    exit 2
}
if ([string]::IsNullOrEmpty($Target)) {
    [Console]::Error.WriteLine("Error: Missing target domain. Run kartoos.ps1 --help for usage.")
    exit 2
}
if (-not (Test-ValidDomain -Domain $Target)) {
    [Console]::Error.WriteLine("Error: Invalid target `"$Target`". Expected a valid domain name like example.com.")
    exit 2
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("Error: Docker is not installed or not available on PATH.")
    exit 127
}
$null = & docker info --format '{{.ServerVersion}}' 2>$null
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine("Error: The Docker engine is unavailable. Start Docker and try again.")
    exit 125
}
$null = & docker image inspect $Image 2>$null
if ($LASTEXITCODE -ne 0) {
    [Console]::Error.WriteLine("Error: Docker image `"$Image`" is not available locally. Build or pull it first.")
    exit 1
}

$DockerArgs = @("run", "--rm", "--detach-keys=ctrl-]")

if (-not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected) {
    $DockerArgs += "-it"
} elseif ([Console]::IsInputRedirected) {
    $DockerArgs += "-i"
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = $PSScriptRoot
}

if ($OutDir -eq "~") {
    $OutDir = $HOME
} elseif ($OutDir -match '^~[\\/](.+)$') {
    $OutDir = Join-Path $HOME $Matches[1]
}

if ($OutDir -match '^[A-Za-z]+::') {
    [Console]::Error.WriteLine("Error: Output directory must be a filesystem path.")
    exit 2
}
try {
    $AbsOutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
} catch {
    [Console]::Error.WriteLine("Error: Invalid output directory `"$OutDir`": $($_.Exception.Message)")
    exit 2
}

# A short-lived probe distinguishes a valid directory path from one that the
# current user cannot actually mount and write.
if (Test-Path -LiteralPath $AbsOutDir -PathType Leaf) {
    [Console]::Error.WriteLine("Error: Output path `"$AbsOutDir`" exists and is not a directory.")
    exit 1
}

try {
    if (-not (Test-Path -LiteralPath $AbsOutDir -PathType Container)) {
        New-Item -ItemType Directory -Path $AbsOutDir -Force | Out-Null
    }
    $ProbeFile = Join-Path $AbsOutDir ".kartoos_write_test.$PID"
    [System.IO.File]::WriteAllText($ProbeFile, "")
    Remove-Item -LiteralPath $ProbeFile -Force
} catch {
    [Console]::Error.WriteLine("Error: Cannot create or write to output directory `"$AbsOutDir`": $($_.Exception.Message)")
    exit 1
}

$CreateScript = Join-Path (Join-Path $PSScriptRoot "output_creation") "create_output.ps1"
if (-not (Test-Path -LiteralPath $CreateScript -PathType Leaf)) {
    [Console]::Error.WriteLine("Error: Missing output setup helper: $CreateScript")
    exit 1
}

$RunTimestamp = [DateTime]::UtcNow.ToString('yyyy-MM-dd_HH-mm-ss.fffffff')
# Build the matching host tree with the timestamp that is passed into Docker.
$CreateArgs = @($AbsOutDir, $Target, "--timestamp", $RunTimestamp)
if ($Mode -eq "quick") {
    $CreateArgs += "--quick"
} elseif ($Mode -eq "deep") {
    $CreateArgs += "--deep"
}
if ($NoVuln) {
    $CreateArgs += "--no-vuln"
}
if ($NoPortscan) {
    $CreateArgs += "--no-portscan"
}
if ($NoScreenshots) {
    $CreateArgs += "--no-screenshots"
}

$PsExe = (Get-Process -Id $PID).Path
$PrevErrPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $PsExe -NoProfile -ExecutionPolicy Bypass -File $CreateScript @CreateArgs
$ChildExit = $LASTEXITCODE
$ErrorActionPreference = $PrevErrPref
if ($ChildExit -ne 0) {
    [Console]::Error.WriteLine("Error: Unable to prepare the output tree.")
    exit 1
}

$DockerArgs += @("-v", "${AbsOutDir}:/output", "-e", "KARTOOS_HOST_OUT=$AbsOutDir", "-e", "KARTOOS_RUN_TIMESTAMP=$RunTimestamp")

# Docker reads API keys from the optional dotenv file; only its path is passed,
# while per-tool config files are rendered privately inside the container.
$EnvFile = Join-Path $PSScriptRoot "api.env"
if (Test-Path -LiteralPath $EnvFile) {
    $DockerArgs += @("--env-file", $EnvFile)
}

$DockerArgs += $Image

& docker @DockerArgs @ForwardArgs
exit $LASTEXITCODE
