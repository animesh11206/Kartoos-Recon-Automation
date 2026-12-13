$ErrorActionPreference = "Stop"

# Create the launcher-side directory tree before Docker starts, so bind mounts
# always point at an existing host directory and share the run timestamp.
function Show-CreateOutputUsage {
    @"
Usage:
  create_output.ps1 <output_root> [<target>] [--quick | --deep] [--no-vuln] [--no-portscan] [--no-screenshots] [--timestamp <UTC timestamp>]
  create_output.ps1 -h | --help

Creates the Kartoos base output directory structure on the host filesystem.
When <target> is omitted, only ensures <output_root> exists and is writable.
"@
}

function Test-IdnLabelChars {
    # Check Unicode category and UTF-16 validity before letting IdnMapping
    # convert the label; this mirrors validation in the container CLI.
    param([string]$Label)

    if ([string]::IsNullOrEmpty($Label) -or $Label.StartsWith('-') -or $Label.EndsWith('-')) {
        return $false
    }

    # Letters, combining marks after the first code point, and decimal digits
    # are valid IDN content; punctuation is limited to DNS hyphen rules.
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
    # Validate DNS syntax, IDN round trips, and TLD rules for host-side setup.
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

$OutRoot = $null
$Target = $null
$Mode = "standard"
$ModeSet = $false
$NoVuln = $false
$NoPortscan = $false
$NoScreenshots = $false
$Timestamp = if ($env:KARTOOS_RUN_TIMESTAMP) { $env:KARTOOS_RUN_TIMESTAMP } else { $null }

# Parse output setup options independently from scan arguments; this helper is
# also useful on its own when a user only wants to prepare an output root.
for ($i = 0; $i -lt $args.Count; $i++) {
    $arg = [string]$args[$i]
    switch -Regex ($arg) {
        '^(-h|--help)$' {
            Show-CreateOutputUsage
            exit 0
        }
        '^--quick$' {
            if ($ModeSet -and $Mode -ne "quick") {
                [Console]::Error.WriteLine("Error: --quick and --deep cannot be used together.")
                exit 1
            }
            $Mode = "quick"
            $ModeSet = $true
            break
        }
        '^--deep$' {
            if ($ModeSet -and $Mode -ne "deep") {
                [Console]::Error.WriteLine("Error: --quick and --deep cannot be used together.")
                exit 1
            }
            $Mode = "deep"
            $ModeSet = $true
            break
        }
        '^--no-vuln$' {
            $NoVuln = $true
            break
        }
        '^--no-portscan$' {
            $NoPortscan = $true
            break
        }
        '^--no-screenshots$' {
            $NoScreenshots = $true
            break
        }
        '^--timestamp$' {
            if ($i + 1 -ge $args.Count -or [string]::IsNullOrWhiteSpace([string]$args[$i + 1])) {
                [Console]::Error.WriteLine("Error: --timestamp requires a value.")
                exit 1
            }
            $i++
            $Timestamp = [string]$args[$i]
            break
        }
        '^--timestamp=(.*)$' {
            $Timestamp = $Matches[1]
            if ([string]::IsNullOrWhiteSpace($Timestamp)) {
                [Console]::Error.WriteLine("Error: --timestamp= requires a value.")
                exit 1
            }
            break
        }
        '^-' {
            [Console]::Error.WriteLine("Error: Unknown flag `"$arg`". Run with -h or --help for usage.")
            exit 1
        }
        default {
            if ([string]::IsNullOrEmpty($OutRoot)) {
                $OutRoot = $arg
            } elseif ([string]::IsNullOrEmpty($Target)) {
                $Target = $arg
            } else {
                [Console]::Error.WriteLine("Error: Unexpected extra argument `"$arg`".")
                exit 1
            }
            break
        }
    }
}

if ([string]::IsNullOrWhiteSpace($OutRoot)) {
    [Console]::Error.WriteLine("Error: Missing output root directory.")
    Show-CreateOutputUsage | ForEach-Object { [Console]::Error.WriteLine($_) }
    exit 1
}

if ($OutRoot -eq "~") {
    $OutRoot = $HOME
} elseif ($OutRoot -match '^~[\\/](.+)$') {
    $OutRoot = Join-Path $HOME $Matches[1]
}

try {
    $AbsOutRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutRoot)
} catch {
    [Console]::Error.WriteLine("Error: Invalid output root `"$OutRoot`": $($_.Exception.Message)")
    exit 2
}

if (Test-Path -LiteralPath $AbsOutRoot -PathType Leaf) {
    [Console]::Error.WriteLine("Error: Output root `"$AbsOutRoot`" exists and is not a directory.")
    exit 1
}

if (-not (Test-Path -LiteralPath $AbsOutRoot -PathType Container)) {
    New-Item -ItemType Directory -Path $AbsOutRoot -Force | Out-Null
}

# When invoked with only <output_root>, preparing the root directory is enough.
# Without a target, setup stops after making the requested root writable.
if ([string]::IsNullOrEmpty($Target)) {
    exit 0
}

if (-not (Test-ValidDomain -Domain $Target)) {
    [Console]::Error.WriteLine("Error: Invalid target `"$Target`". Expected a valid domain name like example.com.")
    exit 1
}

$Target = $Target.ToLowerInvariant()

if ([string]::IsNullOrWhiteSpace($Timestamp)) {
    $Timestamp = [DateTime]::UtcNow.ToString('yyyy-MM-dd_HH-mm-ss.fffffff')
} elseif (($Timestamp -notmatch '^[A-Za-z0-9_.-]+$') -or $Timestamp.Contains('..')) {
    [Console]::Error.WriteLine("Error: Invalid timestamp `"$Timestamp`".")
    exit 1
}

# Relative paths are centralized here so the Linux and Windows launchers create
# equivalent trees for all stages and optional outputs.
$RunDir = Join-Path (Join-Path $AbsOutRoot $Target) $Timestamp

$RelDirs = @(
    "recon\01-subdomains",
    "recon\01-subdomains\logs",
    "recon\02-infrastructure",
    "recon\02-infrastructure\logs",
    "recon\03-scans",
    "recon\03-scans\hosts",
    "recon\03-scans\logs",
    "recon\04-urls",
    "recon\04-urls\hosts",
    "recon\04-urls\logs",
    "recon\05-content-discovery",
    "recon\05-content-discovery\hosts",
    "recon\05-content-discovery\logs",
    "recon\06-httpx",
    "recon\06-httpx\hosts",
    "recon\06-httpx\logs",
    "javascript\beautified",
    "javascript\hosts",
    "javascript\logs"
)

if (-not $NoScreenshots) {
    $RelDirs += "screenshots"
    $RelDirs += "screenshots\hosts"
    $RelDirs += "screenshots\logs"
}

if (-not $NoVuln) {
    $RelDirs += "vuln-analysis"
    $RelDirs += "vuln-analysis\hosts"
    $RelDirs += "vuln-analysis\logs"
}

foreach ($rel in $RelDirs) {
    $full = Join-Path $RunDir $rel
    New-Item -ItemType Directory -Path $full -Force | Out-Null
}

Write-Output "[create_output] Output tree ready: $RunDir"
