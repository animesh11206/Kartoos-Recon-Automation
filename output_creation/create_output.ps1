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

. (Join-Path $PSScriptRoot "..\src\lib\domain_validation.ps1")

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
