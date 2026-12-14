$ErrorActionPreference = "Stop"

# Windows host launcher: validate the Unicode target, prepare the host output
# directory, then forward scan arguments to the container entrypoint.
$Image = if ($env:KARTOOS_IMAGE) { $env:KARTOOS_IMAGE } else { "kartoos:latest" }

. (Join-Path $PSScriptRoot "src\lib\domain_validation.ps1")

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
