#!/usr/bin/env bash
set -euo pipefail

# Host-side output initializer used by launchers and direct setup commands.
# It validates the target, then creates the same timestamped directory layout
# that the container expects to populate.
# shellcheck source=src/lib/domain_validation.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../src/lib" && pwd)/domain_validation.sh"

print_usage() {
  cat <<'EOF'
Usage:
  create_output.sh <output_root> [<target>] [--quick | --deep] [--no-vuln] [--no-portscan] [--no-screenshots] [--timestamp <UTC timestamp>]
  create_output.sh -h | --help

Creates the Kartoos base output directory structure on the host filesystem.
When <target> is omitted, only ensures <output_root> exists and is writable.
EOF
}

# Parse all output-only flags before constructing paths from the target.
out_root=""
target=""
mode="standard"
mode_set=0
no_vuln=0
no_portscan=0
no_screenshots=0
timestamp="${KARTOOS_RUN_TIMESTAMP:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      print_usage
      exit 0
      ;;
    --quick)
      if [[ "$mode_set" -eq 1 && "$mode" != "quick" ]]; then
        printf 'Error: --quick and --deep cannot be used together.\n' >&2
        exit 1
      fi
      mode="quick"
      mode_set=1
      shift
      ;;
    --deep)
      if [[ "$mode_set" -eq 1 && "$mode" != "deep" ]]; then
        printf 'Error: --quick and --deep cannot be used together.\n' >&2
        exit 1
      fi
      mode="deep"
      mode_set=1
      shift
      ;;
    --no-vuln)
      no_vuln=1
      shift
      ;;
    --no-portscan)
      no_portscan=1
      shift
      ;;
    --no-screenshots)
      no_screenshots=1
      shift
      ;;
    --timestamp)
      if [[ $# -lt 2 || -z "$2" ]]; then
        printf 'Error: --timestamp requires a value.\n' >&2
        exit 1
      fi
      timestamp="$2"
      shift 2
      ;;
    --timestamp=*)
      timestamp="${1#--timestamp=}"
      if [[ -z "$timestamp" ]]; then
        printf 'Error: --timestamp= requires a value.\n' >&2
        exit 1
      fi
      shift
      ;;
    -*)
      printf 'Error: Unknown flag "%s". Run with -h or --help for usage.\n' "$1" >&2
      exit 1
      ;;
    *)
      if [[ -z "$out_root" ]]; then
        out_root="$1"
      elif [[ -z "$target" ]]; then
        target="$1"
      else
        printf 'Error: Unexpected extra argument "%s".\n' "$1" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

if [[ -z "$out_root" ]]; then
  printf 'Error: Missing output root directory.\n' >&2
  print_usage >&2
  exit 1
fi

if [[ "$out_root" == "~" ]]; then
  out_root="$HOME"
elif [[ "$out_root" == "~/"* ]]; then
  out_root="${HOME}/${out_root#~/}"
fi

if [[ -e "$out_root" && ! -d "$out_root" ]]; then
  printf 'Error: Output root "%s" exists and is not a directory.\n' "$out_root" >&2
  exit 1
fi

if ! mkdir -p "$out_root"; then
  printf 'Error: Cannot create output root "%s".\n' "$out_root" >&2
  exit 1
fi

# When invoked with only <output_root>, preparing the root directory is enough.
if [[ -z "$target" ]]; then
  exit 0
fi

if ! is_valid_domain "$target"; then
  printf 'Error: Invalid target "%s". Expected a valid domain name like example.com.\n' "$target" >&2
  exit 1
fi

local_py=""
if command -v python3 >/dev/null 2>&1; then
  local_py="python3"
elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
  local_py="python"
fi

if [[ -n "$local_py" ]] && LC_ALL=C printf '%s' "$target" | grep -q '[^!-~]' 2>/dev/null; then
  target="$(printf '%s' "$target" | "$local_py" -c 'import sys; sys.stdout.write(sys.stdin.buffer.read().decode("utf-8").lower())')"
else
  target="$(printf '%s' "$target" | tr '[:upper:]' '[:lower:]')"
fi

if [[ -z "$timestamp" ]]; then
  timestamp="$(date -u '+%Y-%m-%d_%H-%M-%S.%N')"
  if [[ "$timestamp" == *N ]]; then
    timestamp="${timestamp%.*}.$$"
  fi
elif [[ ! "$timestamp" =~ ^[A-Za-z0-9_.-]+$ || "$timestamp" == *..* ]]; then
  printf 'Error: Invalid timestamp "%s".\n' "$timestamp" >&2
  exit 1
fi

# Mirror the container's timestamped run tree on the host filesystem.
run_dir="${out_root}/${target}/${timestamp}"
recon_dir="${run_dir}/recon"
js_dir="${run_dir}/javascript"

# Keep this inventory aligned with stage output paths; optional sections are
# omitted when the corresponding scan is disabled.
dirs=(
  "${recon_dir}/01-subdomains"
  "${recon_dir}/01-subdomains/logs"
  "${recon_dir}/02-infrastructure"
  "${recon_dir}/02-infrastructure/logs"
  "${recon_dir}/03-scans"
  "${recon_dir}/03-scans/hosts"
  "${recon_dir}/03-scans/logs"
  "${recon_dir}/04-urls"
  "${recon_dir}/04-urls/hosts"
  "${recon_dir}/04-urls/logs"
  "${recon_dir}/05-content-discovery"
  "${recon_dir}/05-content-discovery/hosts"
  "${recon_dir}/05-content-discovery/logs"
  "${recon_dir}/06-httpx"
  "${recon_dir}/06-httpx/hosts"
  "${recon_dir}/06-httpx/logs"
  "${js_dir}/beautified"
  "${js_dir}/hosts"
  "${js_dir}/logs"
)

if [[ "$no_screenshots" -eq 0 ]]; then
  dirs+=("${run_dir}/screenshots" "${run_dir}/screenshots/hosts" "${run_dir}/screenshots/logs")
fi

if [[ "$no_vuln" -eq 0 ]]; then
  dirs+=("${run_dir}/vuln-analysis" "${run_dir}/vuln-analysis/hosts" "${run_dir}/vuln-analysis/logs")
fi

if ! mkdir -p "${dirs[@]}"; then
  printf 'Error: Unable to create output structure under "%s".\n' "$run_dir" >&2
  exit 1
fi

printf '[create_output] Output tree ready: %s\n' "$run_dir"
