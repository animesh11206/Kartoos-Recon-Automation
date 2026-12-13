#!/usr/bin/env bash
set -euo pipefail

# Host-side output initializer used by launchers and direct setup commands.
# It validates the target, then creates the same timestamped directory layout
# that the container expects to populate.
print_usage() {
  cat <<'EOF'
Usage:
  create_output.sh <output_root> [<target>] [--quick | --deep] [--no-vuln] [--no-portscan] [--no-screenshots] [--timestamp <UTC timestamp>]
  create_output.sh -h | --help

Creates the Kartoos base output directory structure on the host filesystem.
When <target> is omitted, only ensures <output_root> exists and is writable.
EOF
}

_kartoos_domain_mode() {
  # Select ASCII, Punycode, or Unicode validation after rejecting whitespace
  # and empty labels that would make later normalization ambiguous.
  local LC_ALL=C
  local domain="$1"
  local printable_ascii_re='^[!-~]+$'
  local domain_chars_re='^[A-Za-z0-9.-]+$'
  local xn_re='(^|\.)[Xx][Nn]--'

  if [[ -z "$domain" || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  if [[ "$domain" =~ $printable_ascii_re ]]; then
    if [[ ! "$domain" =~ $domain_chars_re ]]; then
      return 1
    fi
    if [[ "$domain" =~ $xn_re ]]; then
      KARTOOS_DOMAIN_KIND="idn_ascii"
    else
      KARTOOS_DOMAIN_KIND="ascii"
    fi
  else
    KARTOOS_DOMAIN_KIND="idn"
  fi
  return 0
}

_kartoos_is_valid_ascii_domain() {
  # Enforce DNS total/label lengths, label punctuation, and top-level label form.
  local LC_ALL=C
  local domain="$1"

  if [[ -z "$domain" || ${#domain} -gt 253 || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  local IFS='.'
  local -a labels=()
  read -r -a labels <<< "$domain"

  if (( ${#labels[@]} < 2 )); then
    return 1
  fi

  local label
  local label_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
  local xn_label_re='^[Xx][Nn]--[A-Za-z0-9][A-Za-z0-9-]{1,57}[A-Za-z0-9]$'
  for label in "${labels[@]}"; do
    if [[ -z "$label" || ${#label} -gt 63 || ! "$label" =~ $label_re ]]; then
      return 1
    fi
    if [[ "$label" == [Xx][Nn]--* && ! "$label" =~ $xn_label_re ]]; then
      return 1
    fi
  done

  local tld="${labels[$((${#labels[@]} - 1))]}"
  local tld_alpha_re='^[A-Za-z]{2,63}$'
  if [[ ! "$tld" =~ $tld_alpha_re && ! "$tld" =~ $xn_label_re ]]; then
    return 1
  fi

  return 0
}

is_valid_domain() {
  # Accept ordinary ASCII and valid IDNs, using Python's IDNA codec for the
  # Unicode-to-ASCII equivalence check when Python is available.
  local domain="$1"
  local KARTOOS_DOMAIN_KIND=""

  _kartoos_domain_mode "$domain" || return 1

  if [[ "$KARTOOS_DOMAIN_KIND" == "ascii" ]]; then
    _kartoos_is_valid_ascii_domain "$domain"
    return $?
  fi

  local py_cmd=""
  if command -v python3 >/dev/null 2>&1; then
    py_cmd="python3"
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
    py_cmd="python"
  fi

  if [[ -n "$py_cmd" ]]; then
    printf '%s' "$domain" | "$py_cmd" -c '
import encodings.idna as idna_mod, re, sys, unicodedata

ASCII_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
ASCII_TLD_RE = re.compile(r"^[A-Za-z]{2,63}$")

def valid_idn_chars(label):
    if not label or label[0] == "-" or label[-1] == "-":
        return False
    for i, ch in enumerate(label):
        o = ord(ch)
        if o < 0x80:
            if not (("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == "-"):
                return False
            continue
        cat = unicodedata.category(ch)
        if i == 0 and cat[0] == "M":
            return False
        if cat[0] != "L" and cat not in ("Mn", "Mc", "Nd"):
            return False
    return True

try:
    domain = sys.stdin.buffer.read().decode("utf-8")
except UnicodeDecodeError:
    raise SystemExit(1)

if not domain or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in domain):
    raise SystemExit(1)
if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
    raise SystemExit(1)

labels = domain.split(".")
if len(labels) < 2:
    raise SystemExit(1)

ascii_labels = []
decoded_tld = ""
for idx, label in enumerate(labels):
    if not label:
        raise SystemExit(1)
    if all(ord(c) < 0x80 for c in label):
        if len(label) > 63 or not ASCII_LABEL_RE.match(label):
            raise SystemExit(1)
        lower = label.lower()
        if lower.startswith("xn--"):
            if len(lower) <= 4:
                raise SystemExit(1)
            try:
                u = idna_mod.ToUnicode(lower)
                a = idna_mod.ToASCII(u).decode("ascii").lower()
            except Exception:
                raise SystemExit(1)
            if a != lower or all(ord(c) < 0x80 for c in u) or not valid_idn_chars(u):
                raise SystemExit(1)
            if idx == len(labels) - 1:
                decoded_tld = u
        ascii_labels.append(lower)
    else:
        if label.lower().startswith("xn--") or not valid_idn_chars(label):
            raise SystemExit(1)
        try:
            a = idna_mod.ToASCII(label).decode("ascii").lower()
            u = idna_mod.ToUnicode(a)
            a2 = idna_mod.ToASCII(u).decode("ascii").lower()
        except Exception:
            raise SystemExit(1)
        if a != a2 or len(a) > 63 or not ASCII_LABEL_RE.match(a):
            raise SystemExit(1)
        if idx == len(labels) - 1:
            decoded_tld = u
        ascii_labels.append(a)

if len(".".join(ascii_labels)) > 253:
    raise SystemExit(1)

tld = ascii_labels[-1]
if tld.startswith("xn--"):
    if not decoded_tld or not any(unicodedata.category(c)[0] == "L" for c in decoded_tld):
        raise SystemExit(1)
elif not ASCII_TLD_RE.match(tld):
    raise SystemExit(1)
'
    return $?
  fi

  if [[ "$KARTOOS_DOMAIN_KIND" == "idn_ascii" ]]; then
    _kartoos_is_valid_ascii_domain "$domain"
    return $?
  fi

  return 1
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
