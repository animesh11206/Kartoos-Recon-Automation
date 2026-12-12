#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "02_infrastructure" "IP mapping, ASN enumeration & cloud discovery" "$@" || exit $?

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
infra_dir="$KARTOOS_STAGE_DIR"
infra_logs="${infra_dir}/logs"
mkdir -p "$infra_dir" "$infra_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"

dnsx_jsonl="${infra_logs}/dnsx.jsonl"
ips_file="${KARTOOS_IPS_FILE:-${infra_dir}/ips.txt}"
sub_ip_map="${KARTOOS_SUBDOMAIN_IP_MAP_FILE:-${infra_dir}/subdomain_ip_map.txt}"

asnmap_json="${infra_logs}/asnmap.jsonl"
ip_asn_map="${infra_dir}/ip_asn_map.txt"
asn_cidrs="${infra_dir}/asn_cidrs.txt"
cloud_raw="${infra_logs}/cloud_enum_raw.txt"
cloud_assets="${infra_dir}/cloud_assets.txt"

: > "$dnsx_jsonl"
: > "$ips_file"
: > "$sub_ip_map"
: > "$asnmap_json"
: > "$ip_asn_map"
: > "$asn_cidrs"
: > "$cloud_raw"
: > "$cloud_assets"

tool_failures=0
mapped_count=0
ip_count=0
range_count=0
cloud_count=0

cloud_timeout=300
dnsx_threads=40
dnsx_rate=40
case "$KARTOOS_MODE" in
  quick)    cloud_timeout=180; dnsx_threads=10; dnsx_rate=25 ;;
  standard) cloud_timeout=300; dnsx_threads=15; dnsx_rate=50 ;;
  deep)     cloud_timeout=600; dnsx_threads=20; dnsx_rate=60 ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  cloud_timeout=180
  dnsx_threads=3
  dnsx_rate=8
fi

stage_tmp="$(mktemp -d)"
_cleanup_02_infrastructure() {
  _kartoos_restore_pause_tty
  _kartoos_prune_empty_files "$infra_dir"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_02_infrastructure EXIT

_run_ip_mapping() {
  local dns_input=""
  if [[ -s "$dns_alive_file" ]]; then
    dns_input="$dns_alive_file"
  elif [[ -s "$all_subs_file" ]]; then
    dns_input="$all_subs_file"
  else
    dns_input="${stage_tmp}/fallback_host.txt"
    printf '%s\n' "$target" > "$dns_input"
  fi

  local dx_rc=0
  kartoos_ui_tool_start "dnsx"
  KARTOOS_TOOL_TIMEOUT=240 kartoos_run_tool dnsx -l "$dns_input" -a -aaaa -cname -cdn -resp -j \
    -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -auto-wildcard -silent -duc -t "$dnsx_threads" -rl "$dnsx_rate" -o "$dnsx_jsonl" >/dev/null 2>&1 || dx_rc=$?
  if kartoos_tool_was_interrupted "$dx_rc"; then
    : > "$dnsx_jsonl"
    : > "$ips_file"
    : > "$sub_ip_map"
    kartoos_ui_tool_skip "dnsx" "Ctrl+C"
  elif [[ "$dx_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$dx_rc"; then
    if [[ -s "$dnsx_jsonl" ]]; then
      {
        (jq -r '.a[]? // empty' "$dnsx_jsonl" 2>/dev/null || true) | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true
        (jq -r '.aaaa[]? // empty' "$dnsx_jsonl" 2>/dev/null || true) | grep -E '^[0-9A-Fa-f:]+$' || true
      } | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sort -u > "$ips_file" || true

      jq -r '
        select(.host != null) |
        (((.a // []) + (.aaaa // [])) | unique) as $ips |
        ((.cname // []) | unique) as $cnames |
        select(($ips | length) > 0 or ($cnames | length) > 0) |
        "\(.host | ascii_downcase) -> \(if ($ips | length) > 0 then ($ips | join(", ")) else "no-ip" end)" +
        (if ($cnames | length) > 0 then " [cname: \($cnames | join(", "))]" else "" end) +
        (if .cdn == true and (.["cdn-name"] // "") != "" then " [cdn: \(.["cdn-name"])]" else "" end)
      ' "$dnsx_jsonl" 2>/dev/null | sort -u > "$sub_ip_map" || true
    fi

    if [[ -s "$sub_ip_map" ]]; then
      mapped_count="$(wc -l < "$sub_ip_map" | tr -d '[:space:]')"
    fi
    if [[ -s "$ips_file" ]]; then
      ip_count="$(wc -l < "$ips_file" | tr -d '[:space:]')"
    fi
    if kartoos_tool_was_timed_out "$dx_rc"; then
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "dnsx" "partial: ${mapped_count} mapped, ${ip_count} ips"
    else
      kartoos_ui_tool_done "dnsx" "${mapped_count} mapped, ${ip_count} ips"
    fi
  else
    : > "$dnsx_jsonl"
    : > "$ips_file"
    : > "$sub_ip_map"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx"
  fi
}

_run_asnmap() {
  local asn_targets="${stage_tmp}/asnmap_targets.txt"
  {
    printf '%s\n' "$target"
    if [[ -s "$ips_file" ]]; then
      cat "$ips_file"
    fi
  } | sed '/^[[:space:]]*$/d' | sort -u > "$asn_targets"

  if ! kartoos_tool_has_key asnmap; then
    kartoos_ui_tool_skip "asnmap" "API key not configured"
    return 0
  fi

  local asn_rc=0
  kartoos_ui_tool_start "asnmap"
  KARTOOS_TOOL_TIMEOUT=180 kartoos_run_tool asnmap -f "$asn_targets" -j -silent -duc -o "$asnmap_json" </dev/null >/dev/null 2>&1 || asn_rc=$?
  if kartoos_tool_was_interrupted "$asn_rc"; then
    : > "$asnmap_json"
    : > "$asn_cidrs"
    : > "$ip_asn_map"
    kartoos_ui_tool_skip "asnmap" "Ctrl+C"
  elif [[ "$asn_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$asn_rc"; then
    if [[ -s "$asnmap_json" ]]; then
      (jq -r '.as_range[]? // empty' "$asnmap_json" 2>/dev/null || true) | sort -u > "$asn_cidrs"
      (jq -r '
        select(.as_number != null or ((.as_range // []) | length) > 0) |
        "\(.input // .ip // "-") -> AS\(.as_number // "?") (\(.as_name // "unknown"), \(.as_country // "-")) [\((.as_range // []) | join(", "))]"
      ' "$asnmap_json" 2>/dev/null || true) | sort -u > "$ip_asn_map"
    fi
    if [[ -s "$asn_cidrs" ]]; then
      range_count="$(wc -l < "$asn_cidrs" | tr -d '[:space:]')"
    fi
    if kartoos_tool_was_timed_out "$asn_rc"; then
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "asnmap" "partial: ${range_count} ranges"
    else
      kartoos_ui_tool_done "asnmap" "${range_count} ranges"
    fi
  else
    : > "$asnmap_json"
    : > "$asn_cidrs"
    : > "$ip_asn_map"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "asnmap"
  fi
}

_run_cloud_enum() {
  local kw_file="${stage_tmp}/cloud_keywords.txt"
  python3 - "$target" "$kw_file" <<'PY'
import sys

dom = sys.argv[1].strip().lower().strip(".")
out_path = sys.argv[2]
parts = [p for p in dom.split(".") if p]
candidates = []

def add(val):
    cleaned = "".join(c for c in val if c.isalnum() or c == "-").strip("-")
    if len(cleaned) >= 3 and cleaned not in candidates:
        candidates.append(cleaned)

if parts:
    add("".join(parts))
    add("-".join(parts))
if len(parts) >= 2:
    body = parts[:-1]
    add("".join(body))
    add("-".join(body))
    two_level = {"co", "com", "net", "org", "gov", "edu", "ac"}
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in two_level:
        add(parts[-3])
        add(parts[-3].replace("-", ""))
    for lbl in body:
        if len(lbl) >= 4:
            add(lbl)
            add(lbl.replace("-", ""))

with open(out_path, "w", encoding="utf-8") as fh:
    for kw in candidates[:5]:
        fh.write(kw + "\n")
PY

  if [[ ! -s "$kw_file" ]]; then
    kartoos_ui_tool_skip "cloud_enum"
    return 0
  fi

  local -a ce_args=(-t 15)
  case "$KARTOOS_MODE" in
    quick)    ce_args=(-qs -t 10) ;;
    standard) ce_args=(-t 15) ;;
    deep)     ce_args=(-t 20) ;;
  esac
  if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
    ce_args=(-qs -t 3)
  fi
  if [[ -s "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" ]]; then
    ce_args+=(-nsf "${KARTOOS_WORDLISTS}/resolvers-trusted.txt")
  fi

  local ce_rc=0
  kartoos_ui_tool_start "cloud_enum"
  KARTOOS_TOOL_TIMEOUT="$cloud_timeout" kartoos_run_tool cloud_enum -kf "$kw_file" -l "$cloud_raw" -f text "${ce_args[@]}" </dev/null >/dev/null 2>&1 || ce_rc=$?
  if kartoos_tool_was_interrupted "$ce_rc"; then
    : > "$cloud_assets"
    kartoos_ui_tool_skip "cloud_enum" "Ctrl+C"
  elif [[ "$ce_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$ce_rc"; then
    if [[ -s "$cloud_raw" ]]; then
      grep -vE '^[[:space:]]*(#|$)' "$cloud_raw" | sort -u > "$cloud_assets" || true
    fi
    if [[ -s "$cloud_assets" ]]; then
      cloud_count="$(wc -l < "$cloud_assets" | tr -d '[:space:]')"
    fi
    if kartoos_tool_was_timed_out "$ce_rc"; then
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "cloud_enum" "partial: ${cloud_count} assets"
    else
      kartoos_ui_tool_done "cloud_enum" "${cloud_count} assets"
    fi
  else
    : > "$cloud_assets"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "cloud_enum"
  fi
}

_kartoos_append_log "[02_infrastructure] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${infra_dir}"

_run_ip_mapping
_run_asnmap
_run_cloud_enum

_kartoos_append_log "[02_infrastructure] Summary: mapped=${mapped_count}, ips=${ip_count}, ranges=${range_count}, cloud_assets=${cloud_count} (${tool_failures} error(s))"

kartoos_finish_stage "02_infrastructure" "${ip_count} ips, ${range_count} ranges, ${cloud_count} cloud" "$tool_failures" || exit $?
