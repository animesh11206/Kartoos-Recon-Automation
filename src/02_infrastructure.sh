#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "02_infrastructure" "IP mapping, ASN enumeration & cloud discovery" "$@" || exit $?

# Reuse Stage 1 DNS answers where possible, fill missing mappings, then derive
# ASN ownership and likely public-cloud asset names from the discovered hosts.

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
infra_dir="$KARTOOS_STAGE_DIR"
infra_logs="${infra_dir}/logs"
mkdir -p "$infra_dir" "$infra_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"

dnsx_jsonl="${infra_logs}/dnsx.jsonl"
dns_records="${infra_dir}/dns_records.txt"
ips_file="${KARTOOS_IPS_FILE:-${infra_dir}/ips.txt}"
sub_ip_map="${KARTOOS_SUBDOMAIN_IP_MAP_FILE:-${infra_dir}/subdomain_ip_map.txt}"

asnmap_json="${infra_logs}/asnmap.jsonl"
ip_asn_map="${infra_dir}/ip_asn_map.txt"
asn_cidrs="${infra_dir}/asn_cidrs.txt"
cloud_raw="${infra_logs}/cloud_enum_raw.txt"
cloud_assets="${infra_dir}/cloud_assets.txt"

: > "$dnsx_jsonl"
: > "$dns_records"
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
record_count=0

cloud_timeout=300
dnsx_threads=60
dnsx_rate=100
dnsx_map_timeout=240
dnsx_retry_count=2
dnsx_query_timeout=3s
dnsx_zone_timeout=60
dnsx_zone_rate=15
case "$KARTOOS_MODE" in
  quick)    cloud_timeout=180 ;;
  standard) cloud_timeout=300 ;;
  deep)     cloud_timeout=600 ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  cloud_timeout=180
  dnsx_threads=5
  dnsx_rate=4
  dnsx_map_timeout=1200
  dnsx_retry_count=1
  dnsx_query_timeout=2s
  dnsx_zone_timeout=30
  dnsx_zone_rate=4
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
  # Prefer Stage 1's structured DNS answers to avoid duplicate queries; resolve
  # names again only when that answer file is unavailable.
  local discovery_dns_json="${sub_dir}/logs/dnsx_alive.jsonl"
  local reused_discovery=0
  local dns_input=""
  local dx_rc=0
  local zone_rc=0
  local zone_jsonl="${stage_tmp}/dnsx_zone.jsonl"
  local zone_errors="${stage_tmp}/dnsx_zone_errors.log"
  local dnsx_progress="${stage_tmp}/dnsx_mapping_progress.log"
  : > "$dnsx_progress"
  kartoos_ui_tool_start "dnsx"
  if [[ -s "$discovery_dns_json" ]]; then
    if cp -f "$discovery_dns_json" "$dnsx_jsonl"; then
      reused_discovery=1
      kartoos_log "dnsx" "reused $(wc -l < "$dnsx_jsonl" | tr -d '[:space:]') discovery DNS answers for infrastructure mapping"
    else
      dx_rc=1
    fi
  else
    if [[ -s "$dns_alive_file" ]]; then
      dns_input="$dns_alive_file"
    elif [[ -s "$all_subs_file" ]]; then
      dns_input="$all_subs_file"
    else
      dns_input="${stage_tmp}/fallback_host.txt"
      printf '%s\n' "$target" > "$dns_input"
    fi
    KARTOOS_TOOL_TIMEOUT="$dnsx_map_timeout" KARTOOS_PROGRESS_FILES="${dnsx_jsonl}|${dnsx_progress}" \
    KARTOOS_PROGRESS_DETAIL_FILE="$dnsx_progress" \
    KARTOOS_STALL_TIMEOUT=60 kartoos_run_tool dnsx -l "$dns_input" -a -aaaa -cdn -asn -resp -j \
      -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -silent -stats -nc -duc -t "$dnsx_threads" -rl "$dnsx_rate" \
      -retry "$dnsx_retry_count" -timeout "$dnsx_query_timeout" -o "$dnsx_jsonl" >/dev/null 2>"$dnsx_progress" || dx_rc=$?
    if [[ -s "$dnsx_progress" ]]; then
      cp -f "$dnsx_progress" "${infra_logs}/dnsx_mapping_progress.log"
    fi
  fi
  if { [[ "$dx_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$dx_rc"; } && ! kartoos_tool_was_interrupted "$dx_rc"; then
    # Ask for zone-level mail, policy, and delegation records once at the apex
    # instead of multiplying these queries across every discovered hostname.
    local zone_targets="${stage_tmp}/dnsx_zone_target.txt"
    printf '%s\n' "$target" > "$zone_targets"
    KARTOOS_TOOL_TIMEOUT="$dnsx_zone_timeout" kartoos_run_tool dnsx -l "$zone_targets" -ns -mx -txt -srv -soa -caa -resp -j \
      -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -silent -stats -nc -duc -t 2 -rl "$dnsx_zone_rate" \
      -retry "$dnsx_retry_count" -timeout "$dnsx_query_timeout" -o "$zone_jsonl" >/dev/null 2>"$zone_errors" || zone_rc=$?
    if [[ -s "$zone_jsonl" ]]; then
      cat "$zone_jsonl" >> "$dnsx_jsonl"
    fi
    if [[ -s "$zone_errors" ]]; then
      cp -f "$zone_errors" "${infra_logs}/dnsx_zone_errors.log"
    fi
  fi
  if kartoos_tool_was_interrupted "$dx_rc"; then
    : > "$dnsx_jsonl"
    : > "$ips_file"
    : > "$sub_ip_map"
    : > "$dns_records"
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

      python3 - "$dnsx_jsonl" "$dns_records" <<'PY'
import json, sys

source, output = sys.argv[1:3]
record_fields = (
    ("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("NS", "ns"),
    ("MX", "mx"), ("TXT", "txt"), ("SRV", "srv"), ("SOA", "soa"),
    ("CAA", "caa"), ("PTR", "ptr"),
)

def values(value):
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        value = [value]
    return [" ".join(str(item).split()) for item in value if item is not None and str(item).strip()]

def display_asn(value):
    if isinstance(value, dict):
        fields = ("as_number", "asn", "as_name", "as_country", "as_range")
        parts = []
        for key in fields:
            found = values(value.get(key))
            if found:
                parts.extend(found)
        return [" ".join(parts)] if parts else [json.dumps(value, sort_keys=True, separators=(",", ":"))]
    if isinstance(value, list):
        return [" ".join(display_asn(item)) for item in value if item not in (None, "")]
    return values(value)

hosts = {}
with open(source, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        try:
            item = json.loads(line)
        except Exception:
            continue
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").strip().lower()
        if not host:
            continue
        entry = hosts.setdefault(host, {"records": {}, "metadata": {}})
        for label, key in record_fields:
            found = values(item.get(key))
            if found:
                entry["records"].setdefault(label, set()).update(found)
        for label, keys in (
            ("TTL", ("ttl",)),
            ("DNS status", ("status_code", "status-code")),
            ("resolver", ("resolver",)),
            ("CDN", ("cdn-name",)),
            ("ASN", ("asn",)),
        ):
            value = next((item.get(key) for key in keys if item.get(key) not in (None, "", [], {})), None)
            found = display_asn(value) if label == "ASN" else values(value)
            if found:
                entry["metadata"].setdefault(label, set()).update(found)
with open(output, "w", encoding="utf-8") as fh:
    for host, entry in sorted(hosts.items()):
        parts = [host]
        for label in ("A", "AAAA", "CNAME", "NS", "MX", "TXT", "SRV", "SOA", "CAA", "PTR"):
            found = entry["records"].get(label, set())
            if found:
                parts.append(f"{label}=" + ", ".join(sorted(found)))
        for label in ("TTL", "DNS status", "resolver", "CDN", "ASN"):
            found = entry["metadata"].get(label, set())
            if found:
                parts.append(f"{label}=" + ", ".join(sorted(found)))
        if len(parts) > 1:
            fh.write(" | ".join(parts) + "\n")
PY
      if [[ -s "$dns_records" ]]; then
        record_count="$(wc -l < "$dns_records" | tr -d '[:space:]')"
      fi
    fi

    if [[ -s "$sub_ip_map" ]]; then
      mapped_count="$(wc -l < "$sub_ip_map" | tr -d '[:space:]')"
    fi
    if [[ -s "$ips_file" ]]; then
      ip_count="$(wc -l < "$ips_file" | tr -d '[:space:]')"
    fi
    if kartoos_tool_was_timed_out "$dx_rc" || kartoos_tool_was_timed_out "$zone_rc"; then
      if (( mapped_count == 0 && ip_count == 0 && record_count == 0 )); then
        tool_failures=$((tool_failures + 1))
      fi
      kartoos_ui_tool_timeout "dnsx" "partial: ${mapped_count} mapped, ${ip_count} ips, ${record_count} records"
    elif kartoos_tool_was_interrupted "$zone_rc"; then
      kartoos_ui_tool_skip "dnsx" "Ctrl+C; address mapping kept"
    elif [[ "$zone_rc" -ne 0 ]]; then
      tool_failures=$((tool_failures + 1))
      kartoos_log "dnsx" "zone metadata lookup failed (exit ${zone_rc}); address mapping completed"
      kartoos_ui_tool_done "dnsx" "${mapped_count} mapped, ${ip_count} ips; zone records unavailable"
    else
      local dns_detail="${mapped_count} mapped, ${ip_count} ips, ${record_count} records"
      (( reused_discovery )) && dns_detail+=" (reused discovery answers)"
      kartoos_ui_tool_done "dnsx" "$dns_detail"
    fi
  else
    : > "$dnsx_jsonl"
    : > "$ips_file"
    : > "$sub_ip_map"
    : > "$dns_records"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx"
  fi
}

_run_asnmap() {
  # Map discovered IPs to ASN ownership and CIDR ranges, then write normalized
  # summaries alongside the raw structured provider output.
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
      if (( range_count == 0 )); then
        tool_failures=$((tool_failures + 1))
      fi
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
  # Derive a compact keyword set from the target and check common cloud asset
  # naming patterns using the current profile's worker settings.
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

  local -a ce_args=(-t 20)
  case "$KARTOOS_MODE" in
    quick)    ce_args=(-qs -t 20) ;;
    standard) ce_args=(-t 20) ;;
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
      if (( cloud_count == 0 )); then
        tool_failures=$((tool_failures + 1))
      fi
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

_kartoos_append_log "[02_infrastructure] Summary: mapped=${mapped_count}, ips=${ip_count}, dns_records=${record_count}, ranges=${range_count}, cloud_assets=${cloud_count} (${tool_failures} error(s))"

kartoos_finish_stage "02_infrastructure" "${ip_count} ips, ${record_count} DNS records, ${range_count} ranges, ${cloud_count} cloud" "$tool_failures" || exit $?
