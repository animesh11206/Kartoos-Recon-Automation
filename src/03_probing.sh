#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "03_probing" "Port scanning & service discovery" "$@" || exit $?

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
scans_dir="$KARTOOS_STAGE_DIR"
scans_hosts="${scans_dir}/hosts"
scans_logs="${scans_dir}/logs"
infra_dir="${KARTOOS_INFRA_DIR:-${KARTOOS_RUN_DIR}/recon/02-infrastructure}"
infra_logs="${infra_dir}/logs"
mkdir -p "$scans_dir" "$scans_hosts" "$scans_logs" "$infra_dir" "$infra_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"
ips_file="${KARTOOS_IPS_FILE:-${infra_dir}/ips.txt}"
sub_ip_map="${KARTOOS_SUBDOMAIN_IP_MAP_FILE:-${infra_dir}/subdomain_ip_map.txt}"
dnsx_jsonl="${infra_logs}/dnsx.jsonl"

naabu_ports="${scans_logs}/naabu_ports.txt"
nmap_raw="${scans_logs}/nmap_services.txt"
nmap_jsonl="${scans_logs}/nmap_services.jsonl"
services_map="${scans_logs}/services_map.txt"

: > "$naabu_ports"
: > "$nmap_raw"
: > "$nmap_jsonl"
: > "$services_map"

tool_failures=0
open_port_count=0
service_count=0

stage_tmp="$(mktemp -d)"
_cleanup_03_probing() {
  _kartoos_restore_pause_tty
  _kartoos_prune_empty_files "$scans_dir" "$infra_dir"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_03_probing EXIT

_seed_ips_if_missing() {
  if [[ -s "$ips_file" ]]; then
    return 0
  fi

  local seed_hosts="${stage_tmp}/seed_hosts.txt"
  if [[ -s "$dns_alive_file" ]]; then
    cp -f "$dns_alive_file" "$seed_hosts"
  elif [[ -s "$all_subs_file" ]]; then
    cp -f "$all_subs_file" "$seed_hosts"
  else
    printf '%s\n' "$target" > "$seed_hosts"
  fi

  if ! command -v dnsx >/dev/null 2>&1; then
    return 0
  fi

  local dx_rc=0
  local dnsx_seed_progress="${stage_tmp}/dnsx_seed_progress.log"
  local dnsx_seed_timeout=180 dnsx_seed_retries=2 dnsx_seed_query_timeout=3s dnsx_seed_threads=5 dnsx_seed_rate=20
  if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
    dnsx_seed_timeout=1200
    dnsx_seed_retries=1
    dnsx_seed_query_timeout=2s
    dnsx_seed_threads=5
    dnsx_seed_rate=3
  fi
  : > "$dnsx_seed_progress"
  kartoos_ui_tool_start "dnsx-seed"
  # Seed hosts come from passive discovery, so wildcard detection would add
  # extra queries without improving the address map.
  KARTOOS_TOOL_TIMEOUT="$dnsx_seed_timeout" KARTOOS_PROGRESS_FILES="${dnsx_jsonl}|${dnsx_seed_progress}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$dnsx_seed_progress" KARTOOS_STALL_TIMEOUT=60 \
    kartoos_run_tool dnsx -l "$seed_hosts" -a -aaaa -cname -cdn -resp -j \
    -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -silent -stats -nc -duc -t "$dnsx_seed_threads" -rl "$dnsx_seed_rate" \
    -retry "$dnsx_seed_retries" -timeout "$dnsx_seed_query_timeout" -o "$dnsx_jsonl" >/dev/null 2>"$dnsx_seed_progress" || dx_rc=$?
  if [[ -s "$dnsx_seed_progress" ]]; then
    cp -f "$dnsx_seed_progress" "${infra_logs}/dnsx_seed_progress.log"
  fi
  if kartoos_tool_was_interrupted "$dx_rc"; then
    kartoos_ui_tool_skip "dnsx-seed" "Ctrl+C"
    return 0
  elif [[ "$dx_rc" -ne 0 ]] && ! kartoos_tool_was_timed_out "$dx_rc"; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx-seed"
    return 0
  fi
  if [[ "$dx_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$dx_rc"; then
    if [[ ! -s "$dnsx_jsonl" ]]; then
      if kartoos_tool_was_timed_out "$dx_rc"; then
        tool_failures=$((tool_failures + 1))
        kartoos_ui_tool_timeout "dnsx-seed" "no output"
      else
        kartoos_ui_tool_done "dnsx-seed" "0 mappings"
      fi
      return 0
    fi
    if kartoos_tool_was_timed_out "$dx_rc"; then
      if [[ ! -s "$ips_file" && ! -s "$sub_ip_map" ]]; then
        tool_failures=$((tool_failures + 1))
      fi
    fi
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
    if kartoos_tool_was_timed_out "$dx_rc"; then
      local seed_ip_count=0
      [[ -s "$ips_file" ]] && seed_ip_count="$(wc -l < "$ips_file" | tr -d '[:space:]')"
      kartoos_ui_tool_timeout "dnsx-seed" "partial: ${seed_ip_count} ips"
    else
      kartoos_ui_tool_done "dnsx-seed" "seed mappings ready"
    fi
  fi
}

_parse_nmap_xml_services() {
  local -a xml_files=("$@")
  python3 - "$services_map" "$nmap_jsonl" "${xml_files[@]}" <<'PY'
import json, re, sys, xml.etree.ElementTree as ET

summary_path, jsonl_path = sys.argv[1:3]
xml_paths = sys.argv[3:]
records = {}

def clean(value):
    return " ".join(str(value or "").split())

def display_host(host):
    return f"[{host}]" if ":" in host and not host.startswith("[") else host

def read_hosts(path):
    try:
        return ET.parse(path).getroot().findall("host")
    except (OSError, ET.ParseError):
        # A timed-out Nmap process can leave a truncated document. Recover any
        # fully written host blocks so completed targets remain reportable.
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                raw = fh.read()
            blocks = re.findall(r"<host(?:\s[^>]*)?>.*?</host>", raw, flags=re.DOTALL)
            if not blocks:
                return []
            recovered = ET.fromstring("<nmaprun>" + "".join(blocks) + "</nmaprun>")
            return recovered.findall("host")
        except (OSError, ET.ParseError):
            return []

for path in xml_paths:
    for host_node in read_hosts(path):
        addresses = host_node.findall("address")
        address = next((node.get("addr", "") for node in addresses if node.get("addrtype") in ("ipv4", "ipv6")), "")
        if not address:
            address = next((node.get("addr", "") for node in addresses), "")
        if not address:
            continue
        hostnames = sorted({clean(node.get("name")) for node in host_node.findall("./hostnames/hostname") if clean(node.get("name"))})
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            state = state_node.get("state", "") if state_node is not None else ""
            if state != "open":
                continue
            service_node = port_node.find("service")
            service_attrs = dict(service_node.attrib) if service_node is not None else {}
            service_name = clean(service_attrs.get("name")) or "unknown"
            tunnel = clean(service_attrs.get("tunnel"))
            if tunnel == "ssl" and not service_name.lower().startswith("ssl/"):
                service_name = "ssl/" + service_name
            cpes = sorted({clean(node.text) for node in (service_node.findall("cpe") if service_node is not None else []) if clean(node.text)})
            scripts = []
            for node in port_node.findall("script"):
                scripts.append({"id": clean(node.get("id")) or "script", "output": clean(node.get("output"))})
            scripts.sort(key=lambda item: (item["id"], item["output"]))
            record = {
                "host": address,
                "hostnames": hostnames,
                "port": int(port_node.get("portid", "0")),
                "protocol": port_node.get("protocol", ""),
                "state": state,
                "state_reason": state_node.get("reason", "") if state_node is not None else "",
                "service": {
                    key: service_attrs[key] for key in ("name", "product", "version", "extrainfo", "tunnel", "method", "conf")
                    if service_attrs.get(key)
                },
                "cpe": cpes,
                "scripts": scripts,
            }
            records[(record["host"], record["port"], record["protocol"])] = record

json_rows = []
text_rows = []
for _, record in sorted(records.items()):
    json_rows.append(json.dumps(record, sort_keys=True))
    service = record["service"]
    description = " ".join(clean(service.get(field)) for field in ("product", "version", "extrainfo") if clean(service.get(field)))
    service_name = clean(service.get("name")) or "unknown"
    if clean(service.get("tunnel")) == "ssl" and not service_name.lower().startswith("ssl/"):
        service_name = "ssl/" + service_name
    row = f"{display_host(record['host'])}:{record['port']}/{record['protocol']} -> {service_name}"
    if description:
        row += f" ({description})"
    if service.get("conf"):
        row += f" [confidence:{service['conf']}/10]"
    if record["cpe"]:
        row += " [CPE: " + ", ".join(record["cpe"]) + "]"
    if record["scripts"]:
        details = []
        for script in record["scripts"]:
            detail = script["id"]
            if script["output"]:
                detail += "=" + script["output"][:400]
            details.append(detail)
        row += " [NSE: " + " | ".join(details) + "]"
    text_rows.append(row)

with open(jsonl_path, "w", encoding="utf-8") as fh:
    for row in json_rows:
        fh.write(row + "\n")
with open(summary_path, "w", encoding="utf-8") as fh:
    for row in text_rows:
        fh.write(row + "\n")
PY
}

_run_port_and_service_scan() {
  if [[ "$KARTOOS_NO_PORTSCAN" -eq 1 ]]; then
    kartoos_ui_tool_skip "naabu"
    kartoos_ui_tool_skip "nmap"
    return 0
  fi

  _seed_ips_if_missing

  local scan_targets="${stage_tmp}/portscan_targets.txt"
  : > "$scan_targets"
  if [[ -s "$ips_file" ]]; then
    grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$ips_file" > "$scan_targets" 2>/dev/null || true
    [[ ! -s "$scan_targets" ]] && cp -f "$ips_file" "$scan_targets"
  elif [[ -s "$dns_alive_file" ]]; then
    cp -f "$dns_alive_file" "$scan_targets"
  else
    printf '%s\n' "$target" > "$scan_targets"
  fi

  local naabu_timeout=360
  local naabu_rate=25
  local nmap_timeout=270
  local nmap_total_timeout=7200
  local -a naabu_mode_args=(-tp 1000)
  local -a nmap_mode_args=(-sV --version-intensity 5 --host-timeout 4m)
  case "$KARTOOS_MODE" in
    quick)
      naabu_timeout=180
      naabu_rate=100
      nmap_timeout=150
      nmap_total_timeout=600
      naabu_mode_args=(-tp 100)
      nmap_mode_args=(-sV --version-intensity 0 --max-retries 1 --host-timeout 45s --stats-every 10s)
      ;;
    standard)
      naabu_timeout=360
      naabu_rate=100
      nmap_timeout=270
      nmap_total_timeout=7200
      naabu_mode_args=(-tp 1000)
      nmap_mode_args=(-sV --version-intensity 5 --host-timeout 4m --stats-every 10s)
      ;;
    deep)
      naabu_timeout=720
      naabu_rate=100
      nmap_timeout=510
      nmap_total_timeout=14400
      naabu_mode_args=(-tp full)
      nmap_mode_args=(-sV -sC --version-intensity 7 --host-timeout 8m --stats-every 10s)
      ;;
  esac

  if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
    naabu_rate=8
  fi

  local naabu_ok=1
  local nb_rc=0
  local naabu_progress="${scans_logs}/naabu_progress.log"
  local naabu_errors="${scans_logs}/naabu_errors.log"
  local naabu_metrics_port=63636
  local naabu_probe_count=0
  : > "$naabu_progress"
  : > "$naabu_errors"
  kartoos_ui_tool_start "naabu"
  KARTOOS_ACTIVE_TOOL=naabu KARTOOS_TOOL_TIMEOUT="$naabu_timeout" KARTOOS_PROGRESS_DETAIL_FILE="$naabu_progress" \
  kartoos_run_tool python3 "${SCRIPT_DIR}/lib/naabu_monitor.py" "$naabu_progress" \
    "http://127.0.0.1:${naabu_metrics_port}/metrics" 5 -- \
    naabu -l "$scan_targets" "${naabu_mode_args[@]}" -s c -duc -nc -silent -mp "$naabu_metrics_port" -no-stdin \
    -timeout 2s -retries 1 -rate "$naabu_rate" -o "$naabu_ports" 2>"$naabu_errors" || nb_rc=$?
  if kartoos_tool_was_interrupted "$nb_rc"; then
    naabu_ok=0
    : > "$naabu_ports"
    kartoos_ui_tool_skip "naabu" "Ctrl+C"
  elif [[ "$nb_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$nb_rc"; then
    if [[ -s "$naabu_ports" ]]; then
      sort -u -o "$naabu_ports" "$naabu_ports"
      open_port_count="$(wc -l < "$naabu_ports" | tr -d '[:space:]')"
    fi
    naabu_probe_count="$(sed -nE 's/.*Probes:[[:space:]]*([0-9]+)\/.*/\1/p' "$naabu_progress" | tail -n 1 | tr -d '[:space:]')"
    [[ "$naabu_probe_count" =~ ^[0-9]+$ ]] || naabu_probe_count=0
    if kartoos_tool_was_timed_out "$nb_rc"; then
      # Quick scans have a hard budget. If the scanner made measured progress,
      # keep its partial result without marking the whole stage as broken.
      if (( naabu_probe_count == 0 )); then
        tool_failures=$((tool_failures + 1))
      else
        kartoos_log "naabu" "quick scan cap reached after ${naabu_probe_count} probes; retaining ${open_port_count} open-port result(s)"
      fi
      kartoos_ui_tool_timeout "naabu" "partial: ${open_port_count} open"
    else
      kartoos_ui_tool_done "naabu" "${open_port_count} open"
    fi
  else
    naabu_ok=0
    : > "$naabu_ports"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "naabu"
  fi

  if [[ "$naabu_ok" -eq 1 && ! -s "$naabu_ports" ]]; then
    kartoos_ui_tool_skip "nmap"
    return 0
  fi

  local nmap_failed=0
  local nmap_timed_out=0
  local nmap_rc=0
  local nmap_progress="${scans_logs}/nmap_progress.log"
  : > "$nmap_progress"
  local nmap_started_at="$SECONDS"
  local -a nmap_xml_files=()
  kartoos_ui_tool_start "nmap"

  if [[ "$naabu_ok" -eq 1 && -s "$naabu_ports" ]]; then
    local host_port_groups="${stage_tmp}/host_ports.tsv"
    local nmap_hosts_total=0
    local nmap_hosts_done=0
    awk '
      /:/ {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        sub(/[[:space:]]+$/, "", line)
        idx = match(line, /:[0-9]+$/)
        if (idx > 0) {
          host = substr(line, 1, idx - 1)
          port = substr(line, idx + 1)
          gsub(/^\[|\]$/, "", host)
          if (host != "" && port ~ /^[0-9]+$/) {
            ports[host] = (host in ports ? ports[host] "," port : port)
          }
        }
      }
      END {
        for (h in ports) {
          print h "\t" ports[h]
        }
      }
    ' "$naabu_ports" > "$host_port_groups"
    nmap_hosts_total="$(wc -l < "$host_port_groups" | tr -d '[:space:]')"

    local host_ports_sorted="${stage_tmp}/host_ports_sorted.tsv"
    local nmap_batches="${stage_tmp}/nmap_batches.tsv"
    : > "$host_ports_sorted"
    while IFS=$'\t' read -r scan_host raw_ports; do
      [[ -n "$scan_host" && -n "$raw_ports" ]] || continue
      local normalized_ports
      normalized_ports="$(printf '%s\n' "$raw_ports" | tr ',' '\n' | sort -nu | paste -sd, -)"
      local address_family=4
      [[ "$scan_host" == *:* ]] && address_family=6
      printf '%s\t%s\t%s\n' "$address_family" "$normalized_ports" "$scan_host" >> "$host_ports_sorted"
    done < "$host_port_groups"
    sort -t $'\t' -k1,1n -k2,2 -k3,3 -o "$host_ports_sorted" "$host_ports_sorted"
    awk -F '\t' '
      NR == 1 { family = $1; ports = $2; hosts = $3; count = 1; next }
      $1 == family && $2 == ports { hosts = hosts " " $3; count++; next }
      { print family "\t" ports "\t" hosts "\t" count; family = $1; ports = $2; hosts = $3; count = 1 }
      END { if (NR > 0) print family "\t" ports "\t" hosts "\t" count }
    ' "$host_ports_sorted" > "$nmap_batches"
    local nmap_batches_total
    nmap_batches_total="$(wc -l < "$nmap_batches" | tr -d '[:space:]')"
    local -a nmap_hostgroup_args=(--max-hostgroup 4)
    [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]] && nmap_hostgroup_args=(--max-hostgroup 2)

    local idx=0
    while IFS=$'\t' read -r address_family dedup_ports batch_hosts batch_host_count; do
      [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && break
      [[ -z "$dedup_ports" || -z "$batch_hosts" ]] && continue
      local nmap_remaining=$(( nmap_total_timeout - (SECONDS - nmap_started_at) ))
      if (( nmap_remaining <= 0 )); then
        nmap_timed_out=1
        nmap_failed=1
        nmap_rc=124
        break
      fi
      local nmap_current_timeout="$nmap_timeout"
      (( nmap_remaining < nmap_current_timeout )) && nmap_current_timeout="$nmap_remaining"
      idx=$((idx + 1))
      local -a nmap_group_targets=()
      read -r -a nmap_group_targets <<< "$batch_hosts"
      local batch_port_count
      batch_port_count="$(awk -F, 'NF { print NF; exit }' <<< "$dedup_ports")"
      local nmap_xml_file="${scans_logs}/nmap_${idx}.xml"
      local -a ip6_arg=()
      [[ "$address_family" -eq 6 ]] && ip6_arg=(-6)
      printf 'Hosts: %s/%s | batch %s/%s, %s host(s), %s port(s)\n' \
        "$nmap_hosts_done" "$nmap_hosts_total" "$idx" "$nmap_batches_total" "$batch_host_count" \
        "$batch_port_count" \
        >> "$nmap_progress"
      kartoos_ui_tool_heartbeat "nmap" "$((SECONDS - nmap_started_at))" "$nmap_total_timeout" "$nmap_progress"
      local per_rc=0
      KARTOOS_PROGRESS_DETAIL_FILE="$nmap_progress" \
      _kartoos_run_controlled timeout -k 3 "$nmap_current_timeout" nmap -Pn -n --open "${ip6_arg[@]}" "${nmap_hostgroup_args[@]}" "${nmap_mode_args[@]}" \
        -p "$dedup_ports" "${nmap_group_targets[@]}" -oN - -oX "$nmap_xml_file" >> "$nmap_raw" 2>>"$nmap_progress" || per_rc=$?
      if kartoos_tool_was_interrupted "$per_rc"; then
        nmap_rc=130
        [[ -s "$nmap_xml_file" ]] && nmap_xml_files+=("$nmap_xml_file")
        break
      elif [[ "$per_rc" -eq 0 ]]; then
        [[ -s "$nmap_xml_file" ]] && nmap_xml_files+=("$nmap_xml_file")
      elif kartoos_tool_was_timed_out "$per_rc"; then
        nmap_timed_out=1
        nmap_failed=1
        nmap_rc="$per_rc"
        [[ -s "$nmap_xml_file" ]] && nmap_xml_files+=("$nmap_xml_file")
      else
        nmap_failed=1
      fi
      nmap_hosts_done=$((nmap_hosts_done + batch_host_count))
      printf 'Hosts: %s/%s finished | batch %s/%s\n' \
        "$nmap_hosts_done" "$nmap_hosts_total" "$idx" "$nmap_batches_total" >> "$nmap_progress"
      kartoos_ui_tool_heartbeat "nmap" "$((SECONDS - nmap_started_at))" "$nmap_total_timeout" "$nmap_progress"
    done < "$nmap_batches"
  else
    local nmap_fallback_xml="${scans_logs}/nmap_fallback.xml"
    local fallback_timeout
    local fallback_target_count
    fallback_target_count="$(wc -l < "$scan_targets" | tr -d '[:space:]')"
    fallback_timeout=$(( nmap_timeout * fallback_target_count ))
    (( fallback_timeout > 0 )) || fallback_timeout="$nmap_timeout"
    (( fallback_timeout <= nmap_total_timeout )) || fallback_timeout="$nmap_total_timeout"
    printf 'Targets: 0/%s | fallback top-100 scan\n' "$fallback_target_count" > "$nmap_progress"
    kartoos_ui_tool_heartbeat "nmap" "$((SECONDS - nmap_started_at))" "$fallback_timeout" "$nmap_progress"
    KARTOOS_TOOL_TIMEOUT="$fallback_timeout" KARTOOS_PROGRESS_DETAIL_FILE="$nmap_progress" \
    _kartoos_run_controlled timeout -k 3 "$fallback_timeout" nmap -Pn -n --open --top-ports 100 "${nmap_mode_args[@]}" -iL "$scan_targets" -oN "$nmap_raw" -oX "$nmap_fallback_xml" >/dev/null 2>>"$nmap_progress" || nmap_rc=$?
    if kartoos_tool_was_timed_out "$nmap_rc"; then
      printf 'Targets: scan hit its %ss time cap; partial XML retained\n' "$fallback_timeout" >> "$nmap_progress"
    else
      printf 'Targets: fallback scan finished\n' >> "$nmap_progress"
    fi
    kartoos_ui_tool_heartbeat "nmap" "$((SECONDS - nmap_started_at))" "$fallback_timeout" "$nmap_progress"
    if [[ -s "$nmap_fallback_xml" ]]; then
      nmap_xml_files+=("$nmap_fallback_xml")
    fi
    if [[ "$nmap_rc" -ne 0 ]] && ! kartoos_tool_was_interrupted "$nmap_rc"; then
      nmap_failed=1
      kartoos_tool_was_timed_out "$nmap_rc" && nmap_timed_out=1
    fi
  fi

  if (( ${#nmap_xml_files[@]} > 0 )); then
    _parse_nmap_xml_services "${nmap_xml_files[@]}"
  fi
  if [[ -s "$services_map" ]]; then
    service_count="$(wc -l < "$services_map" | tr -d '[:space:]')"
  fi

  if kartoos_tool_was_interrupted "$nmap_rc"; then
    kartoos_ui_tool_skip "nmap" "Ctrl+C"
  elif [[ "$nmap_timed_out" -eq 1 ]]; then
    local nmap_made_progress=0
    if (( service_count > 0 )) || grep -aEq 'Hosts:[[:space:]]*[1-9][0-9]*/[0-9]+ finished' "$nmap_progress" 2>/dev/null; then
      nmap_made_progress=1
    fi
    if (( nmap_made_progress == 0 )); then
      tool_failures=$((tool_failures + 1))
    fi
    kartoos_ui_tool_timeout "nmap" "partial: ${service_count} services"
  elif [[ "$nmap_failed" -eq 1 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "nmap"
  else
    kartoos_ui_tool_done "nmap" "${service_count} services"
  fi
}

_partition_scans_by_host() {
  if [[ ! -s "$naabu_ports" && ! -s "$services_map" ]]; then
    return 0
  fi

  python3 - "$naabu_ports" "$services_map" "$sub_ip_map" "$scans_hosts" <<'PY'
import os, re, sys

naabu_p, svc_p, map_p, out_root = sys.argv[1:5]

def safe_dir(h: str) -> str:
    h = h.strip().strip("[]").lower()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", h).strip(".")

ip_to_subs = {}
try:
    with open(map_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "->" not in line:
                continue
            sub_part, rest = line.split("->", 1)
            sub = sub_part.strip()
            ips_chunk = rest.split("[", 1)[0]
            for ip in ips_chunk.split(","):
                ip = ip.strip()
                if ip and ip != "no-ip":
                    ip_to_subs.setdefault(ip, set()).add(sub)
except FileNotFoundError:
    pass

host_ports = {}
try:
    with open(naabu_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            s = line.strip()
            if not s or ":" not in s:
                continue
            host, port = s.rsplit(":", 1)
            host = host.strip("[]").lower()
            if host:
                host_ports.setdefault(host, []).append(s)
except FileNotFoundError:
    pass

host_svcs = {}
try:
    with open(svc_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            s = line.strip()
            if not s or ":" not in s:
                continue
            hp = s.split(" ", 1)[0]
            host = hp.split("/", 1)[0].rsplit(":", 1)[0].strip("[]").lower()
            if host:
                host_svcs.setdefault(host, []).append(s)
except FileNotFoundError:
    pass

all_hosts = sorted(set(host_ports.keys()) | set(host_svcs.keys()))
for host in all_hosts:
    dname = safe_dir(host)
    if not dname:
        continue
    hdir = os.path.join(out_root, dname)
    os.makedirs(hdir, exist_ok=True)
    if host in host_ports:
        with open(os.path.join(hdir, "open_ports.txt"), "w", encoding="utf-8") as fh:
            for item in sorted(set(host_ports[host])):
                fh.write(item + "\n")
    if host in host_svcs:
        with open(os.path.join(hdir, "services.txt"), "w", encoding="utf-8") as fh:
            for item in sorted(set(host_svcs[host])):
                fh.write(item + "\n")
    subs = ip_to_subs.get(host)
    if subs:
        with open(os.path.join(hdir, "subdomains.txt"), "w", encoding="utf-8") as fh:
            for s in sorted(subs):
                fh.write(s + "\n")
PY
}

_kartoos_append_log "[03_probing] Profile [${KARTOOS_MODE}] portscan=$([[ "$KARTOOS_NO_PORTSCAN" -eq 1 ]] && printf disabled || printf enabled) for ${KARTOOS_TARGET} -> ${scans_dir}"

_run_port_and_service_scan
_partition_scans_by_host

_kartoos_append_log "[03_probing] Summary: open_ports=${open_port_count}, services=${service_count} (${tool_failures} error(s))"

kartoos_finish_stage "03_probing" "${open_port_count} open, ${service_count} svc" "$tool_failures" || exit $?
