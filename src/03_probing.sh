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
services_map="${scans_logs}/services_map.txt"

: > "$naabu_ports"
: > "$nmap_raw"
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
  if [[ -s "$ips_file" || -f "$dnsx_jsonl" ]]; then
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
  kartoos_ui_tool_start "dnsx-seed"
  KARTOOS_TOOL_TIMEOUT=180 kartoos_run_tool dnsx -l "$seed_hosts" -a -aaaa -cname -cdn -resp -j \
    -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -auto-wildcard -silent -duc -t 5 -rl 10 -o "$dnsx_jsonl" >/dev/null 2>&1 || dx_rc=$?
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
      tool_failures=$((tool_failures + 1))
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

_parse_gnmap_services() {
  local gnmap_glob=("$@")
  awk '
    /^Host:/ && /Ports:/ {
      line = $0
      sub(/^Host:[[:space:]]*/, "", line)
      split(line, hparts, /[[:space:]]+/)
      host = hparts[1]
      sub(/^.*Ports:[[:space:]]*/, "", line)
      sub(/[[:space:]]*Ignored State:.*$/, "", line)
      n = split(line, entries, /, /)
      for (i = 1; i <= n; i++) {
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", entries[i])
        split(entries[i], f, "/")
        if (f[2] == "open") {
          svc = (f[5] != "" ? f[5] : "unknown")
          ver = f[7]
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", ver)
          out_host = (index(host, ":") > 0 && host !~ /^\[/) ? ("[" host "]") : host
          out = out_host ":" f[1] "/" f[3] " -> " svc
          if (ver != "") {
            out = out " (" ver ")"
          }
          print out
        }
      }
    }
  ' "${gnmap_glob[@]}" | sort -u > "${services_map}.tmp" && mv -f "${services_map}.tmp" "$services_map" || true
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
      naabu_rate=15
      nmap_timeout=150
      nmap_total_timeout=1800
      naabu_mode_args=(-tp 100)
      nmap_mode_args=(-sV --version-intensity 2 --host-timeout 2m)
      ;;
    standard)
      naabu_timeout=360
      naabu_rate=30
      nmap_timeout=270
      nmap_total_timeout=7200
      naabu_mode_args=(-tp 1000)
      nmap_mode_args=(-sV --version-intensity 5 --host-timeout 4m)
      ;;
    deep)
      naabu_timeout=720
      naabu_rate=60
      nmap_timeout=510
      nmap_total_timeout=14400
      naabu_mode_args=(-tp full)
      nmap_mode_args=(-sV -sC --version-intensity 7 --host-timeout 8m)
      ;;
  esac

  if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
    naabu_rate=8
  fi

  local naabu_ok=1
  local nb_rc=0
  kartoos_ui_tool_start "naabu"
  KARTOOS_TOOL_TIMEOUT="$naabu_timeout" kartoos_run_tool naabu -l "$scan_targets" "${naabu_mode_args[@]}" -s c -duc -nc -silent -no-stdin \
    -timeout 2s -retries 1 -rate "$naabu_rate" -o "$naabu_ports" >/dev/null 2>&1 || nb_rc=$?
  if kartoos_tool_was_interrupted "$nb_rc"; then
    naabu_ok=0
    : > "$naabu_ports"
    kartoos_ui_tool_skip "naabu" "Ctrl+C"
  elif [[ "$nb_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$nb_rc"; then
    if [[ -s "$naabu_ports" ]]; then
      sort -u -o "$naabu_ports" "$naabu_ports"
      open_port_count="$(wc -l < "$naabu_ports" | tr -d '[:space:]')"
    fi
    if kartoos_tool_was_timed_out "$nb_rc"; then
      tool_failures=$((tool_failures + 1))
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
  local -a gnmap_files=()
  kartoos_ui_tool_start "nmap"

  if [[ "$naabu_ok" -eq 1 && -s "$naabu_ports" ]]; then
    local host_port_groups="${stage_tmp}/host_ports.tsv"
    local nmap_started_at="$SECONDS"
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

    local idx=0
    while IFS=$'\t' read -r scan_host raw_ports; do
      [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && break
      [[ -z "$scan_host" || -z "$raw_ports" ]] && continue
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
      local dedup_ports
      dedup_ports="$(printf '%s\n' "$raw_ports" | tr ',' '\n' | sort -nu | paste -sd, -)"
      local gnmap_file="${stage_tmp}/nmap_${idx}.gnmap"
      local -a ip6_arg=()
      if [[ "$scan_host" == *:* ]]; then
        ip6_arg=(-6)
      fi
      local per_rc=0
      _kartoos_run_controlled timeout -k 3 "$nmap_current_timeout" nmap -Pn -n --open "${ip6_arg[@]}" "${nmap_mode_args[@]}" -p "$dedup_ports" "$scan_host" -oN - -oG "$gnmap_file" >> "$nmap_raw" 2>/dev/null || per_rc=$?
      if kartoos_tool_was_interrupted "$per_rc"; then
        nmap_rc=130
        [[ -s "$gnmap_file" ]] && gnmap_files+=("$gnmap_file")
        break
      elif [[ "$per_rc" -eq 0 ]]; then
        [[ -s "$gnmap_file" ]] && gnmap_files+=("$gnmap_file")
      elif kartoos_tool_was_timed_out "$per_rc"; then
        nmap_timed_out=1
        nmap_failed=1
        nmap_rc="$per_rc"
        [[ -s "$gnmap_file" ]] && gnmap_files+=("$gnmap_file")
      else
        nmap_failed=1
      fi
    done < "$host_port_groups"
  else
    local gnmap_fallback="${stage_tmp}/nmap_fallback.gnmap"
    local fallback_timeout
    fallback_timeout=$(( nmap_timeout * $(wc -l < "$scan_targets" | tr -d '[:space:]') ))
    (( fallback_timeout > 0 )) || fallback_timeout="$nmap_timeout"
    (( fallback_timeout <= nmap_total_timeout )) || fallback_timeout="$nmap_total_timeout"
    _kartoos_run_controlled timeout -k 3 "$fallback_timeout" nmap -Pn -n --open --top-ports 100 "${nmap_mode_args[@]}" -iL "$scan_targets" -oN "$nmap_raw" -oG "$gnmap_fallback" >/dev/null 2>&1 || nmap_rc=$?
    if [[ -s "$gnmap_fallback" ]]; then
      gnmap_files+=("$gnmap_fallback")
    fi
    if [[ "$nmap_rc" -ne 0 ]] && ! kartoos_tool_was_interrupted "$nmap_rc"; then
      nmap_failed=1
      kartoos_tool_was_timed_out "$nmap_rc" && nmap_timed_out=1
    fi
  fi

  if (( ${#gnmap_files[@]} > 0 )); then
    _parse_gnmap_services "${gnmap_files[@]}"
  fi
  if [[ -s "$services_map" ]]; then
    service_count="$(wc -l < "$services_map" | tr -d '[:space:]')"
  fi

  if kartoos_tool_was_interrupted "$nmap_rc"; then
    kartoos_ui_tool_skip "nmap" "Ctrl+C"
  elif [[ "$nmap_timed_out" -eq 1 ]]; then
    tool_failures=$((tool_failures + 1))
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
