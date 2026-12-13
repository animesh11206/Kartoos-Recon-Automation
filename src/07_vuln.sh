#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "07_vuln" "Vulnerability scanning (nuclei, nikto, subzy, interactsh)" "$@" || exit $?

# Prepare separate web, template, and takeover inventories so HTTP scanners
# receive responsive URLs while DNS takeover checks retain every subdomain.

if [[ "$KARTOOS_NO_VULN" -eq 1 ]]; then
  if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
    kartoos_ui_module_skip "07_vuln"
  else
    _kartoos_append_log "[07_vuln] Skipping vulnerability scanning for ${KARTOOS_TARGET} (--no-vuln)"
  fi
  exit 0
fi

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
vuln_dir="$KARTOOS_STAGE_DIR"
vuln_hosts="${vuln_dir}/hosts"
vuln_logs="${vuln_dir}/logs"
mkdir -p "$vuln_dir" "$vuln_hosts" "$vuln_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
scans_dir="${KARTOOS_SCANS_DIR:-${KARTOOS_RUN_DIR}/recon/03-scans}"
urls_dir="${KARTOOS_URLS_DIR:-${KARTOOS_RUN_DIR}/recon/04-urls}"
content_dir="${KARTOOS_CONTENT_DIR:-${KARTOOS_RUN_DIR}/recon/05-content-discovery}"
httpx_dir="${KARTOOS_HTTPX_DIR:-${KARTOOS_RUN_DIR}/recon/06-httpx}"
stage5_live_urls="${httpx_dir}/live_urls.txt"

all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
http_alive_file="${KARTOOS_ALIVE_HTTP_FILE:-${sub_dir}/alive_subdomains_http.txt}"
httpx_out="${sub_dir}/logs/httpx_alive.txt"
[[ ! -s "$httpx_out" && -s "${sub_dir}/httpx_alive.txt" ]] && httpx_out="${sub_dir}/httpx_alive.txt"
services_map="${scans_dir}/logs/services_map.txt"
all_urls_file="${urls_dir}/all_urls.txt"
vhosts_txt="${content_dir}/all_vhosts.txt"
api_endpoints_file="${content_dir}/all_api_endpoints.txt"
graphql_leads_file="${content_dir}/all_graphql_leads.txt"

nuclei_jsonl="${vuln_logs}/nuclei.jsonl"
nuclei_findings="${vuln_logs}/nuclei_findings.txt"
nikto_json="${vuln_logs}/nikto.json"
nikto_findings="${vuln_logs}/nikto_findings.txt"
subzy_json="${vuln_logs}/subzy.json"
subzy_findings="${vuln_logs}/subzy_takeovers.txt"
interactsh_jsonl="${vuln_logs}/interactsh.jsonl"
interactsh_payload="${vuln_logs}/interactsh_payload.txt"
interactsh_callbacks="${vuln_logs}/interactsh_callbacks.txt"
vuln_summary="${vuln_dir}/all_vulnerabilities.txt"

: > "$nuclei_jsonl"
: > "$nuclei_findings"
printf '[]\n' > "$nikto_json"
: > "$nikto_findings"
printf '[]\n' > "$subzy_json"
: > "$subzy_findings"
: > "$interactsh_jsonl"
: > "$interactsh_payload"
: > "$interactsh_callbacks"
: > "$vuln_summary"

tool_failures=0
nuclei_count=0
nikto_count=0
subzy_count=0
oob_count=0
total_vuln_count=0

interactsh_pid=0
stage_tmp="$(mktemp -d)"
_cleanup_07_vuln() {
  _kartoos_restore_pause_tty
  if [[ "${interactsh_pid:-0}" -gt 0 ]]; then
    _kartoos_stop_controlled_child "$interactsh_pid"
  fi
  _kartoos_prune_empty_files "$vuln_dir"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_07_vuln EXIT

web_targets="${stage_tmp}/web_targets.txt"
nuclei_targets="${stage_tmp}/nuclei_targets.txt"
subzy_targets="${stage_tmp}/subzy_targets.txt"
: > "$web_targets"
: > "$nuclei_targets"
: > "$subzy_targets"

# Mode calibration
nuclei_timeout=600
nuclei_conc=25
nuclei_rate_limit=60
nuclei_req_timeout=10
nuclei_retries=1
nuclei_max_extra_urls=30
nuclei_max_targets=0
nikto_max_hosts=0
nikto_maxtime=90
nikto_req_timeout=8
nikto_cmd_timeout=120
subzy_timeout=180
subzy_conc=8

case "$KARTOOS_MODE" in
  quick)
    nuclei_timeout=900
    nuclei_conc=25
    nuclei_rate_limit=60
    nuclei_req_timeout=8
    nuclei_retries=1
    nuclei_max_targets=0
    nuclei_max_extra_urls=20
    ;;
  standard)
    nuclei_timeout=1800
    nuclei_conc=25
    nuclei_rate_limit=60
    nuclei_req_timeout=10
    nuclei_retries=1
    nuclei_max_extra_urls=30
    nikto_max_hosts=0
    nikto_maxtime=60
    nikto_req_timeout=8
    nikto_cmd_timeout=90
    subzy_timeout=180
    subzy_conc=12
    ;;
  deep)
    nuclei_timeout=3600
    nuclei_conc=25
    nuclei_rate_limit=60
    nuclei_req_timeout=12
    nuclei_retries=2
    nuclei_max_extra_urls=100
    nikto_max_hosts=0
    nikto_maxtime=120
    nikto_req_timeout=10
    nikto_cmd_timeout=150
    subzy_timeout=300
    subzy_conc=12
    ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  nuclei_timeout=3600
  nuclei_conc=3
  nuclei_rate_limit=3
  nuclei_req_timeout=8
  nuclei_retries=0
  nuclei_max_extra_urls=5
  nikto_max_hosts=0
  nikto_maxtime=45
  nikto_req_timeout=5
  nikto_cmd_timeout=90
  subzy_timeout=120
  subzy_conc=2
fi

_prepare_vuln_targets() {
  # Combine verified hosts, service URLs, crawl/API leads, and DNS-only names;
  # limit extra URL candidates without cutting the baseline host inventory.
  # 1. Base live web targets from Stage 1 httpx, Stage 3 services, and resolvable Stage 4 vhosts
  local -a svc_sources=()
  if [[ -d "${scans_dir}/hosts" ]]; then
    while IFS= read -r sf; do
      [[ -s "$sf" ]] && svc_sources+=("$sf")
    done < <(find "${scans_dir}/hosts" -mindepth 2 -maxdepth 2 -name 'services.txt' 2>/dev/null || true)
  fi
  [[ ${#svc_sources[@]} -eq 0 && -s "$services_map" ]] && svc_sources+=("$services_map")

  {
    [[ -s "$httpx_out" ]] && grep -E '^https?://' "$httpx_out"
    python3 - "$vhosts_txt" "${svc_sources[@]}" <<'PY' || true
import socket, sys, urllib.parse

vhosts_p = sys.argv[1]
svc_files = sys.argv[2:]

for sp in svc_files:
    try:
        with open(sp, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.strip()
                if "->" not in s:
                    continue
                left, right = s.split("->", 1)
                right_l = right.lower()
                if not any(tok in right_l for tok in ("http", "ssl/http")):
                    continue
                hp = left.strip().split("/", 1)[0]
                if ":" not in hp:
                    continue
                host, port = hp.rsplit(":", 1)
                host = host.strip("[]")
                if not host or not port.isdigit() or port in ("80", "443"):
                    continue
                scheme = "https" if ("https" in right_l or "ssl/" in right_l) else "http"
                fmt_host = f"[{host}]" if ":" in host else host
                print(f"{scheme}://{fmt_host}:{port}")
    except FileNotFoundError:
        pass

dns_cache = {}
def resolves(host: str) -> bool:
    if host not in dns_cache:
        try:
            socket.getaddrinfo(host, None)
            dns_cache[host] = True
        except Exception:
            dns_cache[host] = False
    return dns_cache[host]

try:
    with open(vhosts_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "->" not in line:
                continue
            parts = line.strip().split("->", 1)
            vh = parts[0].strip()
            rhs = parts[1].strip().split()[0] if parts[1].strip() else ""
            if not vh or not resolves(vh):
                continue
            scheme = "https"
            port_sfx = ""
            if rhs.startswith(("http://", "https://")):
                p = urllib.parse.urlparse(rhs)
                scheme = p.scheme or "https"
                if p.port and not ((scheme == "http" and p.port == 80) or (scheme == "https" and p.port == 443)):
                    port_sfx = f":{p.port}"
            print(f"{scheme}://{vh}{port_sfx}")
except FileNotFoundError:
    pass
PY
  } | sed 's/[[:space:]]*$//; s#/$##' | awk '!seen[$0]++' > "$web_targets" || true

  # Fallback standalone httpx probe if no prior web URLs exist
  if [[ ! -s "$web_targets" ]] && command -v httpx >/dev/null 2>&1; then
    local seed_hosts="${stage_tmp}/seed_hosts.txt"
    if [[ -s "$http_alive_file" ]]; then
      cp -f "$http_alive_file" "$seed_hosts"
    elif [[ -s "$dns_alive_file" ]]; then
      cp -f "$dns_alive_file" "$seed_hosts"
    elif [[ -s "$all_subs_file" ]]; then
      cp -f "$all_subs_file" "$seed_hosts"
    else
      printf '%s\n' "$target" > "$seed_hosts"
    fi
    local fallback_httpx_timeout=300
    local fallback_httpx_rate=25
    case "$KARTOOS_MODE" in
      quick) fallback_httpx_timeout=180 ;;
      deep) fallback_httpx_timeout=600 ;;
    esac
    if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
      fallback_httpx_timeout=600
      fallback_httpx_rate=5
    fi
    local fallback_host_count fallback_httpx_estimate
    fallback_host_count="$(wc -l < "$seed_hosts" | tr -d '[:space:]')"
    fallback_httpx_estimate=$(( ((fallback_host_count + fallback_httpx_rate - 1) / fallback_httpx_rate) * 2 + 60 ))
    (( fallback_httpx_timeout < fallback_httpx_estimate )) && fallback_httpx_timeout="$fallback_httpx_estimate"
    local fallback_httpx_rc=0
    kartoos_ui_tool_start "httpx-fallback"
    local fallback_httpx_progress="${vuln_logs}/httpx_fallback_progress.log"
    : > "$fallback_httpx_progress"
    KARTOOS_TOOL_TIMEOUT="$fallback_httpx_timeout" \
    KARTOOS_PROGRESS_FILES="${stage_tmp}/fallback_httpx.txt|${fallback_httpx_progress}" \
    KARTOOS_PROGRESS_DETAIL_FILE="$fallback_httpx_progress" \
    KARTOOS_STALL_TIMEOUT=60 kartoos_run_tool httpx -l "$seed_hosts" -silent -stats -si 10 -nc -duc -no-stdin -t 5 -rl "$fallback_httpx_rate" -timeout 8 -retries 1 \
      > "${stage_tmp}/fallback_httpx.txt" 2>"$fallback_httpx_progress" || fallback_httpx_rc=$?
    grep -E '^https?://' "${stage_tmp}/fallback_httpx.txt" 2>/dev/null | sed 's/[[:space:]]*$//; s#/$##' | awk '!seen[$0]++' > "$web_targets" || true
    local fallback_web_count=0
    fallback_web_count="$(wc -l < "$web_targets" | tr -d '[:space:]')"
    if kartoos_tool_was_interrupted "$fallback_httpx_rc"; then
      kartoos_ui_tool_skip "httpx-fallback" "Ctrl+C"
    elif kartoos_tool_was_timed_out "$fallback_httpx_rc"; then
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "httpx-fallback" "partial: ${fallback_web_count} live"
    elif [[ "$fallback_httpx_rc" -ne 0 ]]; then
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_fail "httpx-fallback" "partial: ${fallback_web_count} live"
    else
      kartoos_ui_tool_done "httpx-fallback" "${fallback_web_count} live"
    fi
  fi

  # 2. Nuclei target list = web_targets + API/GraphQL bases + Stage 5 verified live URLs (fallback to all_urls.txt)
  local url_pool="$all_urls_file"
  [[ -s "$stage5_live_urls" ]] && url_pool="$stage5_live_urls"
  {
    if [[ -s "$web_targets" ]]; then
      cat "$web_targets"
    fi
    if [[ -s "$graphql_leads_file" ]]; then
      cat "$graphql_leads_file"
    fi
    if [[ -s "$api_endpoints_file" ]]; then
      cat "$api_endpoints_file"
    fi
    if (( nuclei_max_extra_urls > 0 )) && [[ -s "$url_pool" ]]; then
      grep -E '\?|(/(api|admin|auth|login|graphql|swagger|actuator|upload|debug)|(\.php|\.asp|\.jsp))' "$url_pool" 2>/dev/null \
        | head -n "$nuclei_max_extra_urls" || true
    fi
  } | grep -E '^https?://' | sed 's/[[:space:]]*$//' | awk '!seen[$0]++' > "$nuclei_targets" || true

  if (( nuclei_max_targets > 0 )) && [[ -s "$nuclei_targets" ]]; then
    python3 - "$nuclei_targets" "$target" "$nuclei_max_targets" <<'PY'
import os, re, sys, urllib.parse

path, target, limit_s = sys.argv[1:4]
target = target.rstrip(".").lower()
limit = int(limit_s)
rows = []
seen = set()
try:
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            url = line.strip()
            if not url or url in seen:
                continue
            seen.add(url)
            try:
                parsed = urllib.parse.urlsplit(url)
                host = (parsed.hostname or "").rstrip(".").lower()
            except ValueError:
                continue
            if not host:
                continue
            host_rank = 0 if host == target else (1 if host == "www." + target else 2)
            route = (parsed.path or "/").lower()
            route_rank = 0 if parsed.query or re.search(
                r"/(?:api|auth|login|graphql|swagger|admin|actuator|search)(?:/|$)", route
            ) else (1 if route == "/" else 2)
            rows.append(((host_rank, route_rank, host, url), url))
except OSError:
    pass

rows.sort(key=lambda row: row[0])
temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as out:
    for _, url in rows[:limit]:
        out.write(url + "\n")
os.replace(temporary, path)
PY
    kartoos_log "nuclei" "quick profile capped targets to ${nuclei_max_targets} high-priority URLs"
  fi

  # 3. Subdomain takeover candidates (all discovered subdomains, since dangling CNAMEs may not respond to HTTP)
  {
    if [[ -s "$all_subs_file" ]]; then
      cat "$all_subs_file"
    fi
    if [[ -s "$dns_alive_file" ]]; then
      cat "$dns_alive_file"
    fi
    if [[ -s "$http_alive_file" ]]; then
      cat "$http_alive_file"
    fi
  } | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sed '/^$/d' | sort -u > "$subzy_targets" || true

  if [[ ! -s "$subzy_targets" ]]; then
    printf '%s\n' "$target" > "$subzy_targets"
  fi
}

_start_interactsh_deep() {
  if [[ "$KARTOOS_MODE" != "deep" ]]; then
    kartoos_ui_tool_skip "interactsh-client"
    return 0
  fi

  if ! command -v interactsh-client >/dev/null 2>&1; then
    kartoos_ui_tool_skip "interactsh-client"
    return 0
  fi

  local iact_stdout="${stage_tmp}/interactsh_stdout.log"
  : > "$iact_stdout"

  init_kartoos_api_configs || true
  local -a iact_args=(-n 1 -pi 3 -duc -ps -psf "$interactsh_payload" -json -o "$interactsh_jsonl")
  if [[ -n "${KARTOOS_INTERACTSH_CONFIG:-}" && -f "${KARTOOS_INTERACTSH_CONFIG}" ]]; then
    iact_args=(-config "$KARTOOS_INTERACTSH_CONFIG" "${iact_args[@]}")
  fi

  kartoos_ui_tool_start "interactsh-client"
  interactsh-client "${iact_args[@]}" </dev/null > "$iact_stdout" 2>&1 &
  interactsh_pid=$!

  local oob_domain=""
  local waited=0
  while (( waited < 8 )); do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && break
    if ! kill -0 "$interactsh_pid" 2>/dev/null; then
      break
    fi
    if [[ -s "$interactsh_payload" ]]; then
      oob_domain="$(head -n 1 "$interactsh_payload" | tr -d '[:space:]')"
    fi
    if [[ -z "$oob_domain" ]]; then
      oob_domain="$(grep -Eo '[a-z0-9]{15,}\.[a-z0-9.-]+' "$iact_stdout" 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -n "$oob_domain" ]]; then
      break
    fi
    sleep 1 || true
    waited=$((waited + 1))
  done

  if [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
    if kill -0 "$interactsh_pid" 2>/dev/null; then
      _kartoos_stop_controlled_child "$interactsh_pid"
    fi
    interactsh_pid=0
    kartoos_ui_tool_skip "interactsh-client" "Ctrl+C"
  elif [[ -n "$oob_domain" ]]; then
    printf '%s\n' "$oob_domain" > "$interactsh_payload"
    kartoos_ui_tool_done "interactsh-client" "$oob_domain"
  else
    if kill -0 "$interactsh_pid" 2>/dev/null; then
      _kartoos_stop_controlled_child "$interactsh_pid"
    fi
    interactsh_pid=0
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "interactsh-client"
  fi
}

_run_nuclei() {
  # Choose templates by profile, scan the prepared targets, and normalize the
  # JSONL findings into severity and per-host reports.
  if [[ ! -s "$nuclei_targets" ]] || ! command -v nuclei >/dev/null 2>&1; then
    kartoos_ui_tool_skip "nuclei"
    return 0
  fi

  init_kartoos_api_configs || true
  local tpl_root="/root/nuclei-templates"
  local nuclei_progress="${vuln_logs}/nuclei_progress.log"
  local nuclei_target_count nuclei_estimated_timeout nuclei_run_timeout="$nuclei_timeout"
  nuclei_target_count="$(wc -l < "$nuclei_targets" | tr -d '[:space:]')"
  nuclei_estimated_timeout=$(( ((nuclei_target_count * 10 + nuclei_rate_limit - 1) / nuclei_rate_limit) * 2 + 120 ))
  (( nuclei_run_timeout < nuclei_estimated_timeout )) && nuclei_run_timeout="$nuclei_estimated_timeout"
  : > "$nuclei_progress"
  local -a n_args=(-l "$nuclei_targets" -c "$nuclei_conc" -rl "$nuclei_rate_limit" -timeout "$nuclei_req_timeout" -retries "$nuclei_retries" -duc -no-stdin -nc -silent -stats -si 10 -or -ot -jle "$nuclei_jsonl")
  if [[ -n "${KARTOOS_NUCLEI_CONFIG:-}" && -f "${KARTOOS_NUCLEI_CONFIG}" ]]; then
    n_args=(-config "$KARTOOS_NUCLEI_CONFIG" "${n_args[@]}")
  fi

  case "$KARTOOS_MODE" in
    quick)
      if [[ -d "${tpl_root}/http" ]]; then
        n_args+=(-t "${tpl_root}/http/exposures" -t "${tpl_root}/http/takeovers")
      fi
      n_args+=(-s critical,high -ni)
      ;;
    standard)
      if [[ -d "${tpl_root}/http" ]]; then
        n_args+=(-t "${tpl_root}/http")
        [[ -d "${tpl_root}/ssl" ]] && n_args+=(-t "${tpl_root}/ssl")
        [[ -d "${tpl_root}/dns" ]] && n_args+=(-t "${tpl_root}/dns")
      fi
      n_args+=(-s critical,high,medium,low -etags dos,fuzz -ni)
      ;;
    deep)
      [[ -d "$tpl_root" ]] && n_args+=(-t "$tpl_root")
      n_args+=(-s critical,high,medium,low,info -etags dos)
      ;;
  esac

  local n_rc=0
  kartoos_ui_tool_start "nuclei"
  KARTOOS_PROGRESS_FILES="${nuclei_jsonl}|${nuclei_progress}" KARTOOS_PROGRESS_DETAIL_FILE="$nuclei_progress" \
  KARTOOS_STALL_TIMEOUT=120 \
    _kartoos_run_controlled timeout -k 3 "$nuclei_run_timeout" nuclei "${n_args[@]}" </dev/null >/dev/null 2>"$nuclei_progress" || n_rc=$?

  if [[ -s "$nuclei_jsonl" ]]; then
    python3 - "$nuclei_jsonl" "$nuclei_findings" <<'PY'
import json, sys

in_p, out_p = sys.argv[1:3]
rows = []
with open(in_p, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        info = obj.get("info") or {}
        sev = str(info.get("severity") or "info").upper()
        tid = str(obj.get("template-id") or obj.get("template") or "template")
        name = str(info.get("name") or tid)
        matched = str(obj.get("matched-at") or obj.get("url") or obj.get("host") or "-")
        matcher = str(obj.get("matcher-name") or "")
        tag = f"{tid}:{matcher}" if matcher else tid
        details = []

        def clean_values(value):
            if value is None:
                return []
            if isinstance(value, str):
                value = [value]
            elif not isinstance(value, (list, tuple)):
                value = [value]
            return [" ".join(str(item).split()) for item in value if item is not None and str(item).strip()]

        tags = clean_values(info.get("tags") or obj.get("tags"))
        if tags:
            details.append("tags=" + ",".join(sorted(set(tags))))
        classification = info.get("classification") or {}
        if isinstance(classification, dict):
            cves = clean_values(classification.get("cve-id") or classification.get("cve_id"))
            cwes = clean_values(classification.get("cwe-id") or classification.get("cwe_id"))
            cvss = classification.get("cvss-score") or classification.get("cvss_score")
            if cves:
                details.append("CVE=" + ",".join(sorted(set(cves))))
            if cwes:
                details.append("CWE=" + ",".join(sorted(set(cwes))))
            if cvss is not None:
                metrics = classification.get("cvss-metrics") or classification.get("cvss_metrics")
                details.append("CVSS=" + str(cvss) + (f" ({metrics})" if metrics else ""))
        extracted = clean_values(obj.get("extracted-results"))
        if extracted:
            details.append("extracted=" + ",".join(value[:160] for value in extracted[:5]))
        references = clean_values(info.get("reference"))
        if references:
            details.append("refs=" + ",".join(value[:180] for value in references[:3]))
        ip = str(obj.get("ip") or "").strip()
        if ip:
            details.append("ip=" + ip)
        detail_suffix = " | " + " | ".join(details) if details else ""
        rows.append(f"[{sev}] [{tag}] {name} -> {matched}{detail_suffix}")

with open(out_p, "w", encoding="utf-8") as out:
    for r in sorted(set(rows)):
        out.write(r + "\n")
PY
    nuclei_count="$(wc -l < "$nuclei_findings" | tr -d '[:space:]')"
  fi

  if kartoos_tool_was_interrupted "$n_rc"; then
    kartoos_ui_tool_skip "nuclei" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$n_rc"; then
    local nuclei_made_progress=0
    if [[ -s "$nuclei_jsonl" ]] || grep -aEq 'Requests:[[:space:]]*[1-9][0-9]*|Templates:[[:space:]]*[1-9][0-9]*' "$nuclei_progress" 2>/dev/null; then
      nuclei_made_progress=1
    fi
    if (( nuclei_count == 0 && nuclei_made_progress == 0 )); then
      tool_failures=$((tool_failures + 1))
    fi
    kartoos_ui_tool_timeout "nuclei" "partial: ${nuclei_count} findings"
  elif [[ "$n_rc" -ne 0 ]] && ! kartoos_tool_was_timed_out "$n_rc" && [[ "$nuclei_count" -eq 0 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "nuclei"
  else
    kartoos_ui_tool_done "nuclei" "${nuclei_count} findings"
  fi
}

_finish_interactsh_deep() {
  if [[ "${interactsh_pid:-0}" -le 0 ]]; then
    return 0
  fi
  sleep 3
  _kartoos_stop_controlled_child "$interactsh_pid"
  interactsh_pid=0

  if [[ -s "$interactsh_jsonl" ]]; then
    python3 - "$interactsh_jsonl" "$interactsh_callbacks" <<'PY'
import json, sys

in_p, out_p = sys.argv[1:3]
rows = []
with open(in_p, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        proto = str(obj.get("protocol") or "oob").upper()
        full_id = str(obj.get("full-id") or obj.get("unique-id") or "-")
        remote = str(obj.get("remote-address") or "-")
        ts = str(obj.get("timestamp") or "")
        rows.append(f"[HIGH] [interactsh-{proto}] callback={full_id} from={remote} {ts}".strip())

with open(out_p, "w", encoding="utf-8") as out:
    for r in sorted(set(rows)):
        out.write(r + "\n")
PY
    oob_count="$(wc -l < "$interactsh_callbacks" | tr -d '[:space:]')"
  fi
}

_run_nikto() {
  # Audit every live web origin sequentially so each result stays attributable
  # to its host and any completed host report is retained.
  if [[ "$KARTOOS_MODE" == "quick" || ! -s "$web_targets" ]] || ! command -v nikto >/dev/null 2>&1; then
    kartoos_ui_tool_skip "nikto"
    return 0
  fi

  kartoos_ui_tool_start "nikto"
  local idx=0 succeeded=0 nik_interrupted=0 nik_timed_out=0 nik_failed=0
  local nikto_progress="${vuln_logs}/nikto_progress.log"
  local nikto_started_at="$SECONDS"
  local nikto_target_count=0
  local nikto_total_timeout=0
  : > "$nikto_progress"
  nikto_target_count="$(wc -l < "$web_targets" | tr -d '[:space:]')"
  nikto_total_timeout=$((nikto_cmd_timeout * nikto_target_count))
  local -a part_pairs=()
  while IFS= read -r web_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { nik_interrupted=1; break; }
    [[ -z "$web_url" ]] && continue
    (( nikto_max_hosts > 0 && idx >= nikto_max_hosts )) && break
    idx=$((idx + 1))
    local part_out="${stage_tmp}/nikto_${idx}.json"
    local nik_rc=0
    printf 'Hosts: %s/%s | scanning %s\n' "$idx" "$nikto_target_count" "$web_url" > "$nikto_progress"
    kartoos_ui_tool_heartbeat "nikto" "$((SECONDS - nikto_started_at))" "$nikto_total_timeout" "$nikto_progress" 0
    _kartoos_run_controlled timeout -k 3 "$nikto_cmd_timeout" nikto -h "$web_url" -Tuning 1234578 -nointeractive -ask no -nocheck \
      -timeout "$nikto_req_timeout" -maxtime "$nikto_maxtime" -Format json -output "$part_out" </dev/null >/dev/null 2>&1 || nik_rc=$?
    if kartoos_tool_was_interrupted "$nik_rc"; then
      nik_interrupted=1
      if [[ -s "$part_out" ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$part_out" >/dev/null 2>&1; then
        part_pairs+=("${part_out}|${web_url}")
      fi
      break
    fi
    if kartoos_tool_was_timed_out "$nik_rc"; then
      nik_timed_out=1
    elif [[ "$nik_rc" -ne 0 ]]; then
      nik_failed=1
    fi
    if [[ -s "$part_out" ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$part_out" >/dev/null 2>&1; then
      succeeded=$((succeeded + 1))
      part_pairs+=("${part_out}|${web_url}")
    elif [[ "$nik_rc" -eq 0 ]]; then
      succeeded=$((succeeded + 1))
    fi
    printf 'Hosts: %s/%s finished; %s succeeded\n' "$idx" "$nikto_target_count" "$succeeded" > "$nikto_progress"
    kartoos_ui_tool_heartbeat "nikto" "$((SECONDS - nikto_started_at))" "$nikto_total_timeout" "$nikto_progress" 0
  done < "$web_targets"

  if (( ${#part_pairs[@]} > 0 )); then
    python3 - "$nikto_json" "$nikto_findings" "${part_pairs[@]}" <<'PY'
import json, sys, urllib.parse

out_json, out_txt = sys.argv[1:3]
pairs = sys.argv[3:]
merged = []
rows = []

for item in pairs:
    pf, orig_url = item.rsplit("|", 1)
    try:
        data = json.load(open(pf, "r", encoding="utf-8", errors="ignore"))
    except Exception:
        continue
    orig_p = urllib.parse.urlparse(orig_url)
    orig_scheme = orig_p.scheme or ""
    entries = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        merged.append(entry)
        host = str(entry.get("host") or entry.get("ip") or "-")
        port = str(entry.get("port") or "")
        vulns = entry.get("vulnerabilities") or []
        for v in vulns:
            if not isinstance(v, dict):
                continue
            vid = str(v.get("id") or "0")
            method = str(v.get("method") or "GET").upper()
            path = str(v.get("url") or "/")
            msg = " ".join(str(v.get("msg") or "").split())
            scheme = orig_scheme or ("https" if port == "443" else "http")
            fmt_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
            base = f"{scheme}://{fmt_host}" + (f":{port}" if port and not ((scheme == "http" and port == "80") or (scheme == "https" and port == "443")) else "")
            if not path.startswith("/"):
                path = "/" + path
            rows.append(f"[INFO] [nikto:{vid}] {method} {base}{path} - {msg}")

with open(out_json, "w", encoding="utf-8") as fj:
    json.dump(merged, fj, indent=2)
with open(out_txt, "w", encoding="utf-8") as ft:
    for r in sorted(set(rows)):
        ft.write(r + "\n")
PY
    nikto_count="$(wc -l < "$nikto_findings" | tr -d '[:space:]')"
  fi

  if [[ "$nik_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "nikto" "Ctrl+C"
  elif [[ "$nik_timed_out" -eq 1 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_timeout "nikto" "partial: ${nikto_count} findings"
  elif [[ "$nik_failed" -eq 1 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "nikto" "partial: ${nikto_count} findings"
  elif (( idx > 0 && succeeded == 0 )); then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "nikto"
  else
    kartoos_ui_tool_done "nikto" "${nikto_count} findings"
  fi
}

_run_subzy() {
  # Check the full DNS inventory for dangling provider signatures because a
  # takeover candidate may not respond to HTTP probing.
  if [[ "$KARTOOS_MODE" == "quick" || ! -s "$subzy_targets" ]] || ! command -v subzy >/dev/null 2>&1; then
    kartoos_ui_tool_skip "subzy"
    return 0
  fi

  local subzy_rc=0
  kartoos_ui_tool_start "subzy"
  _kartoos_run_controlled timeout -k 3 "$subzy_timeout" subzy run --targets "$subzy_targets" --hide_fails --concurrency "$subzy_conc" --timeout 10 --output "$subzy_json" </dev/null >/dev/null 2>&1 || subzy_rc=$?

  if [[ -s "$subzy_json" ]]; then
    python3 - "$subzy_json" "$subzy_findings" <<'PY'
import json, sys

in_p, out_p = sys.argv[1:3]
try:
    data = json.load(open(in_p, "r", encoding="utf-8", errors="ignore"))
except Exception:
    data = None

rows = []
if isinstance(data, list):
    for item in data:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").upper()
        vuln = item.get("vulnerable") is True or "VULNERABLE" in status and "NOT VULNERABLE" not in status
        if not vuln:
            continue
        sub = str(item.get("subdomain") or "-")
        engine = str(item.get("engine") or item.get("service") or "unknown")
        details = [f"service={engine}"]
        cname = item.get("cname") or item.get("CNAME")
        if isinstance(cname, list):
            cname = ", ".join(str(value) for value in cname if value)
        if cname:
            details.append("cname=" + " ".join(str(cname).split()))
        status_code = item.get("status_code") or item.get("status-code")
        if status_code:
            details.append("status=" + str(status_code))
        if item.get("verified") is not None:
            details.append("verified=" + str(bool(item.get("verified"))).lower())
        for label, keys in (("docs", ("documentation", "documentation_url")), ("discussion", ("discussion", "discussion_url"))):
            link = next((item.get(key) for key in keys if item.get(key)), None)
            if link:
                details.append(label + "=" + " ".join(str(link).split()))
        rows.append(f"[HIGH] [subzy-takeover] {sub} (" + " | ".join(details) + ")")

with open(out_p, "w", encoding="utf-8") as out:
    for r in sorted(set(rows)):
        out.write(r + "\n")
PY
    subzy_count="$(wc -l < "$subzy_findings" | tr -d '[:space:]')"
  fi

  if kartoos_tool_was_interrupted "$subzy_rc"; then
    kartoos_ui_tool_skip "subzy" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$subzy_rc"; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_timeout "subzy" "partial: ${subzy_count} takeovers"
  elif [[ "$subzy_rc" -ne 0 ]] && ! kartoos_tool_was_timed_out "$subzy_rc" && [[ ! -s "$subzy_json" ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "subzy"
  else
    kartoos_ui_tool_done "subzy" "${subzy_count} takeovers"
  fi
}

_consolidate_and_partition_vulns() {
  # Merge tool-specific findings into a severity-sorted aggregate and host
  # folders while leaving the original scanner artifacts under logs/.
  python3 - \
    "$vuln_summary" "$vuln_hosts" \
    "$nuclei_findings" "$nikto_findings" "$subzy_findings" "$interactsh_callbacks" <<'PY'
import os, re, sys, urllib.parse

sum_p, hosts_root, nuc_p, nik_p, sub_p, oob_p = sys.argv[1:7]

sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
url_re = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)

def read_lines(p):
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as fh:
            return [l.rstrip("\r\n") for l in fh if l.strip()]
    except FileNotFoundError:
        return []

def sort_key(line: str):
    m = re.match(r"^\[([A-Z]+)\]", line)
    rank = sev_rank.get(m.group(1), 5) if m else 5
    return (rank, line)

def safe_host(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", h).strip(".")

def hosts_in_line(line: str, is_subzy: bool = False):
    found = []
    for u in url_re.findall(line):
        try:
            h = (urllib.parse.urlparse(u).hostname or "").lower()
            if h and h not in found:
                found.append(h)
        except Exception:
            pass
    if not found and " -> " in line:
        rhs = line.split(" -> ", 1)[1].strip().split()[0].strip(",;")
        rhs_host = rhs.split("/", 1)[0]
        if rhs_host.startswith("[") and "]" in rhs_host:
            rhs_host = rhs_host[1:rhs_host.index("]")]
        elif rhs_host.count(":") == 1:
            rhs_host = rhs_host.rsplit(":", 1)[0]
        rhs_host = rhs_host.lower()
        if rhs_host and rhs_host != "-" and ("." in rhs_host or rhs_host == "localhost"):
            found.append(rhs_host)
    if is_subzy and not found and "[subzy-takeover]" in line:
        rest = line.split("[subzy-takeover]", 1)[1].strip().split(" ", 1)[0].lower()
        if rest and rest != "-":
            found.append(rest)
    return found

nuc_rows = read_lines(nuc_p)
nik_rows = read_lines(nik_p)
sub_rows = read_lines(sub_p)
oob_rows = read_lines(oob_p)

all_rows = sorted(set(nuc_rows + nik_rows + sub_rows + oob_rows), key=sort_key)
with open(sum_p, "w", encoding="utf-8") as out:
    for r in all_rows:
        out.write(r + "\n")

by_host = {}
for rows, is_subzy in (
    (nuc_rows, False),
    (nik_rows, False),
    (sub_rows, True),
    (oob_rows, False),
):
    for ln in rows:
        for h in hosts_in_line(ln, is_subzy=is_subzy):
            sh = safe_host(h)
            if sh:
                by_host.setdefault(sh, []).append(ln)

for sh, lines in by_host.items():
    hdir = os.path.join(hosts_root, sh)
    os.makedirs(hdir, exist_ok=True)
    with open(os.path.join(hdir, "vulnerabilities.txt"), "w", encoding="utf-8") as out:
        for r in sorted(set(lines), key=sort_key):
            out.write(r + "\n")
PY

  if [[ -s "$vuln_summary" ]]; then
    total_vuln_count="$(wc -l < "$vuln_summary" | tr -d '[:space:]')"
  fi
}

_kartoos_append_log "[07_vuln] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${vuln_dir}"

_prepare_vuln_targets
_start_interactsh_deep
_run_nuclei
_finish_interactsh_deep
_run_nikto
_run_subzy
_consolidate_and_partition_vulns

_kartoos_append_log "[07_vuln] Summary: total=${total_vuln_count}, nuclei=${nuclei_count}, nikto=${nikto_count}, subzy=${subzy_count}, oob=${oob_count} (${tool_failures} error(s))"

kartoos_finish_stage "07_vuln" "${total_vuln_count} findings" "$tool_failures" || exit $?
