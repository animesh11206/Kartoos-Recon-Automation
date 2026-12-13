#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "06_screenshots" "Web screenshots (gowitness)" "$@" || exit $?

# Gather verified web origins across the pipeline, capture one root page per
# host/port, and retain screenshots with their matching metadata.

if [[ "$KARTOOS_NO_SCREENSHOTS" -eq 1 ]]; then
  if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
    kartoos_ui_module_skip "06_screenshots"
  else
    _kartoos_append_log "[06_screenshots] Skipping screenshots for ${KARTOOS_TARGET} (--no-screenshots)"
  fi
  exit 0
fi

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
shots_root="$KARTOOS_STAGE_DIR"
shots_hosts="${shots_root}/hosts"
shots_logs="${shots_root}/logs"
mkdir -p "$shots_root" "$shots_hosts" "$shots_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
scans_dir="${KARTOOS_SCANS_DIR:-${KARTOOS_RUN_DIR}/recon/03-scans}"
content_dir="${KARTOOS_CONTENT_DIR:-${KARTOOS_RUN_DIR}/recon/05-content-discovery}"
httpx_dir="${KARTOOS_HTTPX_DIR:-${KARTOOS_RUN_DIR}/recon/06-httpx}"
stage5_live_urls="${httpx_dir}/live_urls.txt"

httpx_out="${sub_dir}/logs/httpx_alive.txt"
[[ ! -s "$httpx_out" && -s "${sub_dir}/httpx_alive.txt" ]] && httpx_out="${sub_dir}/httpx_alive.txt"
http_alive_file="${KARTOOS_ALIVE_HTTP_FILE:-${sub_dir}/alive_subdomains_http.txt}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"
services_map="${scans_dir}/logs/services_map.txt"
vhosts_txt="${content_dir}/all_vhosts.txt"
graphql_leads_file="${content_dir}/all_graphql_leads.txt"

gw_jsonl="${shots_logs}/gowitness.jsonl"
screenshots_summary="${shots_root}/all_screenshots.txt"
: > "$gw_jsonl"
: > "$screenshots_summary"

tool_failures=0
shot_count=0

stage_tmp="$(mktemp -d)"
_cleanup_06_screenshots() {
  _kartoos_restore_pause_tty
  _kartoos_prune_empty_files "$shots_root"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_06_screenshots EXIT

_run_screenshots() {
  # Merge live URLs, alternate web ports, and verified vhosts before reducing
  # duplicates to one representative origin for each host and port.
  local shot_targets="${stage_tmp}/shot_targets.txt"
  : > "$shot_targets"

  # 1. Live HTTP URLs from Stage 1 httpx
  if [[ -s "$httpx_out" ]]; then
    grep -E '^https?://' "$httpx_out" | sed 's/[[:space:]]*$//; s#/$##' >> "$shot_targets" || true
  fi

  # 2. Non-80/443 HTTP(S) services from Stage 3 nmap services + 3. Newly discovered resolvable VHosts
  local -a svc_sources=()
  if [[ -d "${scans_dir}/hosts" ]]; then
    while IFS= read -r sf; do
      [[ -s "$sf" ]] && svc_sources+=("$sf")
    done < <(find "${scans_dir}/hosts" -mindepth 2 -maxdepth 2 -name 'services.txt' 2>/dev/null || true)
  fi
  [[ ${#svc_sources[@]} -eq 0 && -s "$services_map" ]] && svc_sources+=("$services_map")

  python3 - "$vhosts_txt" "${svc_sources[@]}" >> "$shot_targets" <<'PY' || true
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

  if [[ -s "$graphql_leads_file" ]]; then
    grep -E '^https?://' "$graphql_leads_file" >> "$shot_targets" 2>/dev/null || true
  fi

  # 4. Verified live URLs from Stage 5 httpx (base hosts first, then live endpoints)
  if [[ -s "$stage5_live_urls" ]]; then
    grep -E '^https?://' "$stage5_live_urls" >> "$shot_targets" 2>/dev/null || true
  fi

  # 5. Standalone fallback if no prior URLs exist
  if [[ ! -s "$shot_targets" ]] && command -v httpx >/dev/null 2>&1; then
    local seed_hosts="${stage_tmp}/shot_seed.txt"
    if [[ -s "$http_alive_file" ]]; then
      cp -f "$http_alive_file" "$seed_hosts"
    elif [[ -s "$dns_alive_file" ]]; then
      cp -f "$dns_alive_file" "$seed_hosts"
    elif [[ -s "$all_subs_file" ]]; then
      cp -f "$all_subs_file" "$seed_hosts"
    else
      printf '%s\n' "$target" > "$seed_hosts"
    fi
    local seed_limit=0 seed_timeout=600
    case "$KARTOOS_MODE" in
      quick) seed_limit=0; seed_timeout=600 ;;
      standard) seed_limit=0; seed_timeout=900 ;;
      deep) seed_limit=0; seed_timeout=1200 ;;
    esac
    if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
      seed_limit=0
      seed_timeout=1200
    fi
    if (( seed_limit > 0 )); then
      head -n "$seed_limit" "$seed_hosts" > "${seed_hosts}.capped"
      mv -f "${seed_hosts}.capped" "$seed_hosts"
    fi
    local seed_httpx_rate=20
    if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
      seed_httpx_rate=5
    fi
    local seed_host_count seed_estimated_timeout
    seed_host_count="$(wc -l < "$seed_hosts" | tr -d '[:space:]')"
    seed_estimated_timeout=$(( ((seed_host_count + seed_httpx_rate - 1) / seed_httpx_rate) * 2 + 60 ))
    (( seed_timeout < seed_estimated_timeout )) && seed_timeout="$seed_estimated_timeout"
    local seed_httpx_rc=0
    local httpx_seed_progress="${shots_logs}/httpx_seed_progress.log"
    : > "$httpx_seed_progress"
    kartoos_ui_tool_start "httpx-seed"
    KARTOOS_TOOL_TIMEOUT="$seed_timeout" KARTOOS_PROGRESS_FILES="${shot_targets}|${httpx_seed_progress}" \
    KARTOOS_PROGRESS_DETAIL_FILE="$httpx_seed_progress" \
    KARTOOS_STALL_TIMEOUT=60 kartoos_run_tool httpx -l "$seed_hosts" -silent -stats -si 10 -nc -duc -no-stdin -t 5 -rl "$seed_httpx_rate" -timeout 8 -retries 1 \
      >> "$shot_targets" 2>"$httpx_seed_progress" || seed_httpx_rc=$?
    if kartoos_tool_was_interrupted "$seed_httpx_rc"; then
      kartoos_ui_tool_skip "httpx-seed" "Ctrl+C"
    elif kartoos_tool_was_timed_out "$seed_httpx_rc"; then
      local seed_live_count=0
      seed_live_count="$(grep -Ec '^https?://' "$shot_targets" 2>/dev/null || true)"
      if (( seed_live_count == 0 )); then
        tool_failures=$((tool_failures + 1))
      fi
      kartoos_ui_tool_timeout "httpx-seed" "partial: ${seed_live_count} live"
    elif [[ "$seed_httpx_rc" -ne 0 ]]; then
      local seed_live_count=0
      seed_live_count="$(grep -Ec '^https?://' "$shot_targets" 2>/dev/null || true)"
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_fail "httpx-seed" "partial: ${seed_live_count} live"
    else
      local seed_live_count=0
      seed_live_count="$(grep -Ec '^https?://' "$shot_targets" 2>/dev/null || true)"
      kartoos_ui_tool_done "httpx-seed" "${seed_live_count} live"
    fi
  fi

  local max_shots=0 gw_threads=8 gw_page_timeout=15 gw_delay=1 gw_cmd_timeout=1800
  case "$KARTOOS_MODE" in
    quick)
      max_shots=0
      gw_threads=8
      gw_page_timeout=12
      gw_delay=1
      gw_cmd_timeout=900
      ;;
    standard)
      max_shots=0
      gw_threads=8
      gw_page_timeout=15
      gw_delay=1
      gw_cmd_timeout=1800
      ;;
    deep)
      max_shots=0
      gw_threads=8
      gw_page_timeout=20
      gw_delay=1
      gw_cmd_timeout=3600
      ;;
  esac

  if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
    max_shots=0
    gw_threads=1
    gw_page_timeout=10
    gw_delay=5
    gw_cmd_timeout=7200
  fi

  local shot_dedup="${stage_tmp}/shot_targets_dedup.txt"
  python3 - "$shot_targets" "$shot_dedup" "$max_shots" <<'PY'
import sys, urllib.parse

source, output, limit_s = sys.argv[1:4]
limit = int(limit_s)
best = {}
try:
    with open(source, "r", encoding="utf-8", errors="ignore") as fh:
        for index, line in enumerate(fh):
            raw = line.strip()
            if not raw:
                continue
            try:
                parsed = urllib.parse.urlsplit(raw)
                if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                    continue
                port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            except ValueError:
                continue
            key = ((parsed.hostname or "").lower(), port)
            root = urllib.parse.urlunsplit((parsed.scheme.lower(), parsed.netloc, "", "", ""))
            rank = (0 if parsed.scheme.lower() == "https" else 1, index)
            if key not in best or rank < best[key][0]:
                best[key] = (rank, root)
except FileNotFoundError:
    pass

targets = [row[1] for row in sorted(best.values(), key=lambda item: item[0])]
if limit > 0:
    targets = targets[:limit]
with open(output, "w", encoding="utf-8") as out:
    for url in targets:
        out.write(url + "\n")
PY

  local shot_target_count shot_estimated_timeout
  shot_target_count="$(wc -l < "$shot_dedup" | tr -d '[:space:]')"
  if (( shot_target_count > 0 )); then
    shot_estimated_timeout=$(( ((shot_target_count + gw_threads - 1) / gw_threads) * (gw_page_timeout + gw_delay + 10) ))
    (( gw_cmd_timeout < shot_estimated_timeout )) && gw_cmd_timeout="$shot_estimated_timeout"
  fi

  if [[ ! -s "$shot_dedup" ]] || ! command -v gowitness >/dev/null 2>&1; then
    kartoos_ui_tool_skip "gowitness"
    return 0
  fi

  local chrome_bin="/usr/bin/chromium"
  [[ ! -x "$chrome_bin" ]] && chrome_bin="$(command -v chromium || command -v google-chrome || true)"
  if [[ -z "$chrome_bin" ]]; then
    kartoos_ui_tool_skip "gowitness"
    return 0
  fi

  local gw_stage_imgs="${stage_tmp}/gw_imgs"
  local gw_raw_jsonl="${stage_tmp}/gowitness_raw.jsonl"
  local gw_sanitize_rc=0
  mkdir -p "$gw_stage_imgs"

  kartoos_ui_tool_start "gowitness"
  local gw_rc=0
  KARTOOS_TOOL_TIMEOUT="$gw_cmd_timeout" KARTOOS_PROGRESS_FILES="${gw_raw_jsonl}|${gw_stage_imgs}" \
  KARTOOS_STALL_TIMEOUT=120 _kartoos_run_controlled timeout -k 3 "$gw_cmd_timeout" gowitness scan file -f "$shot_dedup" \
    --chrome-path "$chrome_bin" \
    -s "$gw_stage_imgs" \
    --screenshot-format png \
    --no-http --no-https \
    --write-jsonl --write-jsonl-file "$gw_raw_jsonl" \
    --skip-html --skip-network-logs \
    -t "$gw_threads" -T "$gw_page_timeout" --delay "$gw_delay" \
    -q --no-log-color </dev/null >/dev/null 2>&1 || gw_rc=$?

  if [[ -s "$gw_raw_jsonl" ]]; then
    python3 "${SCRIPT_DIR}/lib/sanitize_jsonl.py" "$gw_raw_jsonl" "$gw_jsonl" || gw_sanitize_rc=$?
  fi

  if [[ -s "$gw_jsonl" ]]; then
    python3 - "$gw_jsonl" "$screenshots_summary" "$shots_hosts" "$gw_stage_imgs" <<'PY'
import json, os, re, shutil, sys, urllib.parse

gw_p, sum_p, hosts_root, imgs_tmp = sys.argv[1:5]
summary = []
by_host = {}

def safe_dir(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", h).strip(".")

with open(gw_p, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("failed") is True:
            continue
        url = (obj.get("url") or obj.get("final_url") or "").strip()
        fname = (obj.get("file_name") or "").strip()
        code = obj.get("response_code") or "-"
        title = " ".join(str(obj.get("title") or "").split())[:80]
        if not url:
            continue
        try:
            h = (urllib.parse.urlparse(url).hostname or "unknown").lower()
        except Exception:
            h = "unknown"
        sh = safe_dir(h) or "unknown"
        hdir = os.path.join(hosts_root, sh)
        os.makedirs(hdir, exist_ok=True)
        if fname:
            src_img = os.path.join(imgs_tmp, fname)
            if os.path.isfile(src_img):
                shutil.move(src_img, os.path.join(hdir, fname))
        entry = f"[{code}] {url}"
        if title:
            entry += f' | "{title}"'
        if fname:
            entry += f" -> hosts/{sh}/{fname}"
        summary.append(entry)
        by_host.setdefault(sh, []).append(entry)

with open(sum_p, "w", encoding="utf-8") as out:
    for row in sorted(set(summary)):
        out.write(row + "\n")

for sh, rows in by_host.items():
    hdir = os.path.join(hosts_root, sh)
    os.makedirs(hdir, exist_ok=True)
    with open(os.path.join(hdir, "screenshots.txt"), "w", encoding="utf-8") as out:
        for row in sorted(set(rows)):
            out.write(row + "\n")
PY
  fi

  local png_count=0
  png_count="$(find "$shots_hosts" -type f \( -name '*.png' -o -name '*.jpeg' -o -name '*.jpg' \) 2>/dev/null | wc -l | tr -d '[:space:]')"
  local line_count=0
  [[ -s "$screenshots_summary" ]] && line_count="$(wc -l < "$screenshots_summary" | tr -d '[:space:]')"
  if (( png_count > line_count )); then
    shot_count="$png_count"
  else
    shot_count="$line_count"
  fi

  if kartoos_tool_was_interrupted "$gw_rc"; then
    kartoos_ui_tool_skip "gowitness" "Ctrl+C"
  elif [[ "$gw_sanitize_rc" -ne 0 ]]; then
    rm -f -- "$gw_raw_jsonl" "$gw_jsonl"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "gowitness" "could not safely sanitize JSONL; raw output discarded"
  elif kartoos_tool_was_timed_out "$gw_rc"; then
    if (( shot_count == 0 )); then
      tool_failures=$((tool_failures + 1))
    fi
    kartoos_ui_tool_timeout "gowitness" "partial: ${shot_count} captured"
  elif [[ "$gw_rc" -ne 0 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "gowitness"
  else
    kartoos_ui_tool_done "gowitness" "${shot_count} captured"
  fi
}

_kartoos_append_log "[06_screenshots] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${shots_root}"

_run_screenshots

_kartoos_append_log "[06_screenshots] Summary: screenshots=${shot_count} (${tool_failures} error(s))"

kartoos_finish_stage "06_screenshots" "${shot_count} shots" "$tool_failures" || exit $?
