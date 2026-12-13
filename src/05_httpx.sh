#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "05_httpx" "Live HTTP probing & tech fingerprinting (httpx)" "$@" || exit $?

# Combine targets from earlier stages, probe the full retained URL set, and
# produce normalized live-host, status, and technology summaries.

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
httpx_dir="$KARTOOS_STAGE_DIR"
httpx_hosts="${httpx_dir}/hosts"
httpx_logs="${httpx_dir}/logs"
mkdir -p "$httpx_dir" "$httpx_hosts" "$httpx_logs"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
scans_dir="${KARTOOS_SCANS_DIR:-${KARTOOS_RUN_DIR}/recon/03-scans}"
urls_dir="${KARTOOS_URLS_DIR:-${KARTOOS_RUN_DIR}/recon/04-urls}"
content_dir="${KARTOOS_CONTENT_DIR:-${KARTOOS_RUN_DIR}/recon/05-content-discovery}"

stage1_httpx="${sub_dir}/logs/httpx_alive.txt"
[[ ! -s "$stage1_httpx" && -s "${sub_dir}/httpx_alive.txt" ]] && stage1_httpx="${sub_dir}/httpx_alive.txt"
http_alive_file="${KARTOOS_ALIVE_HTTP_FILE:-${sub_dir}/alive_subdomains_http.txt}"
dns_alive_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"
services_map="${scans_dir}/logs/services_map.txt"
all_urls_file="${urls_dir}/all_urls.txt"
vhosts_txt="${content_dir}/all_vhosts.txt"
api_endpoints_file="${content_dir}/all_api_endpoints.txt"
graphql_leads_file="${content_dir}/all_graphql_leads.txt"

httpx_jsonl="${httpx_logs}/httpx.jsonl"
live_urls_file="${httpx_dir}/live_urls.txt"
httpx_summary="${httpx_dir}/httpx_summary.txt"
status_2xx_file="${httpx_dir}/status_2xx.txt"
status_3xx_file="${httpx_dir}/status_3xx.txt"
status_401_403_file="${httpx_dir}/status_401_403.txt"
status_5xx_file="${httpx_dir}/status_5xx.txt"
technologies_file="${httpx_dir}/technologies.txt"

: > "$httpx_jsonl"
: > "$live_urls_file"
: > "$httpx_summary"
: > "$status_2xx_file"
: > "$status_3xx_file"
: > "$status_401_403_file"
: > "$status_5xx_file"
: > "$technologies_file"

tool_failures=0
probed_count=0
live_count=0

stage_tmp="$(mktemp -d)"
_cleanup_05_httpx() {
  _kartoos_restore_pause_tty
  _kartoos_prune_empty_files "$httpx_dir"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_05_httpx EXIT

# Mode calibration for post-crawl httpx verification
max_probe_targets=0
httpx_threads=60
httpx_rate_limit=150
httpx_req_timeout=8
httpx_cmd_timeout=480

case "$KARTOOS_MODE" in
  quick)
    max_probe_targets=0
    httpx_threads=60
    httpx_rate_limit=150
    httpx_req_timeout=6
    httpx_cmd_timeout=240
    ;;
  standard)
    max_probe_targets=0
    httpx_threads=60
    httpx_rate_limit=150
    httpx_req_timeout=8
    httpx_cmd_timeout=480
    ;;
  deep)
    max_probe_targets=0
    httpx_threads=60
    httpx_rate_limit=150
    httpx_req_timeout=10
    httpx_cmd_timeout=900
    ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  max_probe_targets=0
  httpx_threads=5
  httpx_rate_limit=5
  httpx_req_timeout=6
  httpx_cmd_timeout=900
fi

_run_stage5_httpx() {
  # Merge discovery, service, crawl, API, and vhost targets; order one baseline
  # URL per host before extra paths so broad coverage comes first.
  local probe_targets="${stage_tmp}/probe_targets.txt"
  : > "$probe_targets"

  local -a svc_sources=()
  if [[ -d "${scans_dir}/hosts" ]]; then
    while IFS= read -r sf; do
      [[ -s "$sf" ]] && svc_sources+=("$sf")
    done < <(find "${scans_dir}/hosts" -mindepth 2 -maxdepth 2 -name 'services.txt' 2>/dev/null || true)
  fi
  [[ ${#svc_sources[@]} -eq 0 && -s "$services_map" ]] && svc_sources+=("$services_map")

  # Assemble deduplicated, prioritized URLs from Stages 1-4 (excluding static assets)
  python3 - \
    "$stage1_httpx" "$vhosts_txt" "$graphql_leads_file" "$api_endpoints_file" "$all_urls_file" \
    "$max_probe_targets" "$probe_targets" "${svc_sources[@]}" <<'PY'
import socket
import sys
import urllib.parse

s1_p, vhosts_p, gql_p, api_p, urls_p, limit_s, out_p = sys.argv[1:8]
svc_files = sys.argv[8:]
limit = int(limit_s)

static_exts = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webp", ".pdf",
    ".zip", ".gz", ".tar", ".map",
)

seen = set()
ordered = []

def add_url(u: str):
    u = (u or "").strip().rstrip("/")
    if not u.startswith(("http://", "https://")):
        return
    try:
        p = urllib.parse.urlparse(u)
    except Exception:
        return
    if not p.netloc:
        return
    path_l = (p.path or "/").lower()
    if any(path_l.endswith(ext) for ext in static_exts):
        return
    if u not in seen:
        seen.add(u)
        ordered.append(u)

def read_urls(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                add_url(line)
    except FileNotFoundError:
        pass

# 1. Base live HTTP URLs from Stage 1
read_urls(s1_p)

# 2. Non-80/443 HTTP(S) services from Stage 3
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
                add_url(f"{scheme}://{fmt_host}:{port}")
    except FileNotFoundError:
        pass

# 3. DNS-resolvable VHosts from Stage 4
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
            add_url(f"{scheme}://{vh}{port_sfx}")
except FileNotFoundError:
    pass

# 4. GraphQL leads and API endpoints from Stage 4
read_urls(gql_p)
read_urls(api_p)

# 5. Dynamic/parameterized URLs first, then remaining crawled/historical URLs
dynamic_urls = []
other_urls = []
try:
    with open(urls_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            u = line.strip()
            if not u.startswith(("http://", "https://")):
                continue
            if "?" in u or any(tok in u.lower() for tok in ("/api", "/auth", "/login", "/admin", "/graphql", ".php", ".asp", ".jsp")):
                dynamic_urls.append(u)
            else:
                other_urls.append(u)
except FileNotFoundError:
    pass

for u in dynamic_urls:
    if limit > 0 and len(ordered) >= limit:
        break
    add_url(u)
for u in other_urls:
    if limit > 0 and len(ordered) >= limit:
        break
    add_url(u)

coverage = []
extras = []
covered_hosts = set()
for url in ordered:
    try:
        parsed = urllib.parse.urlsplit(url)
        host_key = ((parsed.hostname or "").lower(), parsed.port or (443 if parsed.scheme.lower() == "https" else 80))
    except ValueError:
        continue
    if not host_key[0]:
        continue
    if host_key in covered_hosts:
        extras.append(url)
    else:
        covered_hosts.add(host_key)
        coverage.append(url)

# Give each host one probe before spending the remaining budget on extra paths.
prioritized = coverage + extras
out_slice = prioritized[:limit] if limit > 0 else prioritized
with open(out_p, "w", encoding="utf-8") as out:
    for u in out_slice:
        out.write(u + "\n")
PY

  # Fallback if Stages 1-4 produced no URLs yet
  if [[ ! -s "$probe_targets" ]]; then
    if [[ -s "$http_alive_file" ]]; then
      cp -f "$http_alive_file" "$probe_targets"
    elif [[ -s "$dns_alive_file" ]]; then
      cp -f "$dns_alive_file" "$probe_targets"
    elif [[ -s "$all_subs_file" ]]; then
      cp -f "$all_subs_file" "$probe_targets"
    else
      printf '%s\n' "$target" > "$probe_targets"
    fi
  fi

  if [[ ! -s "$probe_targets" ]] || ! command -v httpx >/dev/null 2>&1; then
    kartoos_ui_tool_skip "httpx"
    return 0
  fi

  probed_count="$(wc -l < "$probe_targets" | tr -d '[:space:]')"
  local estimated_httpx_timeout=$(( ((probed_count + httpx_rate_limit - 1) / httpx_rate_limit) * 2 + 60 ))
  (( httpx_cmd_timeout < estimated_httpx_timeout )) && httpx_cmd_timeout="$estimated_httpx_timeout"
  local hx_rc=0
  local sanitize_rc=0
  local httpx_raw="${stage_tmp}/httpx_raw.jsonl"
  local httpx_progress="${httpx_logs}/httpx_progress.log"
  : > "$httpx_raw"
  : > "$httpx_progress"
  kartoos_ui_tool_start "httpx"
  KARTOOS_TOOL_TIMEOUT="$httpx_cmd_timeout" KARTOOS_PROGRESS_FILES="${httpx_raw}|${httpx_progress}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$httpx_progress" \
  KARTOOS_STALL_TIMEOUT=60 kartoos_run_tool httpx -l "$probe_targets" \
    -sc -cl -ct -title -td -server -cdn -location -ip -cname -asn -rt -method -lc -wc -ob -j -silent -stats -si 10 -nc -duc -no-stdin \
    -t "$httpx_threads" -rl "$httpx_rate_limit" -timeout "$httpx_req_timeout" -retries 1 -o "$httpx_raw" </dev/null >/dev/null 2>"$httpx_progress" || hx_rc=$?

  if [[ -s "$httpx_raw" ]]; then
    python3 "${SCRIPT_DIR}/lib/sanitize_jsonl.py" "$httpx_raw" "$httpx_jsonl" || sanitize_rc=$?
  fi

  if [[ -s "$httpx_jsonl" ]]; then
    python3 - \
      "$httpx_jsonl" "$live_urls_file" "$httpx_summary" "$httpx_hosts" \
      "$status_2xx_file" "$status_3xx_file" "$status_401_403_file" "$status_5xx_file" "$technologies_file" <<'PY'
import collections
import json
import os
import re
import sys
import urllib.parse

(
    jsonl_p, live_p, sum_p, hosts_root,
    s2xx_p, s3xx_p, s401_p, s5xx_p, tech_p
) = sys.argv[1:10]

def safe_host(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", h).strip(".")

live_urls = []
seen_live = set()
summary_rows = []
seen_summary = set()

g_2xx, g_3xx, g_401_403, g_5xx = [], [], [], []
g_tech_rows = []

by_host = {}

def clean_values(value):
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    elif not isinstance(value, (list, tuple)):
        value = [value]
    return [str(v).strip() for v in value if v is not None and str(v).strip()]

def format_asn(value):
    if isinstance(value, dict):
        parts = [str(value.get(k)).strip() for k in ("as_number", "asn", "as_name", "as_country") if value.get(k)]
        return " ".join(parts) if parts else json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value).strip()

def host_bucket(sh: str):
    return by_host.setdefault(sh, {
        "host_names": set(),
        "live_urls": [],
        "seen_live": set(),
        "summary": [],
        "seen_summary": set(),
        "status_counts": collections.Counter(),
        "s2xx": [],
        "s3xx": [],
        "s401_403": [],
        "s5xx": [],
        "tech": set(),
        "servers": set(),
        "cdns": set(),
        "titles": set(),
        "ips": set(),
        "cnames": set(),
        "asns": set(),
        "content_types": set(),
        "methods": set(),
        "response_times": set(),
    })

with open(jsonl_p, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        url = (obj.get("url") or obj.get("input") or "").strip()
        if not url.startswith(("http://", "https://")):
            continue
        sc = obj.get("status_code") or obj.get("status-code") or 0
        try:
            sc_int = int(sc)
        except Exception:
            sc_int = 0
        cl = obj.get("content_length") if obj.get("content_length") is not None else obj.get("content-length")
        title = " ".join(str(obj.get("title") or "").split())[:80]
        tech = obj.get("tech") or obj.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        tech = [str(t).strip() for t in tech if str(t).strip()]
        server = str(obj.get("webserver") or "").strip()
        cdn_name = str(obj.get("cdn_name") or "").strip()
        loc = str(obj.get("location") or "").strip()
        content_type = str(obj.get("content_type") or obj.get("content-type") or "").strip()
        method = str(obj.get("method") or "").strip().upper()
        ip_values = obj.get("host_ip") or obj.get("ip") or obj.get("a") or []
        cname_values = obj.get("cname") or []
        ip_values = clean_values(ip_values)
        cname_values = clean_values(cname_values)
        asn_value = obj.get("asn")
        if isinstance(asn_value, list):
            asn_values = [format_asn(v) for v in asn_value if v not in (None, "")]
        elif isinstance(asn_value, dict):
            asn_values = [format_asn(asn_value)]
        elif asn_value:
            asn_values = [str(asn_value).strip()]
        else:
            asn_values = []
        response_time = str(obj.get("time") or obj.get("response_time") or "").strip()
        words = obj.get("words")
        lines = obj.get("lines")

        meta = []
        if cl is not None:
            meta.append(f"len:{cl}")
        if title:
            meta.append(f"title:{title}")
        if tech:
            meta.append("tech:" + ",".join(tech))
        if server:
            meta.append(f"server:{server}")
        if cdn_name:
            meta.append(f"cdn:{cdn_name}")
        if loc:
            meta.append(f"loc:{loc}")
        if content_type:
            meta.append(f"type:{content_type}")
        if method:
            meta.append(f"method:{method}")
        if ip_values:
            meta.append("ip:" + ",".join(sorted(set(ip_values))))
        if cname_values:
            meta.append("cname:" + ",".join(sorted(set(cname_values))))
        if asn_values:
            meta.append("asn:" + ",".join(sorted(set(asn_values))))
        if response_time:
            meta.append(f"time:{response_time}")
        if words is not None:
            meta.append(f"words:{words}")
        if lines is not None:
            meta.append(f"lines:{lines}")
        suffix = f" [{' | '.join(meta)}]" if meta else ""
        row = f"[{sc_int or '-'}] {url}{suffix}"

        try:
            host = (urllib.parse.urlparse(url).hostname or "unknown").lower()
        except Exception:
            host = "unknown"
        sh = safe_host(host) or "unknown"
        hb = host_bucket(sh)
        if host != "unknown":
            hb["host_names"].add(host)

        hb["status_counts"][sc_int] += 1
        hb["tech"].update(tech)
        if server:
            hb["servers"].add(server)
        if cdn_name:
            hb["cdns"].add(cdn_name)
        if title:
            hb["titles"].add(title)
        hb["ips"].update(ip_values)
        hb["cnames"].update(cname_values)
        hb["asns"].update(asn_values)
        if content_type:
            hb["content_types"].add(content_type)
        if method:
            hb["methods"].add(method)
        if response_time:
            hb["response_times"].add(response_time)

        if row not in seen_summary:
            seen_summary.add(row)
            summary_rows.append((sc_int, url, row))
            if 200 <= sc_int < 300:
                g_2xx.append(row)
            elif 300 <= sc_int < 400:
                g_3xx.append(row)
            elif sc_int in (401, 403):
                g_401_403.append(row)
            elif 500 <= sc_int < 600:
                g_5xx.append(row)

            if tech or server or cdn_name:
                parts = []
                if tech:
                    parts.append("tech=" + ",".join(sorted(set(tech))))
                if server:
                    parts.append("server=" + server)
                if cdn_name:
                    parts.append("cdn=" + cdn_name)
                g_tech_rows.append(f"{host} | {url} -> {' | '.join(parts)}")

        if row not in hb["seen_summary"]:
            hb["seen_summary"].add(row)
            hb["summary"].append((sc_int, url, row))
            if 200 <= sc_int < 300:
                hb["s2xx"].append(row)
            elif 300 <= sc_int < 400:
                hb["s3xx"].append(row)
            elif sc_int in (401, 403):
                hb["s401_403"].append(row)
            elif 500 <= sc_int < 600:
                hb["s5xx"].append(row)

        if sc_int not in (404, 410) and url not in seen_live:
            seen_live.add(url)
            live_urls.append(url)
        if sc_int not in (404, 410) and url not in hb["seen_live"]:
            hb["seen_live"].add(url)
            hb["live_urls"].append(url)

def write_lines(path: str, rows):
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(r + "\n")

write_lines(live_p, live_urls)
write_lines(sum_p, [r for _, _, r in sorted(summary_rows, key=lambda x: (x[0] == 0, x[0], x[1]))])
write_lines(s2xx_p, sorted(set(g_2xx)))
write_lines(s3xx_p, sorted(set(g_3xx)))
write_lines(s401_p, sorted(set(g_401_403)))
write_lines(s5xx_p, sorted(set(g_5xx)))
write_lines(tech_p, sorted(set(g_tech_rows)))

for sh, hb in sorted(by_host.items()):
    hdir = os.path.join(hosts_root, sh)
    os.makedirs(hdir, exist_ok=True)
    if hb["live_urls"]:
        write_lines(os.path.join(hdir, "live_urls.txt"), hb["live_urls"])
    if hb["summary"]:
        write_lines(
            os.path.join(hdir, "httpx_summary.txt"),
            [r for _, _, r in sorted(hb["summary"], key=lambda x: (x[0] == 0, x[0], x[1]))],
        )
    if hb["s2xx"]:
        write_lines(os.path.join(hdir, "status_2xx.txt"), sorted(set(hb["s2xx"])))
    if hb["s3xx"]:
        write_lines(os.path.join(hdir, "status_3xx.txt"), sorted(set(hb["s3xx"])))
    if hb["s401_403"]:
        write_lines(os.path.join(hdir, "status_401_403.txt"), sorted(set(hb["s401_403"])))
    if hb["s5xx"]:
        write_lines(os.path.join(hdir, "status_5xx.txt"), sorted(set(hb["s5xx"])))

    tech_lines = []
    for t in sorted(hb["tech"]):
        tech_lines.append(f"[tech] {t}")
    for s in sorted(hb["servers"]):
        tech_lines.append(f"[server] {s}")
    for c in sorted(hb["cdns"]):
        tech_lines.append(f"[cdn] {c}")
    if tech_lines:
        write_lines(os.path.join(hdir, "technologies.txt"), tech_lines)

    sc_summary = ", ".join(f"{code}:{cnt}" for code, cnt in sorted(hb["status_counts"].items()))
    overview = [
        f"Host         : {', '.join(sorted(hb['host_names'])) or sh}",
        f"Probed URLs  : {len(hb['summary'])}",
        f"Live URLs    : {len(hb['live_urls'])}",
        f"Status Codes : {sc_summary or '-'}",
        f"2xx / 3xx    : {len(hb['s2xx'])} / {len(hb['s3xx'])}",
        f"401+403 / 5xx: {len(hb['s401_403'])} / {len(hb['s5xx'])}",
        f"Servers      : {', '.join(sorted(hb['servers'])) or '-'}",
        f"CDNs         : {', '.join(sorted(hb['cdns'])) or '-'}",
        f"IPs          : {', '.join(sorted(hb['ips'])) or '-'}",
        f"CNAMEs       : {', '.join(sorted(hb['cnames'])) or '-'}",
        f"ASNs         : {', '.join(sorted(hb['asns'])) or '-'}",
        f"Content types: {', '.join(sorted(hb['content_types'])) or '-'}",
        f"Methods      : {', '.join(sorted(hb['methods'])) or '-'}",
        f"Technologies : {', '.join(sorted(hb['tech'])) or '-'}",
    ]
    timings = []
    for value in hb["response_times"]:
        match = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*(ms|s|m)?", value, re.IGNORECASE)
        if not match:
            continue
        amount = float(match.group(1))
        unit = (match.group(2) or "s").lower()
        seconds = amount / 1000 if unit == "ms" else amount * 60 if unit == "m" else amount
        timings.append((seconds, value))
    if timings:
        fastest = min(timings)[1]
        slowest = max(timings)[1]
        overview.append(f"Response time: {fastest} min / {slowest} max")
    else:
        overview.append("Response time: -")
    if hb["titles"]:
        overview.append("Titles       : " + " | ".join(sorted(hb["titles"])[:5]))
    write_lines(os.path.join(hdir, "overview.txt"), overview)
PY
    [[ -s "$live_urls_file" ]] && live_count="$(wc -l < "$live_urls_file" | tr -d '[:space:]')"
  fi

  if kartoos_tool_was_interrupted "$hx_rc"; then
    kartoos_ui_tool_skip "httpx" "Ctrl+C"
  elif [[ "$sanitize_rc" -ne 0 ]]; then
    : > "$httpx_jsonl"
    : > "$live_urls_file"
    : > "$httpx_summary"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "httpx" "could not safely sanitize JSONL; raw output discarded"
  elif [[ "$hx_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$hx_rc"; then
    if kartoos_tool_was_timed_out "$hx_rc"; then
      local httpx_made_progress=0
      if [[ -s "$httpx_jsonl" ]] || grep -aEq 'Requests:[[:space:]]*[1-9][0-9]*|Hosts:[[:space:]]*[1-9][0-9]*/' "$httpx_progress" 2>/dev/null; then
        httpx_made_progress=1
      fi
      if (( live_count == 0 && httpx_made_progress == 0 )); then
        tool_failures=$((tool_failures + 1))
      fi
      kartoos_ui_tool_timeout "httpx" "partial: ${live_count} live / ${probed_count} probed"
    else
      kartoos_ui_tool_done "httpx" "${live_count} live / ${probed_count} probed"
    fi
  else
    : > "$httpx_jsonl"
    : > "$live_urls_file"
    : > "$httpx_summary"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "httpx"
  fi
}

_kartoos_append_log "[05_httpx] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${httpx_dir}"

_run_stage5_httpx

_kartoos_append_log "[05_httpx] Summary: probed=${probed_count}, live=${live_count} (${tool_failures} error(s))"

kartoos_finish_stage "05_httpx" "${live_count} live" "$tool_failures" || exit $?
