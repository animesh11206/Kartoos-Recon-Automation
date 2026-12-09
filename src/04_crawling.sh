#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "04_crawling" "Crawling, JS/secrets, fuzzing, VHost & API discovery" "$@" || exit $?

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
target_re="$(printf '%s' "$target" | sed 's/[.[\*^$()+?{}|]/\\&/g')"

urls_dir="${KARTOOS_URLS_DIR:-${KARTOOS_RUN_DIR}/recon/04-urls}"
urls_hosts_dir="${urls_dir}/hosts"
urls_logs="${urls_dir}/logs"

content_dir="${KARTOOS_CONTENT_DIR:-${KARTOOS_RUN_DIR}/recon/05-content-discovery}"
content_hosts_dir="${content_dir}/hosts"
content_logs="${content_dir}/logs"

js_root="${KARTOOS_JS_DIR:-${KARTOOS_RUN_DIR}/javascript}"
js_hosts_dir="${js_root}/hosts"
js_logs="${js_root}/logs"
js_beautified_dir="${js_root}/beautified"

mkdir -p \
  "$urls_hosts_dir" "$urls_logs" \
  "$content_hosts_dir" "$content_logs" \
  "$js_hosts_dir" "$js_logs" "$js_beautified_dir"

sub_dir="${KARTOOS_SUBDOMAINS_DIR:-${KARTOOS_RUN_DIR}/recon/01-subdomains}"
infra_dir="${KARTOOS_INFRA_DIR:-${KARTOOS_RUN_DIR}/recon/02-infrastructure}"
scans_dir="${KARTOOS_SCANS_DIR:-${KARTOOS_RUN_DIR}/recon/03-scans}"

stage1_httpx="${sub_dir}/logs/httpx_alive.txt"
[[ ! -s "$stage1_httpx" && -s "${sub_dir}/httpx_alive.txt" ]] && stage1_httpx="${sub_dir}/httpx_alive.txt"
alive_http_file="${KARTOOS_ALIVE_HTTP_FILE:-${sub_dir}/alive_subdomains_http.txt}"
alive_dns_file="${KARTOOS_ALIVE_DNS_FILE:-${sub_dir}/alive_subdomains_dns.txt}"
all_subs_file="${KARTOOS_ALL_SUBDOMAINS_FILE:-${sub_dir}/all_subdomains.txt}"
dnsx_jsonl="${infra_dir}/logs/dnsx.jsonl"
[[ ! -s "$dnsx_jsonl" && -s "${infra_dir}/dnsx.jsonl" ]] && dnsx_jsonl="${infra_dir}/dnsx.jsonl"
services_map="${scans_dir}/logs/services_map.txt"

# Output artifacts: consolidated top-level files + per-host hosts/<host>/ + raw logs/
katana_jsonl="${urls_logs}/katana.jsonl"
katana_urls="${urls_logs}/katana_urls.txt"
katana_forms="${urls_logs}/katana_forms.txt"
katana_tech="${urls_logs}/katana_tech.txt"

gau_urls="${urls_logs}/gau.txt"
hist_merged="${urls_logs}/historical_urls.txt"

all_urls_raw="${urls_logs}/all_urls_raw.txt"
all_urls_file="${urls_dir}/all_urls.txt"

js_urls_file="${urls_dir}/all_js.txt"
js_manifest="${js_logs}/js_manifest.tsv"
jsluice_urls_jsonl="${urls_logs}/jsluice_urls.jsonl"
js_endpoints_file="${urls_logs}/js_endpoints.txt"
js_endpoints_map="${js_root}/all_js_endpoints.txt"

xnl_links="${urls_logs}/xnlinkfinder_links.txt"
xnl_params="${urls_logs}/xnlinkfinder_params.txt"
xnl_words="${js_logs}/xnlinkfinder_wordlist.txt"
xnl_secrets="${js_logs}/xnlinkfinder_secrets.txt"

jsluice_secrets_jsonl="${js_logs}/jsluice_secrets.jsonl"
jsluice_secrets_txt="${js_logs}/jsluice_secrets.txt"
gitleaks_json="${js_logs}/gitleaks.json"
trufflehog_jsonl="${js_logs}/trufflehog.jsonl"
secrets_summary="${js_root}/all_secrets.txt"

ffuf_vhosts_jsonl="${content_logs}/ffuf_vhosts.jsonl"
ffuf_vhosts_txt="${content_dir}/all_vhosts.txt"

x8_targets_file="${urls_logs}/x8_targets.txt"
x8_params_json="${urls_logs}/x8_params.json"
x8_params_txt="${urls_logs}/x8_params.txt"
url_params_file="${urls_logs}/url_parameters.txt"
all_params_file="${urls_dir}/all_parameters.txt"

kr_api_jsonl="${content_logs}/kr_api.jsonl"
kr_api_routes="${content_logs}/kr_api_routes.txt"
api_endpoints_file="${content_dir}/all_api_endpoints.txt"
graphql_leads_file="${content_dir}/all_graphql_leads.txt"
graphql_cop_json="${content_logs}/graphql_cop.json"
graphql_cop_summary="${content_dir}/all_graphql_issues.txt"

: > "$katana_jsonl"
: > "$katana_urls"
: > "$katana_forms"
: > "$katana_tech"
: > "$gau_urls"
: > "$hist_merged"
: > "$all_urls_raw"
: > "$all_urls_file"
: > "$js_urls_file"
: > "$js_manifest"
: > "$jsluice_urls_jsonl"
: > "$js_endpoints_file"
: > "$js_endpoints_map"
: > "$xnl_links"
: > "$xnl_params"
: > "$xnl_words"
: > "$xnl_secrets"
: > "$jsluice_secrets_jsonl"
: > "$jsluice_secrets_txt"
printf '[]\n' > "$gitleaks_json"
: > "$trufflehog_jsonl"
: > "$secrets_summary"
: > "$ffuf_vhosts_jsonl"
: > "$ffuf_vhosts_txt"
: > "$x8_targets_file"
printf '[]\n' > "$x8_params_json"
: > "$x8_params_txt"
: > "$url_params_file"
: > "$all_params_file"
: > "$kr_api_jsonl"
: > "$kr_api_routes"
: > "$api_endpoints_file"
: > "$graphql_leads_file"
printf '[]\n' > "$graphql_cop_json"
: > "$graphql_cop_summary"

tool_failures=0
crawl_count=0
hist_count=0
uro_count=0
js_dl_count=0
js_ep_count=0
secrets_count=0
vhost_hit_count=0
x8_param_count=0
kr_route_count=0
gql_issue_count=0

stage_tmp="$(mktemp -d)"
_cleanup_04_crawling() {
  _kartoos_restore_pause_tty
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_04_crawling EXIT

live_http_urls="${stage_tmp}/live_http_urls.txt"
katana_targets="${stage_tmp}/katana_targets.txt"
scope_domains="${stage_tmp}/scope_domains.txt"
vhost_origins="${stage_tmp}/vhost_origins.txt"
: > "$live_http_urls"
: > "$katana_targets"
: > "$scope_domains"
: > "$vhost_origins"

# Mode calibration: quick shrinks wordlists & crawl depth; standard & deep keep identical full wordlists.
vhosts_slice_limit=0
params_slice_limit=0
kr_schema_limit=0
max_katana_targets=100
katana_ext_filter="css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,otf,mp4,mp3,webp,pdf,zip,gz,tar"
katana_args=(-d 4 -jc -kf robotstxt -fx -td -fsu -mdp 300 -ob -or -ef "$katana_ext_filter" -j -c 8 -p 5 -rl 50 -timeout 6 -retry 1 -ct 4m)
katana_hard_timeout=270
gau_blacklist="png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,otf,css,mp4,mp3,webp,pdf,zip,gz,tar"
gau_args=(--subs --providers wayback,otx,urlscan --threads 4 --timeout 15 --retries 2 --blacklist "$gau_blacklist")
gau_hard_timeout=90
max_js_download=300
xnl_timeout=240
trufflehog_timeout=180
max_vhost_origins=8
max_x8_urls=20
max_kr_hosts=15
max_gql_leads=10
ffuf_threads=5
ffuf_rate=5
ffuf_vhost_maxtime=420
x8_conc=1
x8_per_url_timeout=90
kr_conn=1
kr_hosts=1
kr_timeout=600

case "$KARTOOS_MODE" in
  quick)
    vhosts_slice_limit=500
    params_slice_limit=500
    kr_schema_limit=150
    max_katana_targets=30
    katana_args=(-d 3 -jc -kf robotstxt -fsu -mdp 150 -ob -or -ef "$katana_ext_filter" -j -c 5 -p 3 -rl 20 -timeout 5 -retry 0 -ct 2m)
    katana_hard_timeout=150
    gau_args=(--subs --providers wayback,otx,urlscan --threads 3 --timeout 10 --retries 1 --blacklist "$gau_blacklist")
    gau_hard_timeout=45
    max_js_download=100
    xnl_timeout=120
    trufflehog_timeout=90
    max_vhost_origins=3
    max_x8_urls=5
    max_kr_hosts=5
    max_gql_leads=5
    ffuf_threads=2
    ffuf_rate=3
    ffuf_vhost_maxtime=90
    x8_conc=1
    x8_per_url_timeout=45
    kr_conn=1
    kr_hosts=1
    kr_timeout=120
    ;;
  standard)
    vhosts_slice_limit=0
    params_slice_limit=0
    kr_schema_limit=0
    max_katana_targets=100
    katana_args=(-d 4 -jc -kf robotstxt -fx -td -fsu -mdp 300 -ob -or -ef "$katana_ext_filter" -j -c 8 -p 5 -rl 50 -timeout 6 -retry 1 -ct 4m)
    katana_hard_timeout=270
    gau_args=(--subs --providers wayback,otx,urlscan --threads 4 --timeout 15 --retries 2 --blacklist "$gau_blacklist")
    gau_hard_timeout=90
    max_js_download=300
    xnl_timeout=240
    trufflehog_timeout=180
    max_vhost_origins=8
    max_x8_urls=20
    max_kr_hosts=15
    max_gql_leads=10
    ffuf_threads=5
    ffuf_rate=5
    ffuf_vhost_maxtime=420
    x8_conc=1
    x8_per_url_timeout=90
    kr_conn=1
    kr_hosts=1
    kr_timeout=600
    ;;
  deep)
    vhosts_slice_limit=0
    params_slice_limit=0
    kr_schema_limit=0
    max_katana_targets=250
    katana_args=(-d 5 -jc -kf all -fx -td -fsu -mdp 600 -ob -or -ef "$katana_ext_filter" -j -c 12 -p 8 -rl 100 -timeout 8 -retry 1 -ct 6m)
    katana_hard_timeout=400
    gau_args=(--subs --providers wayback,commoncrawl,otx,urlscan --threads 6 --timeout 20 --retries 2 --blacklist "$gau_blacklist")
    gau_hard_timeout=180
    max_js_download=800
    xnl_timeout=360
    trufflehog_timeout=300
    max_vhost_origins=20
    max_x8_urls=50
    max_kr_hosts=40
    max_gql_leads=20
    ffuf_threads=8
    ffuf_rate=10
    ffuf_vhost_maxtime=600
    x8_conc=1
    x8_per_url_timeout=120
    kr_conn=1
    kr_hosts=1
    kr_timeout=900
    ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  max_katana_targets=20
  max_js_download=25
  max_vhost_origins=2
  max_x8_urls=2
  max_kr_hosts=2
  max_gql_leads=2
  katana_args=(-d 2 -jc -kf robotstxt -fsu -mdp 50 -ob -or -ef "$katana_ext_filter" -j -c 2 -p 2 -rl 5 -timeout 5 -retry 0 -ct 90s)
  katana_hard_timeout=120
  gau_args=(--subs --providers wayback,otx,urlscan --threads 2 --timeout 8 --retries 1 --blacklist "$gau_blacklist")
  ffuf_threads=1
  ffuf_rate=2
  x8_conc=1
  kr_conn=1
  kr_hosts=1
  kr_timeout=120
fi

_prepare_seeds() {
  # Build live HTTP base URLs from Stage 1 httpx_alive.txt AND any non-80/443 web ports from Stage 3.
  if [[ -s "$stage1_httpx" ]]; then
    grep -E '^https?://' "$stage1_httpx" | sed 's/[[:space:]]*$//; s#/$##' | awk '!seen[$0]++' > "$live_http_urls" || true
  fi

  local extra_port_targets="${stage_tmp}/extra_port_targets.txt"
  : > "$extra_port_targets"

  if [[ ! -s "$live_http_urls" ]]; then
    if [[ -s "$alive_http_file" ]]; then
      cp -f "$alive_http_file" "$extra_port_targets"
    elif [[ -s "$alive_dns_file" ]]; then
      cp -f "$alive_dns_file" "$extra_port_targets"
    elif [[ -s "$all_subs_file" ]]; then
      cp -f "$all_subs_file" "$extra_port_targets"
    else
      printf '%s\n' "$target" > "$extra_port_targets"
    fi
  fi

  # Include non-80/443 web ports discovered by Stage 3 nmap services even when Stage 1 found 80/443.
  local -a svc_sources=()
  if [[ "${KARTOOS_CONCURRENT_MODE:-0}" -eq 1 ]]; then
    # The probing stage may still be writing per-host files. Its aggregate map
    # is published atomically, so consume it only if it is already complete.
    [[ -s "$services_map" ]] && svc_sources+=("$services_map")
  elif [[ -d "${scans_dir}/hosts" ]]; then
    while IFS= read -r sf; do
      [[ -s "$sf" ]] && svc_sources+=("$sf")
    done < <(find "${scans_dir}/hosts" -mindepth 2 -maxdepth 2 -name 'services.txt' 2>/dev/null || true)
  fi
  [[ ${#svc_sources[@]} -eq 0 && -s "$services_map" ]] && svc_sources+=("$services_map")

  if (( ${#svc_sources[@]} > 0 )); then
    python3 - "${extra_port_targets}" "${scans_dir}/hosts" "${svc_sources[@]}" <<'PY'
import os, sys

out_p, hosts_root = sys.argv[1:3]
svc_files = sys.argv[3:]
targets = []

for sp in svc_files:
    hdir = os.path.dirname(sp)
    subs = []
    subs_f = os.path.join(hdir, "subdomains.txt")
    if os.path.isfile(subs_f):
        try:
            with open(subs_f, "r", encoding="utf-8", errors="ignore") as sf:
                subs = [l.strip() for l in sf if l.strip()]
        except Exception:
            pass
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
                fmt_host = f"[{host}]" if ":" in host else host
                if subs:
                    for sub in subs:
                        targets.append(f"{sub}:{port}")
                else:
                    targets.append(f"{fmt_host}:{port}")
    except FileNotFoundError:
        pass

if targets:
    existing = set()
    try:
        with open(out_p, "r", encoding="utf-8", errors="ignore") as fh:
            existing = {l.strip() for l in fh if l.strip()}
    except FileNotFoundError:
        pass
    with open(out_p, "a", encoding="utf-8") as fh:
        for t in targets:
            if t not in existing:
                existing.add(t)
                fh.write(t + "\n")
PY
  fi

  if [[ -s "$extra_port_targets" ]] && command -v httpx >/dev/null 2>&1; then
    local extra_http_rate=10
    if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
      extra_http_rate=5
    fi
    KARTOOS_TOOL_TIMEOUT=120 kartoos_run_tool httpx -l "$extra_port_targets" -silent -nc -duc -no-stdin -t 10 -rl "$extra_http_rate" -timeout 8 -retries 1 \
      > "${stage_tmp}/fallback_httpx.txt" 2>/dev/null || true
    if [[ -s "${stage_tmp}/fallback_httpx.txt" ]]; then
      {
        if [[ -s "$live_http_urls" ]]; then
          cat "$live_http_urls"
        fi
        grep -E '^https?://' "${stage_tmp}/fallback_httpx.txt" | sed 's/[[:space:]]*$//; s#/$##' || true
      } | awk '!seen[$0]++' > "${stage_tmp}/live_merged.txt"
      mv -f "${stage_tmp}/live_merged.txt" "$live_http_urls"
    fi
  fi

  # Scope hostnames for JS endpoint extraction and filtering (IPv6-bracket safe)
  python3 - "$target" "$alive_http_file" "$alive_dns_file" "$live_http_urls" "$scope_domains" <<'PY'
import sys, urllib.parse

target, http_p, dns_p, urls_p, out_p = sys.argv[1:6]
hosts = {target.strip().lower()} if target.strip() else set()
for fp in (http_p, dns_p):
    try:
        with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
            for ln in fh:
                v = ln.strip().strip("[]").lower()
                if v:
                    hosts.add(v)
    except FileNotFoundError:
        pass
try:
    with open(urls_p, "r", encoding="utf-8", errors="ignore") as fh:
        for ln in fh:
            u = ln.strip()
            if not u:
                continue
            try:
                h = (urllib.parse.urlparse(u).hostname or "").strip().lower()
                if h:
                    hosts.add(h)
            except Exception:
                pass
except FileNotFoundError:
    pass
with open(out_p, "w", encoding="utf-8") as out:
    for h in sorted(hosts):
        out.write(h + "\n")
PY

  # Build prioritized Katana target list & unique VHost origin URLs (root domain first)
  if [[ -s "$live_http_urls" ]]; then
    python3 - "$live_http_urls" "$dnsx_jsonl" "$target" "$max_vhost_origins" "$vhost_origins" "$max_katana_targets" "$katana_targets" <<'PY'
import json
import sys
import urllib.parse

urls_path, dnsx_path, target, limit_s, out_path, kat_limit_s, kat_out_path = sys.argv[1:8]
limit = int(limit_s)
kat_limit = int(kat_limit_s)
target = target.lower()

host_ips = {}
try:
    with open(dnsx_path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            h = (obj.get("host") or "").strip().lower()
            ips = sorted(set((obj.get("a") or []) + (obj.get("aaaa") or [])))
            if h and ips:
                host_ips[h] = ips[0]
except FileNotFoundError:
    pass

candidates = []
with open(urls_path, "r", encoding="utf-8", errors="ignore") as fh:
    for line in fh:
        u = line.strip()
        if not u:
            continue
        p = urllib.parse.urlparse(u)
        if not p.scheme or not p.hostname:
            continue
        host = p.hostname.lower()
        port = p.port or (443 if p.scheme == "https" else 80)
        prio = 0 if host == target else (1 if host == f"www.{target}" else 2 + host.count("."))
        if p.scheme == "https":
            prio -= 0.1
        candidates.append((prio, u, p.scheme, host, port))

candidates.sort(key=lambda x: (x[0], x[1]))

seen_keys = set()
selected = []
for _, u, scheme, host, port in candidates:
    origin_id = host_ips.get(host, host)
    key = (scheme, origin_id, port)
    if key in seen_keys:
        continue
    seen_keys.add(key)
    selected.append(u)
    if len(selected) >= limit:
        break

with open(out_path, "w", encoding="utf-8") as out:
    for u in selected:
        out.write(u + "\n")

with open(kat_out_path, "w", encoding="utf-8") as kout:
    for _, u, _, _, _ in candidates[:kat_limit]:
        kout.write(u + "\n")
PY
  fi
}

_prepare_wordlist_clean() {
  local src="$1"
  local dst="$2"
  local limit="$3"
  if [[ ! -s "$src" ]]; then
    return 1
  fi
  if (( limit > 0 )); then
    tr -d '\r' < "$src" | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' | head -n "$limit" > "$dst"
  else
    tr -d '\r' < "$src" | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' > "$dst"
  fi
  [[ -s "$dst" ]]
}

_prepare_kiterunner_kite() {
  local src_kite="$1"
  local dst_kite="$2"
  local limit="$3"

  if [[ ! -s "$src_kite" ]]; then
    return 1
  fi
  if (( limit <= 0 )); then
    printf '%s' "$src_kite"
    return 0
  fi

  local tmp_json="${stage_tmp}/kr_all.json"
  local tmp_sub="${stage_tmp}/kr_sub.json"
  if kr kb convert "$src_kite" "$tmp_json" >/dev/null 2>&1 && [[ -s "$tmp_json" ]]; then
    if python3 - "$tmp_json" "$tmp_sub" "$limit" <<'PY' >/dev/null 2>&1; then
import json, sys
arr = json.load(open(sys.argv[1], "r", encoding="utf-8"))
limit = int(sys.argv[3])
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    json.dump(arr[:limit], fh)
PY
      if kr kb compile "$tmp_sub" "$dst_kite" >/dev/null 2>&1 && [[ -s "$dst_kite" ]]; then
        printf '%s' "$dst_kite"
        return 0
      fi
    fi
  fi

  printf '%s' "$src_kite"
  return 0
}

_run_katana() {
  if [[ ! -s "$katana_targets" ]]; then
    kartoos_ui_tool_skip "katana"
    return 0
  fi

  local kat_rc=0
  kartoos_ui_tool_start "katana"
  KARTOOS_TOOL_TIMEOUT="$katana_hard_timeout" kartoos_run_tool katana -list "$katana_targets" "${katana_args[@]}" -duc -nc -silent -o "$katana_jsonl" </dev/null >/dev/null 2>&1 || kat_rc=$?
  if kartoos_tool_was_interrupted "$kat_rc"; then
    if [[ -s "$katana_jsonl" ]]; then
      (jq -r 'select((.error // "") == "") | .request.endpoint // empty' "$katana_jsonl" 2>/dev/null || true) \
        | grep -E '^https?://' \
        | awk '!seen[$0]++' > "$katana_urls" || true
      [[ -s "$katana_urls" ]] && crawl_count="$(wc -l < "$katana_urls" | tr -d '[:space:]')"
    fi
    kartoos_ui_tool_skip "katana" "Ctrl+C"
  elif [[ "$kat_rc" -eq 0 ]] || [[ "$kat_rc" -eq 124 && -s "$katana_jsonl" ]]; then
    if [[ -s "$katana_jsonl" ]]; then
      (jq -r 'select((.error // "") == "") | .request.endpoint // empty' "$katana_jsonl" 2>/dev/null || true) \
        | grep -E '^https?://' \
        | awk '!seen[$0]++' > "$katana_urls" || true

      (jq -r '
        select(.response.forms != null and (.response.forms | length) > 0) |
        .request.endpoint as $src |
        .response.forms[] |
        "[\(.method // "GET")] \(.action // $src) <- params: \((.parameters // []) | join(", ")) (from \($src))"
      ' "$katana_jsonl" 2>/dev/null || true) | sort -u > "$katana_forms" || true

      (jq -r '
        select(.response.technologies != null and (.response.technologies | length) > 0) |
        "\(.request.endpoint // "-") -> \((.response.technologies // []) | join(", "))"
      ' "$katana_jsonl" 2>/dev/null || true) | sort -u > "$katana_tech" || true
    fi

    if [[ -s "$katana_urls" ]]; then
      crawl_count="$(wc -l < "$katana_urls" | tr -d '[:space:]')"
    fi
    kartoos_ui_tool_done "katana" "${crawl_count} urls"
  else
    : > "$katana_jsonl"
    : > "$katana_urls"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "katana"
  fi
}

_run_historical_urls() {
  local gau_raw="${urls_logs}/gau_raw.txt"
  : > "$gau_raw"
  local gau_rc=0
  kartoos_ui_tool_start "gau"
  ( printf '%s\n' "$target" | KARTOOS_TOOL_TIMEOUT="$gau_hard_timeout" kartoos_run_tool gau "${gau_args[@]}" > "$gau_raw" 2>/dev/null ) || gau_rc=$?
  if kartoos_tool_was_interrupted "$gau_rc"; then
    if [[ -s "$gau_raw" ]]; then
      grep -E '^https?://' "$gau_raw" | tr -d '\r' | awk '!seen[$0]++' > "$gau_urls" || true
    fi
    kartoos_ui_tool_skip "gau" "Ctrl+C"
  elif [[ "$gau_rc" -eq 0 ]] || [[ "$gau_rc" -eq 124 && -s "$gau_raw" ]]; then
    if [[ -s "$gau_raw" ]]; then
      grep -E '^https?://' "$gau_raw" | tr -d '\r' | awk '!seen[$0]++' > "$gau_urls" || true
    fi
    local g_count=0
    [[ -s "$gau_urls" ]] && g_count="$(wc -l < "$gau_urls" | tr -d '[:space:]')"
    kartoos_ui_tool_done "gau" "${g_count} urls"
  else
    : > "$gau_urls"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "gau"
  fi

  if [[ -s "$gau_urls" ]]; then
    cp -f "$gau_urls" "$hist_merged"
    hist_count="$(wc -l < "$hist_merged" | tr -d '[:space:]')"
  fi
}

_run_uro_dedup() {
  cat "$live_http_urls" "$katana_urls" "$hist_merged" 2>/dev/null \
    | grep -E '^https?://' \
    | tr -d '\r' \
    | awk '!seen[$0]++' > "$all_urls_raw" || true

  if [[ ! -s "$all_urls_raw" ]]; then
    kartoos_ui_tool_skip "uro"
    return 0
  fi

  local uro_rc=0
  kartoos_ui_tool_start "uro"
  uro -i "$all_urls_raw" -o "$all_urls_file" >/dev/null 2>&1 || uro_rc=$?
  if kartoos_tool_was_interrupted "$uro_rc"; then
    cp -f "$all_urls_raw" "$all_urls_file"
    [[ -s "$all_urls_file" ]] && uro_count="$(wc -l < "$all_urls_file" | tr -d '[:space:]')"
    kartoos_ui_tool_skip "uro" "Ctrl+C"
  elif [[ "$uro_rc" -eq 0 ]]; then
    if [[ -s "$all_urls_file" ]]; then
      uro_count="$(wc -l < "$all_urls_file" | tr -d '[:space:]')"
    fi
    kartoos_ui_tool_done "uro" "${uro_count} urls"
  else
    cp -f "$all_urls_raw" "$all_urls_file"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "uro"
  fi
}

_run_js_pipeline() {
  # Prioritize live crawled JS URLs before historical JS URLs; enforce strict scope filtering & precompute fetch metadata.
  local js_fetch_plan="${stage_tmp}/js_fetch_plan.tsv"
  python3 - "$katana_urls" "$hist_merged" "$scope_domains" "$target" "$js_urls_file" "$js_fetch_plan" <<'PY'
import re
import sys
import urllib.parse

katana_p, hist_p, scope_p, target, out_p, plan_p = sys.argv[1:7]
scope = set()
try:
    with open(scope_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            h = line.strip().lower()
            if h:
                scope.add(h)
except FileNotFoundError:
    pass

target_l = target.lower()
js_re = re.compile(r"\.(?:m?js)(?:$|[?#])", re.IGNORECASE)

def in_scope(host: str) -> bool:
    h = (host or "").lower()
    if not h:
        return False
    if h in scope:
        return True
    return h == target_l or h.endswith("." + target_l)

seen = set()
ordered = []
for src_p in (katana_p, hist_p):
    try:
        with open(src_p, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                u = line.strip()
                if not u or u in seen:
                    continue
                p = urllib.parse.urlparse(u)
                if p.scheme not in ("http", "https") or not p.hostname:
                    continue
                if not in_scope(p.hostname):
                    continue
                if js_re.search(p.path or ""):
                    seen.add(u)
                    base = re.sub(r"[^A-Za-z0-9._-]+", "_", (p.path.rsplit("/", 1)[-1] or "script.js"))[:60]
                    if not base.endswith((".js", ".mjs")):
                        base += ".js"
                    js_host = re.sub(r"[^A-Za-z0-9._-]+", "_", p.hostname.lower()).strip(".") or "unknown"
                    origin_u = f"{p.scheme}://{p.netloc}"
                    ordered.append((js_host, base, origin_u, u))
    except FileNotFoundError:
        pass

with open(out_p, "w", encoding="utf-8") as out, open(plan_p, "w", encoding="utf-8") as fp:
    for js_host, base, origin_u, u in ordered:
        out.write(u + "\n")
        fp.write(f"{js_host}\t{base}\t{origin_u}\t{u}\n")
PY

  if [[ ! -s "$js_urls_file" ]]; then
    kartoos_ui_tool_skip "js-fetch"
    kartoos_ui_tool_skip "jsluice"
    kartoos_ui_tool_skip "xnlinkfinder"
    kartoos_ui_tool_skip "gitleaks"
    kartoos_ui_tool_skip "trufflehog"
    return 0
  fi

  # 1. Fetch & beautify JS files (reject SPA HTML catch-all responses)
  local attempted=0
  local dl_failed=0
  local js_fetch_interrupted=0
  kartoos_ui_tool_start "js-fetch"
  while IFS=$'\t' read -r js_host base_name origin_url js_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { js_fetch_interrupted=1; break; }
    [[ -z "$js_url" ]] && continue
    (( attempted >= max_js_download )) && break
    attempted=$((attempted + 1))

    local prefix
    printf -v prefix '%04d' "$attempted"
    local tmp_raw="${stage_tmp}/raw_${prefix}_${base_name}"
    local b_dir="${js_beautified_dir}/${js_host}"
    mkdir -p "$b_dir"
    local b_file="${b_dir}/${prefix}_${base_name}"

    local curl_rc=0
    _kartoos_run_controlled curl -fsSLk --max-time 12 --max-filesize 10485760 "$js_url" -o "$tmp_raw" 2>/dev/null || curl_rc=$?
    if kartoos_tool_was_interrupted "$curl_rc"; then
      rm -f -- "$tmp_raw" "$b_file"
      js_fetch_interrupted=1
      break
    elif [[ "$curl_rc" -eq 0 && -s "$tmp_raw" ]]; then
      if head -c 256 "$tmp_raw" 2>/dev/null | tr -d '[:space:]' | grep -qiE '^(<!doctypehtml|<html\b|<head\b|<body\b)'; then
        rm -f -- "$tmp_raw" "$b_file"
        dl_failed=$((dl_failed + 1))
        continue
      fi
      local fmt_rc=0
      jsluice format "$tmp_raw" > "$b_file" 2>/dev/null || fmt_rc=$?
      if kartoos_tool_was_interrupted "$fmt_rc"; then
        rm -f -- "$tmp_raw" "$b_file"
        js_fetch_interrupted=1
        break
      elif [[ "$fmt_rc" -ne 0 || ! -s "$b_file" ]]; then
        cp -f "$tmp_raw" "$b_file"
      fi
      rm -f -- "$tmp_raw"
      printf '%s\t%s\t%s\n' "$b_file" "$js_url" "$origin_url" >> "$js_manifest"
      js_dl_count=$((js_dl_count + 1))
    else
      rm -f -- "$tmp_raw" "$b_file"
      dl_failed=$((dl_failed + 1))
    fi
  done < "$js_fetch_plan"

  if [[ "$js_fetch_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "js-fetch" "Ctrl+C"
    if (( js_dl_count == 0 )); then
      kartoos_ui_tool_skip "jsluice"
      kartoos_ui_tool_skip "xnlinkfinder"
      kartoos_ui_tool_skip "gitleaks"
      kartoos_ui_tool_skip "trufflehog"
      return 0
    fi
  elif (( attempted > 0 && js_dl_count == 0 )); then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "js-fetch"
    kartoos_ui_tool_skip "jsluice"
    kartoos_ui_tool_skip "xnlinkfinder"
    kartoos_ui_tool_skip "gitleaks"
    kartoos_ui_tool_skip "trufflehog"
    return 0
  else
    kartoos_ui_tool_done "js-fetch" "${js_dl_count} files"
  fi

  local js_scan_dir="$js_beautified_dir"

  # 2. jsluice endpoints (with origin URL resolution & mapping) + secrets
  local jsluice_raw_eps="${stage_tmp}/jsluice_eps.raw"
  local jsluice_raw_map="${stage_tmp}/jsluice_map.raw"
  local jsluice_failed=0
  local jsluice_interrupted=0
  : > "$jsluice_raw_eps"
  : > "$jsluice_raw_map"

  kartoos_ui_tool_start "jsluice"
  while IFS=$'\t' read -r js_file_path js_url origin_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { jsluice_interrupted=1; break; }
    [[ -z "$js_file_path" || ! -s "$js_file_path" ]] && continue
    local single_u="${stage_tmp}/jsl_u.jsonl"
    local single_s="${stage_tmp}/jsl_s.jsonl"
    local jsl_u_rc=0
    jsluice urls -R "$origin_url" -u "$js_file_path" > "$single_u" 2>/dev/null || jsl_u_rc=$?
    if kartoos_tool_was_interrupted "$jsl_u_rc"; then
      jsluice_interrupted=1
      break
    elif [[ "$jsl_u_rc" -eq 0 ]]; then
      if [[ -s "$single_u" ]]; then
        python3 - "$single_u" "$js_url" "$jsluice_urls_jsonl" "$jsluice_raw_eps" "$jsluice_raw_map" <<'PY'
import json, sys

u_path, js_url, out_jsonl, out_eps, out_map = sys.argv[1:6]
with open(u_path, "r", encoding="utf-8", errors="ignore") as fh, \
     open(out_jsonl, "a", encoding="utf-8") as fj, \
     open(out_eps, "a", encoding="utf-8") as fe, \
     open(out_map, "a", encoding="utf-8") as fm:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        obj["source_js"] = js_url
        fj.write(json.dumps(obj) + "\n")
        ep = (obj.get("url") or "").strip()
        if not ep:
            continue
        fe.write(ep + "\n")
        method = (obj.get("method") or "").upper()
        qparams = obj.get("queryParams") or []
        bparams = obj.get("bodyParams") or []
        meta = []
        if method:
            meta.append(f"method:{method}")
        if qparams:
            meta.append("query:" + ",".join(str(x) for x in qparams))
        if bparams:
            meta.append("body:" + ",".join(str(x) for x in bparams))
        suffix = f" [{' | '.join(meta)}]" if meta else ""
        fm.write(f"{js_url} -> {ep}{suffix} [jsluice]\n")
PY
      fi
    else
      jsluice_failed=1
    fi

    local jsl_s_rc=0
    jsluice secrets "$js_file_path" > "$single_s" 2>/dev/null || jsl_s_rc=$?
    if kartoos_tool_was_interrupted "$jsl_s_rc"; then
      jsluice_interrupted=1
      break
    elif [[ "$jsl_s_rc" -eq 0 && -s "$single_s" ]]; then
      python3 - "$single_s" "$js_url" "$jsluice_secrets_jsonl" "$jsluice_secrets_txt" <<'PY'
import json, sys

s_path, js_url, out_jsonl, out_txt = sys.argv[1:5]
with open(s_path, "r", encoding="utf-8", errors="ignore") as fh, \
     open(out_jsonl, "a", encoding="utf-8") as fj, \
     open(out_txt, "a", encoding="utf-8") as ft:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        obj["source_js"] = js_url
        fj.write(json.dumps(obj) + "\n")
        kind = obj.get("kind") or "secret"
        sev = obj.get("severity") or "info"
        ft.write(f"[{sev}] {kind} in {js_url}\n")
PY
    fi
  done < "$js_manifest"

  awk '!seen[$0]++' "$jsluice_raw_eps" > "$js_endpoints_file" || true
  sort -u "$jsluice_raw_map" > "$js_endpoints_map" || true
  local jsl_ep_cnt=0 jsl_sec_cnt=0
  [[ -s "$js_endpoints_file" ]] && jsl_ep_cnt="$(wc -l < "$js_endpoints_file" | tr -d '[:space:]')"
  [[ -s "$jsluice_secrets_jsonl" ]] && jsl_sec_cnt="$(wc -l < "$jsluice_secrets_jsonl" | tr -d '[:space:]')"

  if [[ "$jsluice_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "jsluice" "Ctrl+C"
  elif [[ "$jsluice_failed" -eq 1 && "$jsl_ep_cnt" -eq 0 && "$jsl_sec_cnt" -eq 0 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "jsluice"
  else
    kartoos_ui_tool_done "jsluice" "${jsl_ep_cnt} endpoints, ${jsl_sec_cnt} secrets"
  fi

  # 3. xnlinkfinder local JS pass (links, params, target wordlist, secrets, per-file origin resolution)
  local -a xnl_args=(-i "$js_scan_dir" -sf "$scope_domains" -orig -nb -ow -o "$xnl_links" -op "$xnl_params" -owl "$xnl_words" -os "$xnl_secrets")
  local xnl_rc=0
  kartoos_ui_tool_start "xnlinkfinder"
  _kartoos_run_controlled timeout --foreground -k 3 "$xnl_timeout" xnlinkfinder "${xnl_args[@]}" </dev/null >/dev/null 2>&1 || xnl_rc=$?
  if kartoos_tool_was_interrupted "$xnl_rc"; then
    [[ -s "$js_endpoints_file" ]] && js_ep_count="$(wc -l < "$js_endpoints_file" | tr -d '[:space:]')"
    kartoos_ui_tool_skip "xnlinkfinder" "Ctrl+C"
  elif [[ "$xnl_rc" -eq 0 ]] || [[ "$xnl_rc" -eq 124 && -s "$xnl_links" ]]; then
    if [[ -s "$xnl_links" ]]; then
      python3 - "$xnl_links" "$js_manifest" "$scope_domains" "$target" "$js_endpoints_file" "$js_endpoints_map" <<'PY'
import os, re, sys, urllib.parse

xnl_path, manifest_path, scope_path, target, eps_path, map_path = sys.argv[1:7]
target_l = target.strip().lower()
scope = set()
try:
    with open(scope_path, "r", encoding="utf-8", errors="ignore") as fh:
        scope = {l.strip().lower() for l in fh if l.strip()}
except FileNotFoundError:
    pass

def in_scope(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h:
        return False
    if h in scope:
        return True
    return h == target_l or h.endswith("." + target_l)

file_to_url = {}
try:
    with open(manifest_path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 2:
                file_to_url[parts[0]] = parts[1]
                file_to_url[os.path.basename(parts[0])] = parts[1]
except FileNotFoundError:
    pass

existing_eps = set()
try:
    with open(eps_path, "r", encoding="utf-8", errors="ignore") as fh:
        existing_eps = {l.strip() for l in fh if l.strip()}
except FileNotFoundError:
    pass

existing_map = set()
try:
    with open(map_path, "r", encoding="utf-8", errors="ignore") as fh:
        existing_map = {l.strip() for l in fh if l.strip()}
except FileNotFoundError:
    pass

new_eps = []
new_map = []
orig_re = re.compile(r"^(.*?)\s+\[([^\]]+)\](?:\s+\(PREFIXED\))?$")

with open(xnl_path, "r", encoding="utf-8", errors="ignore") as fh:
    for raw in fh:
        line = raw.strip()
        if not line:
            continue
        origin = "unknown"
        ep = line
        m = orig_re.match(line)
        if m:
            ep = m.group(1).strip()
            origin_raw = m.group(2).strip()
            origin = file_to_url.get(origin_raw) or file_to_url.get(os.path.basename(origin_raw)) or origin_raw
        if not ep:
            continue
        if ep.startswith(("http://", "https://")):
            eh = (urllib.parse.urlparse(ep).hostname or "").lower()
            if not in_scope(eh):
                continue
        elif ep.startswith("/") and origin.startswith(("http://", "https://")):
            op = urllib.parse.urlparse(origin)
            if op.scheme and op.netloc:
                ep = f"{op.scheme}://{op.netloc}{ep}"
        if ep not in existing_eps:
            existing_eps.add(ep)
            new_eps.append(ep)
        mapped = f"{origin} -> {ep} [xnlinkfinder]"
        if mapped not in existing_map:
            existing_map.add(mapped)
            new_map.append(mapped)

if new_eps:
    with open(eps_path, "a", encoding="utf-8") as fe:
        for ep in new_eps:
            fe.write(ep + "\n")
if new_map:
    with open(map_path, "a", encoding="utf-8") as fm:
        for ml in new_map:
            fm.write(ml + "\n")
PY
    fi
    [[ -s "$js_endpoints_map" ]] && sort -u -o "$js_endpoints_map" "$js_endpoints_map"
    [[ -s "$js_endpoints_file" ]] && js_ep_count="$(wc -l < "$js_endpoints_file" | tr -d '[:space:]')"
    local xnl_cnt=0
    [[ -s "$xnl_links" ]] && xnl_cnt="$(wc -l < "$xnl_links" | tr -d '[:space:]')"
    kartoos_ui_tool_done "xnlinkfinder" "${xnl_cnt} links"
  else
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "xnlinkfinder"
    [[ -s "$js_endpoints_file" ]] && js_ep_count="$(wc -l < "$js_endpoints_file" | tr -d '[:space:]')"
  fi

  # 4. gitleaks secret detection on downloaded JS
  local gl_rc=0
  kartoos_ui_tool_start "gitleaks"
  gitleaks detect --no-git -s "$js_scan_dir" -f json -r "$gitleaks_json" --exit-code 0 --no-banner </dev/null >/dev/null 2>&1 || gl_rc=$?
  if kartoos_tool_was_interrupted "$gl_rc"; then
    printf '[]\n' > "$gitleaks_json"
    kartoos_ui_tool_skip "gitleaks" "Ctrl+C"
  elif [[ "$gl_rc" -eq 0 ]]; then
    local gl_cnt=0
    if [[ -s "$gitleaks_json" ]]; then
      gl_cnt="$(jq 'if type == "array" then length else 0 end' "$gitleaks_json" 2>/dev/null || echo 0)"
    fi
    kartoos_ui_tool_done "gitleaks" "${gl_cnt} findings"
  else
    printf '[]\n' > "$gitleaks_json"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "gitleaks"
  fi

  # 5. trufflehog filesystem secret scan on downloaded JS
  local th_raw="${stage_tmp}/trufflehog.raw"
  local th_rc=0
  kartoos_ui_tool_start "trufflehog"
  KARTOOS_TOOL_TIMEOUT="$trufflehog_timeout" kartoos_run_tool trufflehog filesystem --log-level=-1 --no-verification --no-color -j "$js_scan_dir" </dev/null > "$th_raw" 2>/dev/null || th_rc=$?
  if kartoos_tool_was_interrupted "$th_rc"; then
    : > "$trufflehog_jsonl"
    kartoos_ui_tool_skip "trufflehog" "Ctrl+C"
  elif [[ "$th_rc" -eq 0 ]] || [[ "$th_rc" -eq 124 && -s "$th_raw" ]]; then
    if [[ -s "$th_raw" ]]; then
      (jq -c 'select(.DetectorName != null)' "$th_raw" 2>/dev/null || true) > "$trufflehog_jsonl"
    else
      : > "$trufflehog_jsonl"
    fi
    local th_cnt=0
    [[ -s "$trufflehog_jsonl" ]] && th_cnt="$(wc -l < "$trufflehog_jsonl" | tr -d '[:space:]')"
    kartoos_ui_tool_done "trufflehog" "${th_cnt} findings"
  else
    : > "$trufflehog_jsonl"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "trufflehog"
  fi

  # Summarize JS secrets
  {
    if [[ -s "$jsluice_secrets_txt" ]]; then
      cat "$jsluice_secrets_txt"
    fi
    if [[ -s "$xnl_secrets" ]]; then
      grep -vE '^[[:space:]]*(\[\]|\{\})[[:space:]]*$' "$xnl_secrets" | sed 's/^/[xnlinkfinder] /' || true
    fi
    if [[ -s "$gitleaks_json" ]]; then
      jq -r '.[]? | "[gitleaks] \(.RuleID // "secret") in \(.File // "-") (line \(.StartLine // 0))"' "$gitleaks_json" 2>/dev/null || true
    fi
    if [[ -s "$trufflehog_jsonl" ]]; then
      jq -r '"[trufflehog] \(.DetectorName // "secret") (verified=\(.Verified // false)) in \(.SourceMetadata.Data.Filesystem.file // "-")"' "$trufflehog_jsonl" 2>/dev/null || true
    fi
  } | sed '/^[[:space:]]*$/d' | sort -u > "$secrets_summary" || true
  if [[ -s "$secrets_summary" ]]; then
    secrets_count="$(wc -l < "$secrets_summary" | tr -d '[:space:]')"
  fi
}

_run_ffuf_vhosts() {
  local vhost_src="${KARTOOS_WORDLISTS}/virtual hosts.txt"
  local vhost_wl="${stage_tmp}/vhosts_wordlist.txt"

  if [[ ! -s "$vhost_origins" ]] || ! _prepare_wordlist_clean "$vhost_src" "$vhost_wl" "$vhosts_slice_limit"; then
    kartoos_ui_tool_skip "ffuf-vhosts"
    return 0
  fi

  kartoos_ui_tool_start "ffuf-vhosts"
  local scanned=0 succeeded=0 ffuf_interrupted=0
  while IFS= read -r origin_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { ffuf_interrupted=1; break; }
    [[ -z "$origin_url" ]] && continue
    (( scanned >= max_vhost_origins )) && break
    scanned=$((scanned + 1))
    local out_part="${stage_tmp}/ffuf_vhost_${scanned}.json"
    local ff_rc=0
    _kartoos_run_controlled ffuf -u "${origin_url%/}/" -H "Host: FUZZ.${target}" -w "$vhost_wl" -ac -sf -se -s -noninteractive -json \
      -t "$ffuf_threads" -rate "$ffuf_rate" -timeout 10 -maxtime-job "$ffuf_vhost_maxtime" -o "$out_part" </dev/null >/dev/null 2>&1 || ff_rc=$?
    if kartoos_tool_was_interrupted "$ff_rc"; then
      ffuf_interrupted=1
      if [[ -s "$out_part" ]]; then
        (jq -c --arg origin "$origin_url" '.results[]? // empty | . + {origin_url: $origin}' "$out_part" 2>/dev/null || true) >> "$ffuf_vhosts_jsonl"
      fi
      break
    elif [[ "$ff_rc" -eq 0 ]]; then
      succeeded=$((succeeded + 1))
      if [[ -s "$out_part" ]]; then
        (jq -c --arg origin "$origin_url" '.results[]? // empty | . + {origin_url: $origin}' "$out_part" 2>/dev/null || true) >> "$ffuf_vhosts_jsonl"
      fi
    fi
  done < "$vhost_origins"

  if [[ -s "$ffuf_vhosts_jsonl" ]]; then
    (jq -r --arg dom "$target" 'select(.host != null or (.input.FUZZ // "") != "") | "\(.host // ("\(.input.FUZZ).\($dom)")) -> \(.origin_url // .url // "-") [status:\(.status // "-"), len:\(.length // 0)]"' \
      "$ffuf_vhosts_jsonl" 2>/dev/null || true) | sort -u > "$ffuf_vhosts_txt"
    vhost_hit_count="$(wc -l < "$ffuf_vhosts_txt" | tr -d '[:space:]')"
  fi

  if [[ "$ffuf_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "ffuf-vhosts" "Ctrl+C"
  elif (( scanned > 0 && succeeded == 0 )); then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "ffuf-vhosts"
  else
    kartoos_ui_tool_done "ffuf-vhosts" "${vhost_hit_count} found"
  fi
}

_run_x8_params() {
  local params_src="${KARTOOS_WORDLISTS}/hidden parameters.txt"
  local params_wl="${stage_tmp}/params_wordlist.txt"

  # Collect passive URL query parameter names first even if x8 has no candidates.
  python3 - "$all_urls_file" "$katana_forms" "$xnl_params" "$live_http_urls" "$max_x8_urls" "$x8_targets_file" "$url_params_file" <<'PY'
import sys, urllib.parse

all_urls_p, forms_p, xnl_p, live_p, limit_s, out_targets, out_qparams = sys.argv[1:8]
limit = int(limit_s)

static_exts = (
    ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip",
    ".tar", ".gz", ".mp4", ".mp3", ".webp", ".map", ".xml"
)

found_params = set()
candidates = []
seen_base = set()

def add_candidate(u: str, score: int):
    try:
        p = urllib.parse.urlparse(u)
    except Exception:
        return
    if p.scheme not in ("http", "https") or not p.netloc:
        return
    path_l = (p.path or "/").lower()
    if any(path_l.endswith(ext) for ext in static_exts):
        return
    if p.query:
        for k in urllib.parse.parse_qs(p.query, keep_blank_values=True):
            if k:
                found_params.add(k)
    base_u = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))
    if base_u not in seen_base:
        seen_base.add(base_u)
        candidates.append((score, base_u))

for path_src, score in ((live_p, 1),):
    try:
        with open(path_src, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.strip():
                    add_candidate(line.strip(), score)
    except FileNotFoundError:
        pass

try:
    with open(all_urls_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            u = line.strip()
            if u:
                s = 0 if ("?" in u or any(t in u.lower() for t in ("/api", "/search", "/login", "/auth", "/graphql", "/admin", ".php", ".asp", ".jsp"))) else 3
                add_candidate(u, s)
except FileNotFoundError:
    pass

for extra_p in (forms_p, xnl_p):
    try:
        with open(extra_p, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                txt = line.strip()
                if not txt:
                    continue
                if extra_p == xnl_p and " " not in txt:
                    found_params.add(txt)
                elif extra_p == forms_p and "<- params:" in txt:
                    chunk = txt.split("<- params:", 1)[1].split(" (from ", 1)[0]
                    for part in chunk.split(","):
                        p_name = part.strip()
                        if p_name:
                            found_params.add(p_name)
    except FileNotFoundError:
        pass

candidates.sort(key=lambda x: x[0])
with open(out_targets, "w", encoding="utf-8") as ot:
    for _, u in candidates[:limit]:
        ot.write(u + "\n")

with open(out_qparams, "w", encoding="utf-8") as op:
    for p_name in sorted(found_params):
        op.write(p_name + "\n")
PY

  if [[ ! -s "$x8_targets_file" ]] || ! _prepare_wordlist_clean "$params_src" "$params_wl" "$params_slice_limit"; then
    kartoos_ui_tool_skip "x8"
    [[ -s "$url_params_file" ]] && sort -u "$url_params_file" > "$all_params_file"
    return 0
  fi

  kartoos_ui_tool_start "x8"
  local idx=0 succeeded=0 hard_failed=0 x8_interrupted=0
  local -a part_jsons=()
  while IFS= read -r target_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { x8_interrupted=1; break; }
    [[ -z "$target_url" ]] && continue
    idx=$((idx + 1))
    local part_out="${stage_tmp}/x8_${idx}.json"
    local x8_rc=0
    _kartoos_run_controlled timeout --foreground -k 3 "$x8_per_url_timeout" x8 -u "$target_url" -w "$params_wl" \
      -c "$x8_conc" --timeout 10 --disable-colors --disable-progress-bar --remove-banner --remove-empty \
      -O json -o "$part_out" </dev/null >/dev/null 2>&1 || x8_rc=$?
    if kartoos_tool_was_interrupted "$x8_rc"; then
      x8_interrupted=1
      if [[ -s "$part_out" ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$part_out" >/dev/null 2>&1; then
        part_jsons+=("$part_out")
      fi
      break
    elif [[ "$x8_rc" -eq 0 ]] || [[ "$x8_rc" -eq 124 ]]; then
      if [[ -s "$part_out" ]] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$part_out" >/dev/null 2>&1; then
        succeeded=$((succeeded + 1))
        part_jsons+=("$part_out")
      elif [[ "$x8_rc" -eq 0 ]]; then
        succeeded=$((succeeded + 1))
      fi
    else
      hard_failed=1
    fi
  done < "$x8_targets_file"

  if (( ${#part_jsons[@]} > 0 )); then
    python3 - "$x8_params_json" "$x8_params_txt" "$url_params_file" "$all_params_file" "${part_jsons[@]}" <<'PY'
import json, sys

out_json, out_txt, qparams_p, all_params_p = sys.argv[1:5]
part_files = sys.argv[5:]

merged = []
all_param_names = set()
try:
    with open(qparams_p, "r", encoding="utf-8", errors="ignore") as fh:
        all_param_names = {l.strip() for l in fh if l.strip()}
except FileNotFoundError:
    pass

lines = []
for pf in part_files:
    try:
        data = json.load(open(pf, "r", encoding="utf-8"))
    except Exception:
        continue
    if not isinstance(data, list):
        continue
    for item in data:
        if not isinstance(item, dict):
            continue
        fp = item.get("found_params") or []
        if not fp:
            continue
        merged.append(item)
        names = [str(p.get("name") or "") for p in fp if p.get("name")]
        for n in names:
            all_param_names.add(n)
        if names:
            method = item.get("method") or "GET"
            url = item.get("url") or "-"
            lines.append(f"[{method}] {url} -> {', '.join(names)}")

with open(out_json, "w", encoding="utf-8") as fj:
    json.dump(merged, fj, indent=2)
with open(out_txt, "w", encoding="utf-8") as ft:
    for ln in sorted(set(lines)):
        ft.write(ln + "\n")
with open(all_params_p, "w", encoding="utf-8") as fa:
    for n in sorted(all_param_names):
        fa.write(n + "\n")
PY
  else
    [[ -s "$url_params_file" ]] && sort -u "$url_params_file" > "$all_params_file"
  fi

  if [[ -s "$x8_params_txt" ]]; then
    x8_param_count="$(wc -l < "$x8_params_txt" | tr -d '[:space:]')"
  fi

  if [[ "$x8_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "x8" "Ctrl+C"
  elif (( idx > 0 && succeeded == 0 && hard_failed == 1 )); then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "x8"
  else
    kartoos_ui_tool_done "x8" "${x8_param_count} endpoints"
  fi
}

_run_kiterunner_api() {
  local kr_src="${KARTOOS_KITERUNNER_WORDLIST:-/opt/kiterunner/routes-small.kite}"
  if [[ ! -s "$live_http_urls" || ! -s "$kr_src" ]]; then
    kartoos_ui_tool_skip "kr"
    return 0
  fi

  local kr_targets="${stage_tmp}/kr_targets.txt"
  head -n "$max_kr_hosts" "$live_http_urls" > "$kr_targets"
  if [[ ! -s "$kr_targets" ]]; then
    kartoos_ui_tool_skip "kr"
    return 0
  fi

  local kr_kite
  kr_kite="$(_prepare_kiterunner_kite "$kr_src" "${stage_tmp}/quick_routes.kite" "$kr_schema_limit")"

  local kr_raw="${stage_tmp}/kr_raw.jsonl"
  local kr_rc=0
  kartoos_ui_tool_start "kr"
  _kartoos_run_controlled timeout --foreground -k 3 "$kr_timeout" kr scan "$kr_targets" -w "$kr_kite" --kitebuilder-full-scan \
    -x "$kr_conn" -j "$kr_hosts" -t 3s --quarantine-threshold 10 -q -v error -o json --progress=false --fail-status-codes 404 \
    </dev/null > "$kr_raw" 2>/dev/null || kr_rc=$?

  if [[ -s "$kr_raw" ]]; then
    (jq -c 'select(.target != null and .path != null)' "$kr_raw" 2>/dev/null || true) > "$kr_api_jsonl"
    if [[ -s "$kr_api_jsonl" ]]; then
      (jq -r '
        "[\(.method // "GET")] \(.target | sub("/+$"; ""))\(.path) [status:\(((.responses // []) | map(.sc) | unique | join(","))), len:\(((.responses // []) | map(.len) | unique | join(",")))]"
      ' "$kr_api_jsonl" 2>/dev/null || true) | sort -u > "$kr_api_routes"
      kr_route_count="$(wc -l < "$kr_api_routes" | tr -d '[:space:]')"
    fi
  fi

  if kartoos_tool_was_interrupted "$kr_rc"; then
    kartoos_ui_tool_skip "kr" "Ctrl+C"
  elif [[ "$kr_rc" -ne 0 && "$kr_rc" -ne 124 && "$kr_route_count" -eq 0 ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "kr"
  else
    kartoos_ui_tool_done "kr" "${kr_route_count} routes"
  fi
}

_consolidate_surface_and_graphql() {
  # Consolidate all URLs, API endpoints, and GraphQL leads using source JS origin mapping first.
  python3 - \
    "$all_urls_file" "$js_endpoints_map" "$js_endpoints_file" "$kr_api_jsonl" "$live_http_urls" \
    "$api_endpoints_file" "$graphql_leads_file" <<'PY'
import json, re, sys, urllib.parse

(all_urls_p, js_map_p, js_eps_p, kr_p, live_p, out_api_p, out_gql_p) = sys.argv[1:8]

api_re = re.compile(
    r"(?:/api(?:/|$)|/v[0-9]+(?:/|$)|/rest(?:/|$)|/graphql|/graphiql|/gql(?:$|[/?#])|"
    r"/swagger|/openapi|/api-docs|/actuator|/jsonrpc|/rpc(?:/|$)|/oauth|/token)",
    re.IGNORECASE,
)
gql_re = re.compile(
    r"(?:^|/|-)(?:graphql|graphiql|altair|playground|voyager)(?:$|[/?#])|/gql(?:$|[/?#])",
    re.IGNORECASE,
)

all_candidates = []
api_eps = set()
gql_leads = set()
live_bases = []

try:
    with open(live_p, "r", encoding="utf-8", errors="ignore") as fh:
        live_bases = [l.strip().rstrip("/") for l in fh if l.strip()]
except FileNotFoundError:
    pass

def ingest_url(u: str, force_api: bool = False):
    u = (u or "").strip()
    if not u.startswith(("http://", "https://")):
        return
    p = urllib.parse.urlparse(u)
    clean_u = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", p.query, ""))
    all_candidates.append(u)
    target_path = p.path or ""
    if force_api or api_re.search(target_path):
        api_eps.add(clean_u)
    if gql_re.search(target_path):
        gql_leads.add(urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", "", "")))

# 1. Existing URLs (crawled + historical + live bases)
try:
    with open(all_urls_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            ingest_url(line.strip(), False)
except FileNotFoundError:
    pass

# 2. Source-attributed JS endpoints from javascript/all_js_endpoints.txt
try:
    with open(js_map_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            if "->" not in line:
                continue
            src_u, rhs = line.split("->", 1)
            src_u = src_u.strip()
            rhs = re.sub(r"\s+\[[^\]]+\]\s*$", "", rhs.strip())
            rhs = re.sub(r"\s+\[(?:method:|query:|body:)[^\]]+\]\s*$", "", rhs).strip()
            if rhs.startswith(("http://", "https://")):
                ingest_url(rhs, False)
            elif rhs.startswith("/"):
                base = ""
                if src_u.startswith(("http://", "https://")):
                    sp = urllib.parse.urlparse(src_u)
                    if sp.scheme and sp.netloc:
                        base = f"{sp.scheme}://{sp.netloc}"
                elif live_bases:
                    base = live_bases[0]
                if base:
                    ingest_url(base + rhs, False)
except FileNotFoundError:
    pass

# 3. Remaining unmapped JS endpoints (if any relative paths remain without source map)
try:
    with open(js_eps_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            val = line.strip()
            if val.startswith(("http://", "https://")):
                ingest_url(val, False)
except FileNotFoundError:
    pass

# 4. Kiterunner API routes
try:
    with open(kr_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            try:
                obj = json.loads(line)
                t = (obj.get("target") or "").rstrip("/")
                path = obj.get("path") or ""
                if t and path:
                    if not path.startswith("/"):
                        path = "/" + path
                    ingest_url(t + path, True)
            except Exception:
                pass
except FileNotFoundError:
    pass

if all_candidates:
    seen = set()
    ordered_all = []
    for u in all_candidates:
        if u not in seen:
            seen.add(u)
            ordered_all.append(u)
    with open(all_urls_p, "w", encoding="utf-8") as fa:
        for u in ordered_all:
            fa.write(u + "\n")

with open(out_api_p, "w", encoding="utf-8") as fapi:
    for u in sorted(api_eps):
        fapi.write(u + "\n")

with open(out_gql_p, "w", encoding="utf-8") as fgql:
    for u in sorted(gql_leads):
        fgql.write(u + "\n")
PY

  # Only run graphql-cop if at least one GraphQL lead was produced!
  if [[ ! -s "$graphql_leads_file" ]]; then
    kartoos_ui_tool_skip "graphql-cop"
    return 0
  fi

  kartoos_ui_tool_start "graphql-cop"
  local idx=0 succeeded=0 gql_interrupted=0
  local -a gql_parts=()
  while IFS= read -r gql_url; do
    [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && { gql_interrupted=1; break; }
    [[ -z "$gql_url" ]] && continue
    (( idx >= max_gql_leads )) && break
    idx=$((idx + 1))
    local part_out="${stage_tmp}/gql_${idx}.json"
    local gql_rc=0
    _kartoos_run_controlled timeout --foreground -k 3 45 graphql-cop -t "$gql_url" -o json </dev/null > "$part_out" 2>/dev/null || gql_rc=$?
    if kartoos_tool_was_interrupted "$gql_rc"; then
      gql_interrupted=1
      if [[ -s "$part_out" ]] && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d, list)' "$part_out" >/dev/null 2>&1; then
        gql_parts+=("$part_out")
      fi
      break
    elif [[ "$gql_rc" -eq 0 || "$gql_rc" -eq 1 || "$gql_rc" -eq 124 ]] && [[ -s "$part_out" ]]; then
      if python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert isinstance(d, list)' "$part_out" >/dev/null 2>&1; then
        succeeded=$((succeeded + 1))
        gql_parts+=("$part_out")
      fi
    fi
  done < "$graphql_leads_file"

  if (( ${#gql_parts[@]} > 0 )); then
    python3 - "$graphql_cop_json" "$graphql_cop_summary" "${gql_parts[@]}" <<'PY'
import json, sys

out_json, out_txt = sys.argv[1:3]
parts = sys.argv[3:]
merged = []
summary = []
for p in parts:
    try:
        items = json.load(open(p, "r", encoding="utf-8"))
    except Exception:
        continue
    if not isinstance(items, list):
        continue
    for item in items:
        if isinstance(item, dict):
            merged.append(item)
            if item.get("result") is True:
                sev = item.get("severity") or "INFO"
                title = item.get("title") or "finding"
                imp = item.get("impact") or ""
                summary.append(f"[{sev}] {title} ({imp})")

with open(out_json, "w", encoding="utf-8") as fj:
    json.dump(merged, fj, indent=2)
with open(out_txt, "w", encoding="utf-8") as ft:
    for line in sorted(set(summary)):
        ft.write(line + "\n")
PY
  fi

  if [[ -s "$graphql_cop_summary" ]]; then
    gql_issue_count="$(wc -l < "$graphql_cop_summary" | tr -d '[:space:]')"
  fi

  if [[ "$gql_interrupted" -eq 1 ]]; then
    kartoos_ui_tool_skip "graphql-cop" "Ctrl+C"
  elif (( idx > 0 && succeeded == 0 )); then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "graphql-cop"
  else
    kartoos_ui_tool_done "graphql-cop" "${gql_issue_count} issues"
  fi
}

_partition_stage4_by_host() {
  python3 - \
    "$target" "$scope_domains" "$urls_hosts_dir" "$content_hosts_dir" "$js_hosts_dir" \
    "$all_urls_file" "$katana_urls" "$katana_forms" "$katana_tech" \
    "$gau_urls" "$hist_merged" \
    "$js_urls_file" "$js_endpoints_file" "$js_endpoints_map" \
    "$x8_targets_file" "$x8_params_txt" "$secrets_summary" "$js_manifest" \
    "$ffuf_vhosts_txt" \
    "$kr_api_routes" "$api_endpoints_file" "$graphql_leads_file" <<'PY'
import os, re, sys, urllib.parse

(
    target, scope_p, urls_hosts_dir, content_hosts_dir, js_hosts_dir,
    all_urls_p, kat_urls_p, kat_forms_p, kat_tech_p,
    gau_p, hist_p,
    js_urls_p, js_eps_p, js_map_p,
    x8_targets_p, x8_params_p, secrets_p, manifest_p,
    ffuf_vhosts_p,
    kr_p, api_p, gql_p
) = sys.argv[1:23]

target_l = target.strip().lower()
scope = set()
try:
    with open(scope_p, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            h = line.strip().lower()
            if h:
                scope.add(h)
except FileNotFoundError:
    pass

def safe_host(h: str) -> str:
    h = (h or "").strip().strip("[]").lower()
    return re.sub(r"[^A-Za-z0-9._-]+", "_", h).strip(".")

def in_scope(h: str) -> bool:
    h = (h or "").strip().lower()
    if not h:
        return False
    if h in scope:
        return True
    return h == target_l or h.endswith("." + target_l)

url_re = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)

def host_from_url(u: str) -> str:
    try:
        p = urllib.parse.urlparse(u)
        if p.hostname:
            return p.hostname.lower()
    except Exception:
        pass
    return ""

def hosts_in_line(line: str):
    found = []
    for m in url_re.findall(line):
        h = host_from_url(m)
        if in_scope(h) and h not in found:
            found.append(h)
    return found

def write_grouped(base_dir: str, filename: str, mapping: dict):
    for host, lines in mapping.items():
        sh = safe_host(host)
        if not sh or not lines:
            continue
        hdir = os.path.join(base_dir, sh)
        os.makedirs(hdir, exist_ok=True)
        out_p = os.path.join(hdir, filename)
        with open(out_p, "w", encoding="utf-8") as out:
            for ln in sorted(set(lines)):
                out.write(ln + "\n")

def read_lines(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return [l.rstrip("\r\n") for l in fh if l.strip()]
    except FileNotFoundError:
        return []

def group_url_file(path: str):
    m = {}
    for ln in read_lines(path):
        h = host_from_url(ln.strip())
        if in_scope(h):
            m.setdefault(h, []).append(ln.strip())
    return m

def group_line_by_urls(path: str):
    m = {}
    for ln in read_lines(path):
        for h in hosts_in_line(ln):
            m.setdefault(h, []).append(ln)
    return m

# 1. recon/04-urls/hosts/<host>/ (strictly urls.txt, js_urls.txt, parameters.txt)
all_urls_map = group_url_file(all_urls_p)
kat_forms_map = group_line_by_urls(kat_forms_p)
write_grouped(urls_hosts_dir, "urls.txt", all_urls_map)
write_grouped(urls_hosts_dir, "js_urls.txt", group_url_file(js_urls_p))

js_map_by_src = {}
for ln in read_lines(js_map_p):
    if "->" in ln:
        src_u, rhs = ln.split("->", 1)
        sh = host_from_url(src_u.strip())
        if in_scope(sh):
            js_map_by_src.setdefault(sh, []).append(ln)
        for eh in hosts_in_line(rhs):
            if eh != sh:
                js_map_by_src.setdefault(eh, []).append(ln)

x8_param_names = {}
for ln in read_lines(x8_params_p):
    hs = hosts_in_line(ln)
    names = []
    if "->" in ln:
        names = [p.strip() for p in ln.split("->", 1)[1].split(",") if p.strip()]
    for h in hs:
        if names:
            x8_param_names.setdefault(h, []).extend(names)

url_params_by_host = {}
for h, urls in all_urls_map.items():
    for u in urls:
        try:
            q = urllib.parse.urlparse(u).query
            if q:
                for k in urllib.parse.parse_qs(q, keep_blank_values=True):
                    if k:
                        url_params_by_host.setdefault(h, []).append(k)
        except Exception:
            pass
for h, lines in kat_forms_map.items():
    for ln in lines:
        if "<- params:" in ln:
            chunk = ln.split("<- params:", 1)[1].split(" (from ", 1)[0]
            for part in chunk.split(","):
                pn = part.strip()
                if pn:
                    url_params_by_host.setdefault(h, []).append(pn)

all_params_by_host = {}
for h in set(url_params_by_host.keys()) | set(x8_param_names.keys()):
    all_params_by_host[h] = list(url_params_by_host.get(h, [])) + list(x8_param_names.get(h, []))
write_grouped(urls_hosts_dir, "parameters.txt", all_params_by_host)

# 2. recon/05-content-discovery/hosts/<host>/
vhost_map = {}
for ln in read_lines(ffuf_vhosts_p):
    for h in hosts_in_line(ln):
        vhost_map.setdefault(h, []).append(ln)
    if "->" in ln:
        vh = ln.split("->", 1)[0].strip().lower()
        if in_scope(vh):
            vhost_map.setdefault(vh, []).append(ln)
write_grouped(content_hosts_dir, "vhosts.txt", vhost_map)
write_grouped(content_hosts_dir, "api_endpoints.txt", group_url_file(api_p))
write_grouped(content_hosts_dir, "graphql_leads.txt", group_url_file(gql_p))

# 3. javascript/hosts/<host>/
write_grouped(js_hosts_dir, "js_endpoints.txt", js_map_by_src)

file_to_host = {}
for ln in read_lines(manifest_p):
    parts = ln.split("\t")
    if len(parts) >= 2:
        h = host_from_url(parts[1])
        if in_scope(h):
            file_to_host[parts[0]] = h
            file_to_host[os.path.basename(parts[0])] = h

secrets_by_host = {}
beautified_re = re.compile(r"/beautified/([^/]+)/")
for ln in read_lines(secrets_p):
    matched = set(hosts_in_line(ln))
    for fpath, h in file_to_host.items():
        if fpath and fpath in ln:
            matched.add(h)
    bm = beautified_re.search(ln)
    if bm:
        bh = bm.group(1).lower()
        if in_scope(bh):
            matched.add(bh)
    for h in matched:
        secrets_by_host.setdefault(h, []).append(ln)
write_grouped(js_hosts_dir, "secrets.txt", secrets_by_host)
PY
}

_kartoos_append_log "[04_crawling] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${urls_dir}"

_prepare_seeds
_run_katana
_run_historical_urls
_run_uro_dedup
_run_js_pipeline
_run_ffuf_vhosts
_run_x8_params
_run_kiterunner_api
_consolidate_surface_and_graphql
_partition_stage4_by_host

final_url_count=0
final_api_count=0
[[ -s "$all_urls_file" ]] && final_url_count="$(wc -l < "$all_urls_file" | tr -d '[:space:]')"
[[ -s "$api_endpoints_file" ]] && final_api_count="$(wc -l < "$api_endpoints_file" | tr -d '[:space:]')"

_kartoos_append_log "[04_crawling] Summary: urls=${final_url_count}, js=${js_dl_count} (ep=${js_ep_count}, secrets=${secrets_count}), vhosts=${vhost_hit_count}, x8=${x8_param_count}, api=${final_api_count}, gql=${gql_issue_count} (${tool_failures} error(s))"

if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
  kartoos_ui_module_done "04_crawling" "${final_url_count} urls, ${js_ep_count} js-ep, ${final_api_count} api"
fi
