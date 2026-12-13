#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

init_kartoos_stage "01_discovery" "Subdomain discovery" "$@" || exit $?

# Discovery merges passive sources and DNS-generated names into one canonical
# inventory, then adds DNS answers and HTTP liveness for downstream stages.

target="${KARTOOS_TARGET_ASCII:-$KARTOOS_TARGET}"
target_re="$(printf '%s' "$target" | sed 's/[.[\*^$()+?{}|]/\\&/g')"
sub_dir="$KARTOOS_STAGE_DIR"
sub_logs="${sub_dir}/logs"
mkdir -p "$sub_dir" "$sub_logs"

all_subs="${sub_dir}/all_subdomains.txt"
dns_alive_subs="${sub_dir}/alive_subdomains_dns.txt"
http_alive_subs="${sub_dir}/alive_subdomains_http.txt"
httpx_out="${sub_logs}/httpx_alive.txt"
dnsx_alive_jsonl="${sub_logs}/dnsx_alive.jsonl"

: > "$all_subs"
: > "$dns_alive_subs"
: > "$http_alive_subs"
: > "$httpx_out"

dnsx_ok=1

tool_failures=0
_last_merge_summary="0 found (0 new)"
KARTOOS_ACTIVE_PARALLEL_PIDS=()

# Mode calibration for stage 1 discovery timeouts and permutation limits.
# Normal profiles use useful aggregate request ceilings; quick mode saves time
# by scanning fewer candidates, while --low-bandwidth retains strict caps.
passive_tool_timeout=1200
passive_tool_stall_timeout=180
amass_timeout_mins=8
amass_stall_timeout=300
amass_dns_queries=100
crt_timeout=120
alterx_max_subs=0
alterx_max_perms=150000
alterx_timeout=1200
alterx_dnsx_timeout=2400
alterx_dnsx_rate=75
dns_bruteforce_timeout=1800
dns_bruteforce_rate=50
dnsx_alive_timeout=1200
dnsx_threads=100
dnsx_rate=100
dnsx_retry_count=2
dnsx_query_timeout=3s
dns_bruteforce_word_count=25000
httpx_alive_threads=50
httpx_alive_req_timeout=10
httpx_alive_retries=1
httpx_alive_timeout=1200
httpx_alive_rate=75

case "$KARTOOS_MODE" in
  quick)
    passive_tool_timeout=600
    amass_timeout_mins=3
    amass_stall_timeout=180
    amass_dns_queries=100
    alterx_timeout=600
    alterx_max_subs=0
    # Keep quick permutation DNS work inside a short, measurable budget.
    # This is generated work, not a bundled wordlist scan.
    alterx_max_perms=300
    alterx_dnsx_timeout=120
    alterx_dnsx_rate=100
    dns_bruteforce_timeout=600
    dns_bruteforce_rate=100
    dns_bruteforce_word_count=5000
    dnsx_alive_timeout=360
    dnsx_threads=100
    dnsx_rate=100
    dnsx_retry_count=1
    dnsx_query_timeout=2s
    httpx_alive_timeout=600
    httpx_alive_rate=75
    ;;
  standard)
    passive_tool_timeout=1200
    amass_timeout_mins=8
    amass_stall_timeout=300
    amass_dns_queries=100
    alterx_timeout=1200
    alterx_max_subs=0
    alterx_max_perms=50000
    alterx_dnsx_timeout=2400
    alterx_dnsx_rate=100
    dns_bruteforce_timeout=1200
    dns_bruteforce_rate=100
    dns_bruteforce_word_count=25000
    dnsx_alive_timeout=1200
    dnsx_threads=100
    dnsx_rate=100
    httpx_alive_timeout=1200
    httpx_alive_rate=75
    ;;
  deep)
    passive_tool_timeout=1800
    amass_timeout_mins=15
    amass_stall_timeout=480
    amass_dns_queries=100
    alterx_timeout=1800
    alterx_max_subs=0
    alterx_max_perms=100000
    alterx_dnsx_timeout=2700
    alterx_dnsx_rate=100
    dns_bruteforce_timeout=1800
    dns_bruteforce_rate=100
    dns_bruteforce_word_count=110000
    dnsx_alive_timeout=1800
    dnsx_threads=100
    dnsx_rate=100
    httpx_alive_timeout=1800
    httpx_alive_rate=75
    ;;
esac

if [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]]; then
  # Low-bandwidth mode bounds both request rates and elapsed work. Permutation
  # DNS checks are generated candidates, not bundled brute-force wordlists.
  amass_dns_queries=10
  dnsx_alive_timeout=900
  httpx_alive_timeout=600
  alterx_dnsx_rate=4
  dnsx_retry_count=1
  dnsx_query_timeout=2s
  httpx_alive_req_timeout=5
  httpx_alive_retries=0
  dns_bruteforce_timeout=3600
  dns_bruteforce_rate=3
  # The rate limit applies to the DNSx request stream. Five workers sustain
  # the conservative 4-host/s cap even when some resolvers time out.
  dnsx_threads=5
  dnsx_rate=4
  httpx_alive_threads=5
  httpx_alive_rate=5
  case "$KARTOOS_MODE" in
    quick)
      dns_bruteforce_word_count=1000
      alterx_max_subs=0
      alterx_max_perms=300
      alterx_dnsx_timeout=240
      ;;
    standard)
      dns_bruteforce_word_count=2500
      alterx_max_subs=0
      alterx_max_perms=750
      alterx_dnsx_timeout=540
      ;;
    deep)
      dns_bruteforce_word_count=5000
      alterx_max_subs=0
      alterx_max_perms=1500
      alterx_dnsx_timeout=960
      ;;
  esac
fi

stage_tmp="$(mktemp -d)"
# Join any parallel provider jobs before deleting their scratch files; this
# keeps partial results available when a user skips or aborts the stage.
_cleanup_01_discovery() {
  local pid
  _kartoos_restore_pause_tty
  if (( ${#KARTOOS_ACTIVE_PARALLEL_PIDS[@]} > 0 )); then
    if [[ ! -f "${KARTOOS_CTRL_DIR}/abort" ]]; then
      : > "${KARTOOS_CTRL_DIR}/skip-current" 2>/dev/null || true
    fi
    for pid in "${KARTOOS_ACTIVE_PARALLEL_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
    rm -f "${KARTOOS_CTRL_DIR}/skip-current" 2>/dev/null || true
    KARTOOS_ACTIVE_PARALLEL_PIDS=()
  fi
  _kartoos_prune_empty_files "$sub_dir"
  rm -rf -- "$stage_tmp"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap _cleanup_01_discovery EXIT

_normalize_subs() {
  # Canonicalize provider formats and accept only DNS labels beneath the target.
  tr '[:upper:]' '[:lower:]' \
    | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; s/^\*\.//; s/\.$//' \
    | grep -E "^([a-z0-9-]+\.)*${target_re}$" || true
}

_merge_subs_file() {
  # Normalize and deduplicate one source, then add only unseen names to the
  # shared inventory while preserving the source's found/new counts.
  local src_file="$1"
  local label="$2"
  local norm_file="${stage_tmp}/${label}.norm"
  _last_merge_summary="0 found (0 new)"
  if [[ ! -s "$src_file" ]]; then
    return 0
  fi

  _normalize_subs < "$src_file" | sort -u > "$norm_file"
  local total_count=0
  local added_count=0
  if [[ -s "$norm_file" ]]; then
    total_count="$(wc -l < "$norm_file" | tr -d '[:space:]')"
    added_count="$(anew -t "$all_subs" < "$norm_file" | wc -l | tr -d '[:space:]')"
  fi
  _last_merge_summary="${total_count} found (${added_count} new)"
}

_run_passive_subdomains() {
  # Run independent passive providers concurrently, merge their partial output,
  # and keep Amass graph parsing as a separate source-specific step.
  local sf_out="${sub_logs}/subfinder.txt"
  local af_raw="${stage_tmp}/assetfinder.raw"
  local af_out="${sub_logs}/assetfinder.txt"
  local ch_out="${sub_logs}/chaos.txt"
  local gh_out="${sub_logs}/github_subdomains.txt"
  local sf_rc=0 af_rc=0 ch_rc=0 gh_rc=0
  local sf_pid="" af_pid="" ch_pid="" gh_pid=""
  local -a passive_pids=()

  KARTOOS_ACTIVE_PARALLEL_PIDS=()
  KARTOOS_PARALLEL_GROUP=1
  KARTOOS_CENTRAL_PAUSE=1
  export KARTOOS_PARALLEL_GROUP KARTOOS_CENTRAL_PAUSE
  kartoos_ui_parallel_reset
  rm -f "${KARTOOS_CTRL_DIR}/skip-current" "${KARTOOS_CTRL_DIR}/pause" 2>/dev/null || true
  kartoos_ui_tool_start "subfinder"
  kartoos_ui_tool_start "assetfinder"
  KARTOOS_ACTIVE_TOOL=subfinder KARTOOS_TOOL_TIMEOUT="$passive_tool_timeout" \
  KARTOOS_PROGRESS_FILES="$sf_out" KARTOOS_STALL_TIMEOUT="$passive_tool_stall_timeout" \
    kartoos_run_tool subfinder -d "$target" -all -silent -o "$sf_out" >/dev/null 2>&1 &
  sf_pid=$!
  passive_pids+=("$sf_pid")
  KARTOOS_ACTIVE_PARALLEL_PIDS+=("$sf_pid")
  KARTOOS_ACTIVE_TOOL=assetfinder KARTOOS_TOOL_TIMEOUT="$passive_tool_timeout" \
  KARTOOS_PROGRESS_FILES="$af_raw" KARTOOS_STALL_TIMEOUT="$passive_tool_stall_timeout" \
    kartoos_run_tool assetfinder --subs-only "$target" > "$af_raw" 2>/dev/null &
  af_pid=$!
  passive_pids+=("$af_pid")
  KARTOOS_ACTIVE_PARALLEL_PIDS+=("$af_pid")

  if kartoos_tool_has_key chaos; then
    kartoos_ui_tool_start "chaos"
    KARTOOS_ACTIVE_TOOL=chaos KARTOOS_TOOL_TIMEOUT="$passive_tool_timeout" \
    KARTOOS_PROGRESS_FILES="$ch_out" KARTOOS_STALL_TIMEOUT="$passive_tool_stall_timeout" \
      kartoos_run_tool chaos -d "$target" -silent -o "$ch_out" >/dev/null 2>&1 &
    ch_pid=$!
    passive_pids+=("$ch_pid")
    KARTOOS_ACTIVE_PARALLEL_PIDS+=("$ch_pid")
  fi
  if kartoos_tool_has_key github-subdomains; then
    kartoos_ui_tool_start "github-subdomains"
    KARTOOS_ACTIVE_TOOL=github-subdomains KARTOOS_TOOL_TIMEOUT="$passive_tool_timeout" \
    KARTOOS_PROGRESS_FILES="$gh_out" KARTOOS_STALL_TIMEOUT="$passive_tool_stall_timeout" \
      kartoos_run_tool github-subdomains -d "$target" -k -o "$gh_out" >/dev/null 2>&1 &
    gh_pid=$!
    passive_pids+=("$gh_pid")
    KARTOOS_ACTIVE_PARALLEL_PIDS+=("$gh_pid")
  fi
  kartoos_wait_parallel_jobs "${passive_pids[@]}"
  [[ -n "$sf_pid" ]] && { wait "$sf_pid" || sf_rc=$?; }
  [[ -n "$af_pid" ]] && { wait "$af_pid" || af_rc=$?; }
  [[ -n "$ch_pid" ]] && { wait "$ch_pid" || ch_rc=$?; }
  [[ -n "$gh_pid" ]] && { wait "$gh_pid" || gh_rc=$?; }
  KARTOOS_ACTIVE_PARALLEL_PIDS=()
  KARTOOS_PARALLEL_GROUP=0
  export KARTOOS_PARALLEL_GROUP

  if kartoos_tool_was_interrupted "$sf_rc"; then
    kartoos_ui_tool_skip "subfinder" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$sf_rc"; then
    _merge_subs_file "$sf_out" "subfinder"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_timeout "subfinder" "partial: $_last_merge_summary"
  elif [[ "$sf_rc" -eq 0 ]]; then
    _merge_subs_file "$sf_out" "subfinder"
    kartoos_ui_tool_done "subfinder" "$_last_merge_summary"
  else
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "subfinder"
  fi

  if kartoos_tool_was_interrupted "$af_rc"; then
    : > "$af_out"
    kartoos_ui_tool_skip "assetfinder" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$af_rc"; then
    if [[ -s "$af_raw" ]]; then
      _normalize_subs < "$af_raw" | sort -u > "$af_out"
    else
      : > "$af_out"
    fi
    _merge_subs_file "$af_out" "assetfinder"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_timeout "assetfinder" "partial: $_last_merge_summary"
  elif [[ "$af_rc" -eq 0 ]]; then
    if [[ -s "$af_raw" ]]; then
      _normalize_subs < "$af_raw" | sort -u > "$af_out"
    else
      : > "$af_out"
    fi
    _merge_subs_file "$af_out" "assetfinder"
    kartoos_ui_tool_done "assetfinder" "$_last_merge_summary"
  else
    : > "$af_out"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "assetfinder"
  fi

  if kartoos_tool_has_key chaos; then
    if kartoos_tool_was_interrupted "$ch_rc"; then
      kartoos_ui_tool_skip "chaos" "Ctrl+C"
    elif kartoos_tool_was_timed_out "$ch_rc"; then
      _merge_subs_file "$ch_out" "chaos"
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "chaos" "partial: $_last_merge_summary"
    elif [[ "$ch_rc" -eq 0 ]]; then
      _merge_subs_file "$ch_out" "chaos"
      kartoos_ui_tool_done "chaos" "$_last_merge_summary"
    else
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_fail "chaos"
    fi
  else
    kartoos_ui_tool_skip "chaos" "API key not configured"
  fi

  if kartoos_tool_has_key github-subdomains; then
    if kartoos_tool_was_interrupted "$gh_rc"; then
      kartoos_ui_tool_skip "github-subdomains" "Ctrl+C"
    elif kartoos_tool_was_timed_out "$gh_rc"; then
      _merge_subs_file "$gh_out" "github-subdomains"
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "github-subdomains" "partial: $_last_merge_summary"
    elif [[ "$gh_rc" -eq 0 ]]; then
      _merge_subs_file "$gh_out" "github-subdomains"
      kartoos_ui_tool_done "github-subdomains" "$_last_merge_summary"
    else
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_fail "github-subdomains"
    fi
  else
    kartoos_ui_tool_skip "github-subdomains" "GitHub token not configured"
  fi

  local crt_json crt_http_status
  local crt_query_names="${stage_tmp}/crtsh_query_names.txt"
  local crt_out="${sub_logs}/crtsh.txt"
  local crt_diag="${stage_tmp}/crtsh_error.log"
  local crt_rc=0 crt_query_failed=0 crt_wildcard_found=0
  local crt_query_index=0 crt_query
  local crt_try_fallback=0
  local crt_diag_ref="no diagnostic details captured"
  kartoos_ui_tool_start "crt.sh"
  : > "$crt_out"
  : > "$crt_query_names"
  for crt_query in "$target" "%.${target}"; do
    crt_query_index=$((crt_query_index + 1))
    crt_json="${stage_tmp}/crtsh_${crt_query_index}.json"
    crt_http_status="${stage_tmp}/crtsh_http_status_${crt_query_index}.txt"
    local crt_query_rc=0 crt_query_http="unknown"
    : > "$crt_json"
    : > "$crt_http_status"
    _kartoos_run_controlled curl -fsSL --connect-timeout 15 --max-time "$crt_timeout" \
      --retry 3 --retry-delay 3 --retry-max-time 45 --retry-all-errors --retry-connrefused \
      --get --data-urlencode "q=${crt_query}" --data-urlencode "output=json" \
      -H "Accept: application/json" \
      "https://crt.sh/" -o "$crt_json" -w '%{http_code}\n' >"$crt_http_status" 2>>"$crt_diag" || crt_query_rc=$?
    if [[ -s "$crt_http_status" ]]; then
      crt_query_http="$(tail -n 1 "$crt_http_status" 2>/dev/null || true)"
      [[ -n "$crt_query_http" ]] || crt_query_http="unknown"
    fi
    crt_rc="$crt_query_rc"

    if kartoos_tool_was_interrupted "$crt_query_rc"; then
      break
    elif jq -e 'type == "array"' "$crt_json" >/dev/null 2>>"$crt_diag"; then
      local crt_one_query_names="${stage_tmp}/crtsh_names_${crt_query_index}.txt"
      jq -r '.[]? | .name_value? // empty' "$crt_json" 2>>"$crt_diag" \
        | tr '[:space:]' '\n' \
        | _normalize_subs \
        | sort -u > "$crt_one_query_names" || true
      if [[ -s "$crt_one_query_names" ]]; then
        cat "$crt_one_query_names" >> "$crt_query_names"
        [[ "$crt_query" == "%.${target}" ]] && crt_wildcard_found=1
      elif [[ "$crt_query" == "%.${target}" ]]; then
        kartoos_log "crt.sh" "wildcard query returned valid JSON with no matching subdomains for ${target}"
      fi
      if [[ "$crt_query_rc" -ne 0 ]]; then
        crt_query_failed=1
        kartoos_log "crt.sh" "query ${crt_query} returned HTTP ${crt_query_http} with curl exit ${crt_query_rc}; retained any parsed names"
      fi
    else
      crt_query_failed=1
      kartoos_log "crt.sh" "query ${crt_query} failed (HTTP ${crt_query_http}, curl exit ${crt_query_rc}); trying fallback"
    fi
  done
  local crt_merged="${stage_tmp}/crtsh_merged.txt"
  sort -u "$crt_query_names" > "$crt_merged"
  mv -f "$crt_merged" "$crt_out"

  if kartoos_tool_was_interrupted "$crt_rc"; then
    _merge_subs_file "$crt_out" "crt.sh"
    kartoos_ui_tool_skip "crt.sh" "Ctrl+C"
  elif [[ "$crt_wildcard_found" -eq 0 || "$crt_query_failed" -eq 1 ]]; then
    if [[ "$crt_wildcard_found" -eq 0 ]]; then
      kartoos_log "crt.sh" "no subdomain names returned for %.${target}; trying Cert Spotter fallback"
    fi
    crt_try_fallback=1
  elif [[ -s "$crt_out" ]]; then
    _merge_subs_file "$crt_out" "crt.sh"
    kartoos_ui_tool_done "crt.sh" "apex and wildcard: $_last_merge_summary"
  else
    crt_try_fallback=1
  fi

  if [[ "$crt_try_fallback" -eq 1 ]]; then
    local cs_json="${stage_tmp}/certspotter.json"
    local cs_rows="${stage_tmp}/certspotter_rows.jsonl"
    local cs_out="${sub_logs}/certspotter_fallback.txt"
    local cs_rc=0
    local cs_json_ok=0 cs_page_count=0 cs_page_limit=1 cs_after=""
    local -a cs_auth_args=()
    if [[ -n "${CERTSPOTTER_API_KEY:-}" ]]; then
      local cs_auth_config="${stage_tmp}/certspotter-curl.conf"
      if (umask 077; printf 'header = "Authorization: Bearer %s"\n' "$CERTSPOTTER_API_KEY" > "$cs_auth_config"); then
        cs_auth_args=(--config "$cs_auth_config")
        cs_page_limit=20
      else
        cs_rc=1
      fi
    fi
    : > "$cs_out"
    : > "$cs_rows"
    while (( cs_page_count < cs_page_limit )) && [[ "$cs_rc" -eq 0 ]]; do
      local cs_page_timeout=60
      local -a cs_args=(
        timeout -k 3 "$cs_page_timeout" curl -fsSL --connect-timeout 15
        --max-time "$cs_page_timeout" --retry 2 --retry-delay 2 --get
      )
      cs_args+=("${cs_auth_args[@]}")
      cs_args+=(--data-urlencode "domain=${target}" --data-urlencode "include_subdomains=true" \
        --data-urlencode "match_wildcards=true" --data-urlencode "expand=dns_names")
      [[ -n "$cs_after" ]] && cs_args+=(--data-urlencode "after=${cs_after}")
      cs_args+=("https://api.certspotter.com/v1/issuances" -o "$cs_json")
      local cs_page_rc=0
      : > "$cs_json"
      _kartoos_run_controlled "${cs_args[@]}" 2>>"$crt_diag" || cs_page_rc=$?
      if [[ "$cs_page_rc" -ne 0 ]]; then
        cs_rc="$cs_page_rc"
        break
      fi
      if ! jq -e 'type == "array"' "$cs_json" >/dev/null 2>>"$crt_diag"; then
        cs_rc=65
        break
      fi
      cs_json_ok=1
      local cs_record_count=0
      cs_record_count="$(jq 'length' "$cs_json" 2>>"$crt_diag" || echo 0)"
      (( cs_record_count > 0 )) || break
      jq -c '.[]?' "$cs_json" >> "$cs_rows" 2>>"$crt_diag" || true
      cs_after="$(jq -r '.[-1].id // empty' "$cs_json" 2>>"$crt_diag" || true)"
      cs_page_count=$((cs_page_count + 1))
      [[ -n "${CERTSPOTTER_API_KEY:-}" && -n "$cs_after" ]] || break
    done

    if [[ -s "$crt_diag" ]]; then
      crt_diag_ref="details: ${sub_logs}/crtsh_error.log"
    fi

    if kartoos_tool_was_interrupted "$cs_rc"; then
      _merge_subs_file "$crt_out" "crt.sh"
      kartoos_ui_tool_skip "crt.sh" "Ctrl+C"
    elif [[ "$cs_json_ok" -eq 1 ]]; then
      jq -r '.dns_names[]? // empty' "$cs_rows" 2>>"$crt_diag" \
        | _normalize_subs \
        | sort -u > "$cs_out" || true
      if [[ -s "$crt_diag" ]]; then
        crt_diag_ref="details: ${sub_logs}/crtsh_error.log"
      fi
      cat "$cs_out" "$crt_out" | sort -u > "$crt_merged"
      mv -f "$crt_merged" "$crt_out"
      _merge_subs_file "$crt_out" "certspotter-fallback"
      if [[ "$cs_rc" -ne 0 ]]; then
        kartoos_log "crt.sh" "Cert Spotter pagination stopped at page ${cs_page_count} (exit ${cs_rc}); kept partial results"
        tool_failures=$((tool_failures + 1))
        if kartoos_tool_was_timed_out "$cs_rc" || [[ "$cs_rc" -eq 28 ]]; then
          kartoos_ui_tool_timeout "crt.sh" "partial fallback: $_last_merge_summary"
        else
          kartoos_ui_tool_fail "crt.sh"
        fi
      elif [[ -n "${CERTSPOTTER_API_KEY:-}" && "$cs_page_count" -ge "$cs_page_limit" ]]; then
        kartoos_log "crt.sh" "Cert Spotter page cap reached (${cs_page_limit}); returned ${_last_merge_summary}"
        kartoos_ui_tool_done "crt.sh" "fallback capped: $_last_merge_summary"
      else
        kartoos_log "crt.sh" "Cert Spotter fallback returned ${_last_merge_summary} across ${cs_page_count} page(s)"
        kartoos_ui_tool_done "crt.sh" "fallback: $_last_merge_summary"
      fi
    elif [[ "$crt_rc" -eq 28 || "$cs_rc" -eq 28 ]] || kartoos_tool_was_timed_out "$crt_rc" || kartoos_tool_was_timed_out "$cs_rc"; then
      _merge_subs_file "$crt_out" "crt.sh"
      tool_failures=$((tool_failures + 1))
      kartoos_log "crt.sh" "crt.sh and Cert Spotter fallback timed out; ${crt_diag_ref}"
      kartoos_ui_tool_timeout "crt.sh" "both CT sources timed out"
    else
      _merge_subs_file "$crt_out" "crt.sh"
      tool_failures=$((tool_failures + 1))
      kartoos_log "crt.sh" "crt.sh exit ${crt_rc}; Cert Spotter fallback exit ${cs_rc}; ${crt_diag_ref}"
      kartoos_ui_tool_fail "crt.sh"
    fi
  fi

  if [[ -s "$crt_diag" ]]; then
    cp -f "$crt_diag" "${sub_logs}/crtsh_error.log"
  fi

  local amass_dir="${stage_tmp}/amass_db"
  local amass_raw="${sub_logs}/amass_raw.txt"
  local amass_out="${sub_logs}/amass.txt"
  local amass_dns_records="${sub_logs}/amass_dns_records.txt"
  local amass_console="${sub_logs}/amass_console.log"
  local amass_diagnostics="${sub_logs}/amass_diagnostics.log"
  local amass_stall_marker="${stage_tmp}/amass_stalled.seconds"
  local am_rc=0
  mkdir -p "$amass_dir"
  : > "$amass_raw"
  : > "$amass_console"
  : > "$amass_diagnostics"
  rm -f "$amass_stall_marker"
  kartoos_ui_tool_start "amass"
  KARTOOS_TOOL_TIMEOUT=0 \
  KARTOOS_PROGRESS_FILES="${amass_dir}/amass.log|${amass_dir}/amass.sqlite|${amass_diagnostics}|${amass_raw}|${amass_console}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$amass_diagnostics" \
  KARTOOS_STALL_TIMEOUT="$amass_stall_timeout" KARTOOS_STALL_MARKER="$amass_stall_marker" \
    kartoos_run_tool amass enum -d "$target" \
    -trf "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" \
    -rf "${KARTOOS_WORDLISTS}/resolvers.txt" \
    -passive -dns-qps "$amass_dns_queries" \
    -log "$amass_diagnostics" -nocolor -dir "$amass_dir" \
    -o "$amass_raw" >"$amass_console" 2>&1 || am_rc=$?
  if [[ -s "$amass_diagnostics" ]]; then
    cp -f "$amass_diagnostics" "${sub_logs}/amass_errors.log"
  fi
  if [[ -s "$amass_raw" ]]; then
    {
      cat "$amass_raw"
      grep -oE '[[:alnum:]_-]+(\.[[:alnum:]_-]+)+ \(FQDN\)' "$amass_raw" \
        | sed -E 's/ \(FQDN\)$//' || true
    } | _normalize_subs | sort -u > "$amass_out"
    # Amass v4 emits a graph: the existing subdomain list extracts FQDN nodes,
    # while these typed edges carry passive DNS evidence (A/AAAA/CNAME/MX, etc.).
    python3 - "$amass_raw" "$amass_dns_records" <<'PY'
import re, sys

source, output = sys.argv[1:3]
record_types = {
    "a_record", "aaaa_record", "cname_record", "ns_record", "mx_record",
    "txt_record", "srv_record", "ptr_record", "soa_record", "caa_record",
}
rows = set()
edge_re = re.compile(r"\s-->\s+([a-z0-9_]+)\s+-->\s", re.IGNORECASE)
with open(source, "r", encoding="utf-8", errors="ignore") as src:
    for line in src:
        match = edge_re.search(line)
        if match and match.group(1).lower() in record_types:
            rows.add(" ".join(line.split()))
with open(output, "w", encoding="utf-8") as dst:
    for row in sorted(rows):
        dst.write(row + "\n")
PY
  else
    : > "$amass_out"
    : > "$amass_dns_records"
  fi
  _merge_subs_file "$amass_out" "amass"
  if kartoos_tool_was_interrupted "$am_rc"; then
    kartoos_ui_tool_skip "amass" "Ctrl+C"
  elif [[ "$am_rc" -eq 0 ]]; then
    kartoos_ui_tool_done "amass" "$_last_merge_summary"
  elif kartoos_tool_was_timed_out "$am_rc"; then
    tool_failures=$((tool_failures + 1))
    if [[ -s "$amass_stall_marker" ]]; then
      local amass_idle_seconds
      amass_idle_seconds="$(cat "$amass_stall_marker" 2>/dev/null || printf '0')"
      kartoos_ui_tool_timeout "amass" "stalled after ${amass_idle_seconds}s without file progress; partial: $_last_merge_summary"
    else
      kartoos_ui_tool_timeout "amass" "partial: $_last_merge_summary"
    fi
  else
    tool_failures=$((tool_failures + 1))
    kartoos_log "amass" "exit code ${am_rc}; parsed results: ${_last_merge_summary}; see ${amass_console}"
    kartoos_ui_tool_fail "amass"
  fi
}

_run_wordlist_bruteforce() {
  # Trim the bundled list to the selected profile size before sending DNS
  # queries; this bounds request volume without reducing target scope.
  local wordlist_source="${KARTOOS_WORDLISTS}/subdomain discovery.txt"
  local wordlist="${stage_tmp}/dns_bruteforce_wordlist.txt"
  local dnsx_out="${sub_logs}/dnsx_bruteforce.txt"
  local dnsx_progress="${stage_tmp}/dnsx_bruteforce_progress.log"

  if [[ ! -s "$wordlist_source" ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx-bruteforce"
    return 0
  fi

  head -n "$dns_bruteforce_word_count" "$wordlist_source" \
    | tr -d '\r' | sed '/^[[:space:]]*$/d; /^[[:space:]]*#/d' > "$wordlist"
  if [[ ! -s "$wordlist" ]]; then
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx-bruteforce" "wordlist is empty"
    return 0
  fi

  local dnsx_rc=0
  kartoos_ui_tool_start "dnsx-bruteforce"
  : > "$dnsx_out"
  : > "$dnsx_progress"
  KARTOOS_TOOL_TIMEOUT="$dns_bruteforce_timeout" KARTOOS_PROGRESS_FILES="${dnsx_out}|${dnsx_progress}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$dnsx_progress" KARTOOS_STALL_TIMEOUT=120 \
    kartoos_run_tool dnsx -d "$target" -w "$wordlist" \
    -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -auto-wildcard -silent -stats -si 10 -nc -duc \
    -t "$dnsx_threads" -rl "$dns_bruteforce_rate" -retry "$dnsx_retry_count" -timeout "$dnsx_query_timeout" \
    -o "$dnsx_out" >/dev/null 2>"$dnsx_progress" || dnsx_rc=$?
  if [[ -s "$dnsx_progress" ]]; then
    cp -f "$dnsx_progress" "${sub_logs}/dnsx_bruteforce_progress.log"
  fi
  if kartoos_tool_was_interrupted "$dnsx_rc"; then
    kartoos_ui_tool_skip "dnsx-bruteforce" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$dnsx_rc"; then
    _merge_subs_file "$dnsx_out" "dnsx-bruteforce"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_timeout "dnsx-bruteforce" "partial: $_last_merge_summary"
  elif [[ "$dnsx_rc" -eq 0 ]]; then
    _merge_subs_file "$dnsx_out" "dnsx-bruteforce"
    kartoos_ui_tool_done "dnsx-bruteforce" "$_last_merge_summary"
  else
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx-bruteforce"
  fi
}

_run_alterx_permutations() {
  # Generate permutations for every discovered name, sample candidates across
  # AlterX's full output, then resolve the retained set.
  local alt_out="${sub_logs}/alterx.txt"
  if [[ ! -s "$all_subs" ]]; then
    kartoos_ui_tool_skip "alterx+dnsx"
    return 0
  fi

  local alt_seed="${stage_tmp}/alterx_seed.txt"
  if (( alterx_max_subs > 0 )); then
    head -n "$alterx_max_subs" "$all_subs" > "$alt_seed"
  else
    cp -f "$all_subs" "$alt_seed"
  fi

  local alt_cand="${stage_tmp}/alterx.cands"
  local alt_raw="${stage_tmp}/alterx.raw"
  local alt_dnsx_progress="${stage_tmp}/alterx_dnsx_progress.log"
  local ax_timed_out=0
  local ax_rc=0
  kartoos_ui_tool_start "alterx+dnsx"
  : > "$alt_cand"
  _kartoos_run_controlled timeout -k 3 "$alterx_timeout" alterx -l "$alt_seed" -en -silent </dev/null > "$alt_cand" 2>/dev/null || ax_rc=$?
  if kartoos_tool_was_interrupted "$ax_rc"; then
    : > "$alt_out"
    kartoos_ui_tool_skip "alterx+dnsx" "Ctrl+C"
    return 0
  elif kartoos_tool_was_timed_out "$ax_rc"; then
    ax_timed_out=1
    if [[ ! -s "$alt_cand" ]]; then
      : > "$alt_out"
      tool_failures=$((tool_failures + 1))
      kartoos_ui_tool_timeout "alterx+dnsx" "no candidates generated"
      return 0
    fi
  elif [[ "$ax_rc" -ne 0 && ! -s "$alt_cand" ]]; then
    : > "$alt_out"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "alterx+dnsx"
    return 0
  fi

  if [[ ! -s "$alt_cand" ]]; then
    : > "$alt_out"
    kartoos_ui_tool_done "alterx+dnsx" "0 found (0 new)"
    return 0
  fi

  if (( alterx_max_perms > 0 )); then
    local alt_sliced="${stage_tmp}/alterx_sliced.cands"
    local alt_candidate_count
    alt_candidate_count="$(wc -l < "$alt_cand" | tr -d '[:space:]')"
    python3 - "$alt_cand" "$alt_sliced" "$alterx_max_perms" "$alt_candidate_count" <<'PY'
import sys

source, output, limit_s, count_s = sys.argv[1:5]
limit = int(limit_s)
count = int(count_s)
if count <= limit:
    with open(source, "r", encoding="utf-8", errors="ignore") as src, open(output, "w", encoding="utf-8") as dst:
        for line in src:
            dst.write(line)
else:
    spacing = (count - 1) / (limit - 1) if limit > 1 else 0
    wanted = 0
    next_index = 0 if limit > 1 else count // 2
    with open(source, "r", encoding="utf-8", errors="ignore") as src, open(output, "w", encoding="utf-8") as dst:
        for index, line in enumerate(src):
            if index == next_index:
                dst.write(line)
                wanted += 1
                if wanted >= limit:
                    break
                next_index = int(wanted * spacing + 0.5) if limit > 1 else count
PY
    mv -f "$alt_sliced" "$alt_cand"
  fi

  local dx_rc=0
  : > "$alt_dnsx_progress"
  KARTOOS_TOOL_TIMEOUT="$alterx_dnsx_timeout" KARTOOS_PROGRESS_DETAIL_FILE="$alt_dnsx_progress" \
  _kartoos_run_controlled timeout -k 3 "$alterx_dnsx_timeout" dnsx -l "$alt_cand" -silent -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" \
    -auto-wildcard -stats -nc -t "$dnsx_threads" -rl "$alterx_dnsx_rate" -retry "$dnsx_retry_count" -timeout "$dnsx_query_timeout" \
    -o "$alt_raw" </dev/null >/dev/null 2>"$alt_dnsx_progress" || dx_rc=$?
  if [[ -s "$alt_dnsx_progress" ]]; then
    cp -f "$alt_dnsx_progress" "${sub_logs}/alterx_dnsx_progress.log"
  fi
  if kartoos_tool_was_interrupted "$dx_rc"; then
    : > "$alt_out"
    kartoos_ui_tool_skip "alterx+dnsx" "Ctrl+C"
  elif [[ "$dx_rc" -eq 0 ]] || kartoos_tool_was_timed_out "$dx_rc"; then
    if [[ -s "$alt_raw" ]]; then
      _normalize_subs < "$alt_raw" | sort -u > "$alt_out"
    else
      : > "$alt_out"
    fi
    _merge_subs_file "$alt_out" "alterx"
    if kartoos_tool_was_timed_out "$dx_rc" || [[ "$ax_timed_out" -eq 1 ]]; then
      local dx_attempt_count=0
      dx_attempt_count="$(sed -nE 's/.*Requests:[[:space:]]*([0-9]+)\/.*/\1/p' "$alt_dnsx_progress" | tail -n 1 | tr -d '[:space:]')"
      [[ "$dx_attempt_count" =~ ^[0-9]+$ ]] || dx_attempt_count=0
      if (( dx_attempt_count == 0 )) && [[ ! -s "$alt_out" ]]; then
        tool_failures=$((tool_failures + 1))
      else
        kartoos_log "alterx+dnsx" "quick permutation budget reached after ${dx_attempt_count} DNS requests; keeping partial discoveries"
      fi
      kartoos_ui_tool_timeout "alterx+dnsx" "partial: $_last_merge_summary; ${dx_attempt_count} requests"
    else
      kartoos_ui_tool_done "alterx+dnsx" "$_last_merge_summary"
    fi
  else
    : > "$alt_out"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "alterx+dnsx"
  fi
}

_run_dns_alive_check() {
  # Resolve the accumulated inventory and store structured answers for later
  # IP mapping; JSONL and stats output also signal ongoing activity.
  : > "$dns_alive_subs"
  dnsx_ok=1

  if [[ ! -s "$all_subs" ]]; then
    kartoos_ui_tool_skip "dnsx"
    return 0
  fi

  local dns_raw="${sub_logs}/dnsx_alive.txt"
  local dnsx_progress="${stage_tmp}/dnsx_alive_progress.log"
  : > "$dnsx_alive_jsonl"
  : > "$dnsx_progress"
  local dx_rc=0
  local dnsx_target_count dnsx_estimated_timeout dnsx_run_timeout="$dnsx_alive_timeout"
  dnsx_target_count="$(wc -l < "$all_subs" | tr -d '[:space:]')"
  dnsx_estimated_timeout=$(( ((dnsx_target_count + dnsx_rate - 1) / dnsx_rate) * 2 + 60 ))
  (( dnsx_run_timeout < dnsx_estimated_timeout )) && dnsx_run_timeout="$dnsx_estimated_timeout"
  kartoos_ui_tool_start "dnsx"
  # These are already passively discovered names. Wildcard probing is useful
  # for generated/brute-force candidates, but adds many DNS requests here.
  KARTOOS_TOOL_TIMEOUT="$dnsx_run_timeout" KARTOOS_PROGRESS_FILES="${dnsx_alive_jsonl}|${dnsx_progress}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$dnsx_progress" KARTOOS_STALL_TIMEOUT=60 \
    kartoos_run_tool dnsx -l "$all_subs" -a -aaaa -cdn -asn -resp -j \
    -r "${KARTOOS_WORDLISTS}/resolvers-trusted.txt" -silent -stats -si 10 -nc -duc -t "$dnsx_threads" -rl "$dnsx_rate" \
    -retry "$dnsx_retry_count" -timeout "$dnsx_query_timeout" -o "$dnsx_alive_jsonl" >/dev/null 2>"$dnsx_progress" || dx_rc=$?
  if [[ -s "$dnsx_progress" ]]; then
    cp -f "$dnsx_progress" "${sub_logs}/dnsx_alive_progress.log"
  fi
  if [[ -s "$dnsx_alive_jsonl" ]]; then
    jq -r '.host // empty' "$dnsx_alive_jsonl" 2>/dev/null | _normalize_subs | sort -u > "$dns_raw" || true
  else
    : > "$dns_raw"
  fi
  if kartoos_tool_was_interrupted "$dx_rc"; then
    : > "$dns_alive_subs"
    dnsx_ok=0
    kartoos_ui_tool_skip "dnsx" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$dx_rc"; then
    if [[ -s "$dns_raw" ]]; then
      _normalize_subs < "$dns_raw" | sort -u > "$dns_alive_subs"
    else
      : > "$dns_alive_subs"
    fi
    dnsx_ok=0
    local dns_found=0
    if [[ -s "$dns_alive_subs" ]]; then
      dns_found="$(wc -l < "$dns_alive_subs" | tr -d '[:space:]')"
    fi
    local dnsx_made_progress=0
    if [[ -s "$dnsx_alive_jsonl" ]] || grep -aEq 'Requests:[[:space:]]*[1-9][0-9]*/' "$dnsx_progress" 2>/dev/null; then
      dnsx_made_progress=1
    fi
    if (( dns_found == 0 && dnsx_made_progress == 0 )); then
      tool_failures=$((tool_failures + 1))
    fi
    kartoos_ui_tool_timeout "dnsx" "partial: ${dns_found} alive"
  elif [[ "$dx_rc" -eq 0 ]]; then
    if [[ -s "$dns_raw" ]]; then
      _normalize_subs < "$dns_raw" | sort -u > "$dns_alive_subs"
    else
      : > "$dns_alive_subs"
    fi
    local dns_found=0
    if [[ -s "$dns_alive_subs" ]]; then
      dns_found="$(wc -l < "$dns_alive_subs" | tr -d '[:space:]')"
    fi
    kartoos_ui_tool_done "dnsx" "${dns_found} alive"
  else
    : > "$dns_alive_subs"
    dnsx_ok=0
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "dnsx"
  fi
}

_run_http_alive_check() {
  # Probe DNS-confirmed names under an aggregate rate limit and preserve
  # structured HTTP results for downstream crawling and reporting.
  : > "$httpx_out"
  : > "$http_alive_subs"

  local http_input=""
  if [[ "$dnsx_ok" -eq 0 && -s "$all_subs" ]]; then
    http_input="$all_subs"
  elif [[ -s "$dns_alive_subs" ]]; then
    http_input="$dns_alive_subs"
  else
    kartoos_ui_tool_skip "httpx"
    return 0
  fi

  local hx_rc=0
  kartoos_ui_tool_start "httpx"
  local httpx_progress="${stage_tmp}/httpx_alive_progress.log"
  local http_target_count http_estimated_timeout http_run_timeout="$httpx_alive_timeout"
  http_target_count="$(wc -l < "$http_input" | tr -d '[:space:]')"
  http_estimated_timeout=$(( ((http_target_count + httpx_alive_rate - 1) / httpx_alive_rate) * 2 + 60 ))
  (( http_run_timeout < http_estimated_timeout )) && http_run_timeout="$http_estimated_timeout"
  : > "$httpx_progress"
  KARTOOS_TOOL_TIMEOUT="$http_run_timeout" KARTOOS_PROGRESS_FILES="${httpx_out}|${httpx_progress}" \
  KARTOOS_PROGRESS_DETAIL_FILE="$httpx_progress" \
  KARTOOS_STALL_TIMEOUT=60 kartoos_run_tool httpx -l "$http_input" -silent -stats -si 10 -nc -duc -no-stdin \
    -t "$httpx_alive_threads" -rl "$httpx_alive_rate" -timeout "$httpx_alive_req_timeout" \
    -retries "$httpx_alive_retries" -o "$httpx_out" >/dev/null 2>"$httpx_progress" || hx_rc=$?
  if [[ -s "$httpx_progress" ]]; then
    cp -f "$httpx_progress" "${sub_logs}/httpx_alive_progress.log"
  fi
  if kartoos_tool_was_interrupted "$hx_rc"; then
    : > "$httpx_out"
    : > "$http_alive_subs"
    kartoos_ui_tool_skip "httpx" "Ctrl+C"
  elif kartoos_tool_was_timed_out "$hx_rc"; then
    if [[ -s "$httpx_out" ]]; then
      tr '[:upper:]' '[:lower:]' < "$httpx_out" \
        | sed -E 's#^https?://##; s#[/?#].*$##; s#^[^@]+@##; s#:[0-9]+$##' \
        | _normalize_subs \
        | sort -u > "$http_alive_subs"
    else
      : > "$http_alive_subs"
    fi
    local http_found=0
    if [[ -s "$http_alive_subs" ]]; then
      http_found="$(wc -l < "$http_alive_subs" | tr -d '[:space:]')"
    fi
    local httpx_made_progress=0
    if [[ -s "$httpx_out" ]] || grep -aEq 'Requests:[[:space:]]*[1-9][0-9]*|Hosts:[[:space:]]*[1-9][0-9]*/' "$httpx_progress" 2>/dev/null; then
      httpx_made_progress=1
    fi
    if (( http_found == 0 && httpx_made_progress == 0 )); then
      tool_failures=$((tool_failures + 1))
    fi
    kartoos_ui_tool_timeout "httpx" "partial: ${http_found} alive"
  elif [[ "$hx_rc" -eq 0 ]]; then
    if [[ -s "$httpx_out" ]]; then
      tr '[:upper:]' '[:lower:]' < "$httpx_out" \
        | sed -E 's#^https?://##; s#[/?#].*$##; s#^[^@]+@##; s#:[0-9]+$##' \
        | _normalize_subs \
        | sort -u > "$http_alive_subs"
    else
      : > "$http_alive_subs"
    fi
    local http_found=0
    if [[ -s "$http_alive_subs" ]]; then
      http_found="$(wc -l < "$http_alive_subs" | tr -d '[:space:]')"
    fi
    kartoos_ui_tool_done "httpx" "${http_found} alive"
  else
    : > "$httpx_out"
    : > "$http_alive_subs"
    tool_failures=$((tool_failures + 1))
    kartoos_ui_tool_fail "httpx"
  fi
}

_kartoos_append_log "[01_discovery] Profile [${KARTOOS_MODE}] for ${KARTOOS_TARGET} -> ${sub_dir}"
case "$KARTOOS_MODE" in
  quick|standard)
    _run_passive_subdomains
    _run_wordlist_bruteforce
    _run_alterx_permutations
    ;;
  deep)
    _run_passive_subdomains
    _run_wordlist_bruteforce
    _run_alterx_permutations
    ;;
esac

if [[ -s "$all_subs" ]]; then
  sort -u -o "$all_subs" "$all_subs"
fi

_run_dns_alive_check

_run_http_alive_check

final_count="$(wc -l < "$all_subs" | tr -d '[:space:]')"
dns_count="$(wc -l < "$dns_alive_subs" | tr -d '[:space:]')"
http_count="$(wc -l < "$http_alive_subs" | tr -d '[:space:]')"
_kartoos_append_log "[01_discovery] Summary: ${final_count} all (${all_subs}), ${dns_count} dns-alive (${dns_alive_subs}), ${http_count} http-alive (${http_alive_subs}) (${tool_failures} error(s))"

kartoos_finish_stage "01_discovery" "${final_count} all, ${dns_count} dns, ${http_count} http" "$tool_failures" || exit $?
