#!/usr/bin/env bash

# Centralize credential cleanup and per-run config generation so recon tools
# consume the same api.env values without leaving secrets in the result tree.

# Canonical and compatibility environment names accepted by Kartoos and tools.
KARTOOS_API_ENV_VARS=(
  PDCP_API_KEY
  CHAOS_KEY
  GITHUB_TOKEN
  VIRUSTOTAL_API_KEY
  FB_APP_ID
  FB_APP_SECRET
  SHODAN_API_KEY
  SECURITYTRAILS_API_KEY
  BINARYEDGE_API_KEY
  CENSYS_API_ID
  CENSYS_API_SECRET
  FOFA_EMAIL
  FOFA_API_KEY
  PASSIVETOTAL_USERNAME
  PASSIVETOTAL_API_KEY
  ZOOMEYE_API_KEY
  ZOOMEYE_HOST
  ZOOMEYE_USERNAME
  ZOOMEYE_PASSWORD
  BEVIGIL_API_KEY
  BUFFEROVER_API_KEY
  BUILTWITH_API_KEY
  CERTSPOTTER_API_KEY
  DNSDB_API_KEY
  FULLHUNT_API_KEY
  HUNTER_API_KEY
  INTELX_API_KEY
  LEAKIX_API_KEY
  NETLAS_API_KEY
  QUAKE_API_KEY
  ROBTEX_API_KEY
  THREATBOOK_API_KEY
  WHOISXML_API_KEY
  URLSCAN_API_KEY
  SPYSE_API_TOKEN
  C99_API_KEY
  CHINAZ_API_KEY
  DNSREPO_API_KEY
  PROFUNDIS_API_KEY
  REDHUNTLABS_API_KEY
  INTERACTSH_TOKEN
  INTERACTSH_SERVER
)

KARTOOS_LEGACY_API_ENV_VARS=(
  VT_API_KEY
  GAU_URLSCAN_API_KEY
  FOFA_KEY
  NUCLEI_INTERACTSH_TOKEN
  NUCLEI_INTERACTSH_SERVER
)

# Trim whitespace and one matching quote pair commonly left by dotenv editors.
_kartoos_clean_env_value() {
  local val="$1"
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  if [[ ${#val} -ge 2 ]]; then
    local last_char="${val:${#val}-1:1}"
    if [[ ( "${val:0:1}" == '"' && "$last_char" == '"' ) || ( "${val:0:1}" == "'" && "$last_char" == "'" ) ]]; then
      val="${val:1:${#val}-2}"
      val="${val#"${val%%[![:space:]]*}"}"
      val="${val%"${val##*[![:space:]]}"}"
    fi
  fi
  printf '%s' "$val"
}

cleanup_kartoos_api_configs() {
  # The creating shell owns this private temp directory; child subshell exits
  # must not delete configs that sibling commands are still using.
  local cur_pid="${BASHPID:-$$}"
  if [[ -n "${KARTOOS_API_TMP_DIR:-}" && "${KARTOOS_API_TMP_OWNER_PID:-}" == "$cur_pid" && -d "${KARTOOS_API_TMP_DIR}" ]]; then
    rm -rf -- "${KARTOOS_API_TMP_DIR}"
  fi
  if declare -F kartoos_cleanup_ctrl >/dev/null 2>&1; then
    kartoos_cleanup_ctrl
  fi
}

_kartoos_register_exit_cleanup() {
  # Chain our cleanup onto an existing EXIT trap where possible, while avoiding
  # duplicate registration when a sourced library is initialized repeatedly.
  local cur_pid="${BASHPID:-$$}"
  if [[ "${_KARTOOS_EXIT_TRAP_PID:-}" == "$cur_pid" ]]; then
    return 0
  fi

  if (( ${BASH_SUBSHELL:-0} > 0 )); then
    # Subshells inherit the printed parent EXIT trap in `trap -p` even though
    # Bash clears inherited traps on subshell entry; register directly here.
    trap cleanup_kartoos_api_configs EXIT
    _KARTOOS_EXIT_TRAP_PID="$cur_pid"
    return 0
  fi

  local existing_cmd=""
  existing_cmd="$(trap -p EXIT)"
  if [[ -z "$existing_cmd" ]]; then
    trap cleanup_kartoos_api_configs EXIT
  elif [[ "$existing_cmd" == "trap -- '"*"' EXIT" ]]; then
    local body="${existing_cmd#trap -- \'}"
    body="${body%\' EXIT}"
    if [[ "$body" != *"cleanup_kartoos_api_configs"* ]]; then
      eval "trap -- '${body}; cleanup_kartoos_api_configs' EXIT"
    fi
  else
    trap cleanup_kartoos_api_configs EXIT
  fi

  _KARTOOS_EXIT_TRAP_PID="$cur_pid"
}

_kartoos_has_cli_flag() {
  # Recognize both `--flag value` and `--flag=value` so injected defaults never
  # override an explicit option supplied by the stage command.
  local flags_csv="$1"
  shift
  local arg flag
  local IFS=','
  local -a targets=()
  read -r -a targets <<< "$flags_csv"

  for arg in "$@"; do
    for flag in "${targets[@]}"; do
      if [[ "$arg" == "$flag" || "$arg" == "${flag}="* ]]; then
        return 0
      fi
    done
  done
  return 1
}

init_kartoos_api_configs() {
  # Normalize keys, bridge aliases, render only configured providers into a
  # permission-restricted temp directory, and export paths for tool wrappers.
  if [[ "${KARTOOS_API_CONFIGS_READY:-0}" -eq 1 && -d "${KARTOOS_API_TMP_DIR:-}" ]]; then
    return 0
  fi

  local lib_dir
  lib_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

  local -a active_vars=()
  local var_name raw_val cleaned_val
  for var_name in "${KARTOOS_API_ENV_VARS[@]}" "${KARTOOS_LEGACY_API_ENV_VARS[@]}"; do
    raw_val="${!var_name:-}"
    cleaned_val="$(_kartoos_clean_env_value "$raw_val")"
    if [[ -z "$cleaned_val" ]]; then
      unset "$var_name" || true
    else
      export "${var_name}=${cleaned_val}"
      active_vars+=("$var_name")
    fi
  done

  # Cross-tool env bridges for tools that read API variables directly
  if [[ -z "${CHAOS_KEY:-}" && -n "${PDCP_API_KEY:-}" ]]; then
    export CHAOS_KEY="$PDCP_API_KEY"
  fi
  if [[ -z "${VT_API_KEY:-}" && -n "${VIRUSTOTAL_API_KEY:-}" ]]; then
    local first_vt="${VIRUSTOTAL_API_KEY%%,*}"
    first_vt="$(_kartoos_clean_env_value "$first_vt")"
    if [[ -n "$first_vt" ]]; then
      export VT_API_KEY="$first_vt"
    fi
  elif [[ -z "${VIRUSTOTAL_API_KEY:-}" && -n "${VT_API_KEY:-}" ]]; then
    export VIRUSTOTAL_API_KEY="$VT_API_KEY"
  fi
  if [[ -z "${URLSCAN_API_KEY:-}" && -n "${GAU_URLSCAN_API_KEY:-}" ]]; then
    export URLSCAN_API_KEY="$GAU_URLSCAN_API_KEY"
  fi
  if [[ -z "${FOFA_KEY:-}" && -n "${FOFA_API_KEY:-}" ]]; then
    local first_fofa="${FOFA_API_KEY%%,*}"
    first_fofa="$(_kartoos_clean_env_value "$first_fofa")"
    if [[ -n "$first_fofa" ]]; then
      export FOFA_KEY="$first_fofa"
    fi
  elif [[ -z "${FOFA_API_KEY:-}" && -n "${FOFA_KEY:-}" ]]; then
    export FOFA_API_KEY="$FOFA_KEY"
  fi
  if [[ -z "${NUCLEI_INTERACTSH_TOKEN:-}" && -n "${INTERACTSH_TOKEN:-}" ]]; then
    export NUCLEI_INTERACTSH_TOKEN="$INTERACTSH_TOKEN"
  fi
  if [[ -z "${NUCLEI_INTERACTSH_SERVER:-}" && -n "${INTERACTSH_SERVER:-}" ]]; then
    export NUCLEI_INTERACTSH_SERVER="$INTERACTSH_SERVER"
  fi
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    local first_gh="${GITHUB_TOKEN%%,*}"
    first_gh="$(_kartoos_clean_env_value "$first_gh")"
    if [[ -n "$first_gh" ]]; then
      export KARTOOS_GITHUB_TOKEN_PRIMARY="$first_gh"
    fi
  else
    unset KARTOOS_GITHUB_TOKEN_PRIMARY || true
  fi

  local tmp_root="${TMPDIR:-/tmp}"
  local tmp_dir
  tmp_dir="$(mktemp -d "${tmp_root%/}/kartoos-api.XXXXXX")" || return 1
  chmod 700 "$tmp_dir" 2>/dev/null || true

  export KARTOOS_API_TMP_DIR="$tmp_dir"
  export KARTOOS_API_TMP_OWNER_PID="${BASHPID:-$$}"
  _kartoos_register_exit_cleanup

  local render_summary="not-rendered"
  if command -v python3 >/dev/null 2>&1 && [[ -f "${lib_dir}/render_api_configs.py" ]]; then
    render_summary="$(python3 "${lib_dir}/render_api_configs.py" --out-dir "$tmp_dir")" || return 1
  fi

  if [[ -f "${tmp_dir}/subfinder-provider-config.yaml" ]]; then
    export KARTOOS_SUBFINDER_CONFIG="${tmp_dir}/subfinder-provider-config.yaml"
    export SUBFINDER_PROVIDER_CONFIG="${tmp_dir}/subfinder-provider-config.yaml"
  fi
  if [[ -f "${tmp_dir}/amass-config.yaml" ]]; then
    export KARTOOS_AMASS_CONFIG="${tmp_dir}/amass-config.yaml"
    export KARTOOS_AMASS_DATASOURCES="${tmp_dir}/amass-datasources.yaml"
  fi
  if [[ -f "${tmp_dir}/gau.toml" ]]; then
    export KARTOOS_GAU_CONFIG="${tmp_dir}/gau.toml"
  fi
  if [[ -f "${tmp_dir}/github.tokens" ]]; then
    export KARTOOS_GITHUB_TOKENS_FILE="${tmp_dir}/github.tokens"
  else
    unset KARTOOS_GITHUB_TOKENS_FILE || true
  fi
  if [[ -f "${tmp_dir}/nuclei-config.yaml" ]]; then
    export KARTOOS_NUCLEI_CONFIG="${tmp_dir}/nuclei-config.yaml"
  else
    unset KARTOOS_NUCLEI_CONFIG || true
  fi
  if [[ -f "${tmp_dir}/interactsh-config.yaml" ]]; then
    export KARTOOS_INTERACTSH_CONFIG="${tmp_dir}/interactsh-config.yaml"
  else
    unset KARTOOS_INTERACTSH_CONFIG || true
  fi

  export KARTOOS_API_CONFIGS_READY=1

  if declare -F kartoos_log >/dev/null 2>&1; then
    local tool_modes
    tool_modes="$(kartoos_api_status)"
    if (( ${#active_vars[@]} == 0 )); then
      kartoos_log "api-env" "No API keys configured in api.env (running unauthenticated sources only; temp configs: ${tmp_dir})"
    else
      local joined_vars
      joined_vars="$(IFS=','; printf '%s' "${active_vars[*]}")"
      joined_vars="${joined_vars//,/, }"
      kartoos_log "api-env" "Active keys (${#active_vars[@]}): ${joined_vars} | Temp configs (${tmp_dir}): ${render_summary}"
    fi
    if [[ -n "$tool_modes" ]]; then
      kartoos_log "api-env" "Tool wiring: ${tool_modes}"
    fi
  fi
}

kartoos_tool_has_key() {
  # Report whether a tool can authenticate with the configured key set; some
  # providers intentionally do not count as credentials for every tool.
  local tool="$1"
  case "$tool" in
    chaos)
      [[ -n "${PDCP_API_KEY:-}" || -n "${CHAOS_KEY:-}" ]]
      ;;
    asnmap|httpx|dnsx|katana|naabu)
      [[ -n "${PDCP_API_KEY:-}" ]]
      ;;
    github-subdomains|trufflehog)
      [[ -n "${GITHUB_TOKEN:-}" ]]
      ;;
    assetfinder)
      [[ -n "${VT_API_KEY:-}" || -n "${SPYSE_API_TOKEN:-}" || ( -n "${FB_APP_ID:-}" && -n "${FB_APP_SECRET:-}" ) ]]
      ;;
    gau)
      [[ -n "${URLSCAN_API_KEY:-}" ]]
      ;;
    interactsh-client)
      [[ -n "${INTERACTSH_SERVER:-}" || -n "${INTERACTSH_TOKEN:-}" ]]
      ;;
    nuclei)
      [[ -n "${PDCP_API_KEY:-}" || -n "${INTERACTSH_SERVER:-}" || -n "${INTERACTSH_TOKEN:-}" || ( -n "${FOFA_EMAIL:-}" && -n "${FOFA_KEY:-}" ) ]]
      ;;
    subfinder)
      local v
      for v in "${KARTOOS_API_ENV_VARS[@]}" "${KARTOOS_LEGACY_API_ENV_VARS[@]}"; do
        case "$v" in
          URLSCAN_API_KEY|GAU_URLSCAN_API_KEY|SPYSE_API_TOKEN|INTERACTSH_TOKEN|INTERACTSH_SERVER|NUCLEI_INTERACTSH_TOKEN|NUCLEI_INTERACTSH_SERVER|ZOOMEYE_HOST)
            continue
            ;;
        esac
        if [[ -n "${!v:-}" ]]; then
          return 0
        fi
      done
      return 1
      ;;
    amass)
      local v
      for v in "${KARTOOS_API_ENV_VARS[@]}" "${KARTOOS_LEGACY_API_ENV_VARS[@]}"; do
        case "$v" in
          CHINAZ_API_KEY|PROFUNDIS_API_KEY|REDHUNTLABS_API_KEY|ROBTEX_API_KEY|SPYSE_API_TOKEN|INTERACTSH_TOKEN|INTERACTSH_SERVER|NUCLEI_INTERACTSH_TOKEN|NUCLEI_INTERACTSH_SERVER|ZOOMEYE_HOST)
            continue
            ;;
        esac
        if [[ -n "${!v:-}" ]]; then
          return 0
        fi
      done
      return 1
      ;;
    *)
      return 1
      ;;
  esac
}

kartoos_api_status() {
  # Describe which tools receive generated configs or direct environment keys
  # without printing any secret values.
  init_kartoos_api_configs || return $?

  local -a configured_tools=()
  local label
  if kartoos_tool_has_key subfinder; then configured_tools+=("subfinder:temp-config"); fi
  if kartoos_tool_has_key amass; then configured_tools+=("amass:temp-config"); fi
  if kartoos_tool_has_key gau; then configured_tools+=("gau:temp-config"); else configured_tools+=("gau:temp-config(unauthenticated)"); fi
  if [[ -n "${KARTOOS_GITHUB_TOKENS_FILE:-}" ]]; then configured_tools+=("github-subdomains:temp-tokens"); fi
  if [[ -n "${KARTOOS_NUCLEI_CONFIG:-}" ]]; then
    configured_tools+=("nuclei:temp-config+env")
  elif kartoos_tool_has_key nuclei; then
    configured_tools+=("nuclei:direct-env")
  fi
  if [[ -n "${KARTOOS_INTERACTSH_CONFIG:-}" ]]; then configured_tools+=("interactsh-client:temp-config"); fi
  if kartoos_tool_has_key chaos; then configured_tools+=("chaos:direct-env"); fi
  if kartoos_tool_has_key asnmap; then configured_tools+=("asnmap:direct-env"); fi
  if kartoos_tool_has_key assetfinder; then configured_tools+=("assetfinder:direct-env"); fi
  if kartoos_tool_has_key trufflehog; then configured_tools+=("trufflehog:direct-env"); fi

  label="$(IFS=','; printf '%s' "${configured_tools[*]}")"
  label="${label//,/, }"
  printf '%s\n' "$label"
}

KARTOOS_PAUSE_TTY_STATE=""

_kartoos_has_control_tty() {
  # A usable controlling terminal is needed for pause shortcuts; /dev/tty can
  # exist in containers without actually being readable or writable.
  { [[ -t 0 ]] || [[ -t 1 ]] || [[ -t 2 ]]; } && [[ -r /dev/tty ]] && [[ -w /dev/tty ]]
}

_kartoos_restore_pause_tty() {
  # Restore the user's terminal mode after temporary single-key input handling.
  if [[ -n "${KARTOOS_PAUSE_TTY_STATE:-}" && -r /dev/tty ]]; then
    stty "${KARTOOS_PAUSE_TTY_STATE}" </dev/tty 2>/dev/null || true
  fi
  KARTOOS_PAUSE_TTY_STATE=""
}

_kartoos_stop_controlled_child() {
  # Stop the command process group promptly, escalating to KILL only when TERM
  # is ignored, then reap the child so its PID cannot be reused mid-watch.
  local child_pid="$1"
  if kill -0 -- "-${child_pid}" 2>/dev/null; then
    kill -TERM -- "-${child_pid}" 2>/dev/null || true
  else
    kill -TERM "${child_pid}" 2>/dev/null || true
  fi

  # Do not let a tool that ignores TERM freeze pause/skip handling. Commands
  # launched through GNU timeout own a process group, so this also stops their
  # descendants. The PID cannot be reused until wait reaps the child.
  sleep 0.5
  if kill -0 -- "-${child_pid}" 2>/dev/null; then
    kill -KILL -- "-${child_pid}" 2>/dev/null || true
  elif kill -0 "${child_pid}" 2>/dev/null; then
    kill -KILL "${child_pid}" 2>/dev/null || true
  fi
  wait "${child_pid}" 2>/dev/null || true
}

_kartoos_progress_snapshot() {
  # Build a compact activity fingerprint from watched paths. Directory changes
  # catch new crawler artifacts; file size plus tail checksum ignores mtime-only
  # heartbeat rewrites that would otherwise keep a stalled process alive.
  local path metadata content_sig
  [[ -n "${KARTOOS_PROGRESS_FILES:-}" ]] || return 0
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    if [[ -d "$path" ]]; then
      # Directory timestamps change when a crawler writes a new artifact.
      stat -Lc '%n:dir:%s:%Y' -- "$path" 2>/dev/null || true
    elif [[ -f "$path" ]]; then
      # Ignore mtime-only rewrites: monitoring helpers may refresh an unchanged
      # status file forever. Size and recent content must actually change.
      metadata="$(stat -Lc '%s' -- "$path" 2>/dev/null || true)"
      content_sig="$(tail -c 512 -- "$path" 2>/dev/null | cksum | cut -d ' ' -f 1)"
      printf '%s:file:%s:%s\n' "$path" "$metadata" "$content_sig"
    elif [[ -e "$path" ]]; then
      stat -Lc '%n:%s' -- "$path" 2>/dev/null || true
    else
      printf '%s:missing\n' "$path"
    fi
  done <<< "${KARTOOS_PROGRESS_FILES//$'|'/$'\n'}"
}

_kartoos_controlled_tick() {
  # Check the idle watchdog periodically and emit a live status heartbeat. A
  # tool is stopped only after neither its streams nor result paths progress.
  local child_pid="$1" started_at="$2" heartbeat_at="$3" check_at="$4"
  local snapshot="$5" last_progress_at="$6"
  local now="$SECONDS" new_snapshot="" idle_limit="${KARTOOS_STALL_TIMEOUT:-0}"
  local tool="${KARTOOS_ACTIVE_TOOL:-command}" elapsed="$((SECONDS - started_at))"

  if [[ "$idle_limit" =~ ^[0-9]+$ ]] && (( idle_limit > 0 && SECONDS >= check_at )); then
    new_snapshot="$(_kartoos_progress_snapshot)"
    if [[ "$new_snapshot" != "$snapshot" ]]; then
      snapshot="$new_snapshot"
      last_progress_at="$SECONDS"
    elif (( SECONDS - last_progress_at >= idle_limit )); then
      local idle_for=$((SECONDS - last_progress_at))
      if [[ -n "${KARTOOS_STALL_MARKER:-}" ]]; then
        printf '%s\n' "$idle_for" > "$KARTOOS_STALL_MARKER" 2>/dev/null || true
      fi
      _kartoos_append_log "[watchdog] ${tool} produced no output or file progress for ${idle_for}s; stopping it and keeping available partial output"
      kartoos_ui_tool_watchdog "$tool" "$elapsed" "$idle_for"
      _kartoos_stop_controlled_child "$child_pid"
      return 124
    fi
    check_at=$((SECONDS + 5))
  fi

  if (( SECONDS >= heartbeat_at )); then
    kartoos_ui_tool_heartbeat "$tool" "$elapsed" "${KARTOOS_TOOL_TIMEOUT:-0}" "${KARTOOS_PROGRESS_DETAIL_FILE:-}"
    heartbeat_at=$((SECONDS + 60))
  fi

  KARTOOS_WATCH_SNAPSHOT="$snapshot"
  KARTOOS_WATCH_LAST_PROGRESS="$last_progress_at"
  KARTOOS_WATCH_HEARTBEAT_AT="$heartbeat_at"
  KARTOOS_WATCH_CHECK_AT="$check_at"
  return 0
}

_kartoos_run_controlled_inner() {
  # Launch one command with pause/skip/abort handling, output-file discovery,
  # heartbeat reporting, and crawler-only generous idle/wall-clock backstops.
  local tty_state="" child_pid="" key="" rc=0 paused=0 tty_interactive=0
  local command_started_at=0 heartbeat_at=0 check_at=0 last_progress_at=0 snapshot=""
  local progress_file="" fd=0 index=0 arg="" output_path=""
  # Keep generous wall-clock backstops only for crawler/network enumeration
  # commands. Other stages rely on the no-progress watchdog and user controls.
  local keep_crawler_cap=0
  local long_crawl_idle=0
  case "${KARTOOS_ACTIVE_TOOL:-}" in
    katana|gau|ffuf*|x8|kr|graphql-cop|js-fetch|jsluice|xnlinkfinder) keep_crawler_cap=1 ;;
  esac
  case "${KARTOOS_ACTIVE_TOOL:-}" in
    katana|gau|ffuf*|x8|kr|graphql-cop|js-fetch|jsluice|xnlinkfinder|gowitness) long_crawl_idle=1 ;;
  esac
  if (( ! keep_crawler_cap )) && [[ "${1:-}" == "timeout" ]]; then
    shift
    while (( $# > 0 )); do
      case "$1" in
        -k|--kill-after|-s|--signal|-p|--preserve-status) shift 2 ;;
        --kill-after=*|--signal=*|-v|--verbose|-f|--foreground) shift ;;
        -*) shift ;;
        *) shift; break ;;
      esac
    done
  fi
  local KARTOOS_TOOL_TIMEOUT="${KARTOOS_TOOL_TIMEOUT:-0}"
  (( keep_crawler_cap )) || KARTOOS_TOOL_TIMEOUT=0
  local -a watch_args=("$@")
  local -a watched_files=()
  local KARTOOS_PROGRESS_FILES="${KARTOOS_PROGRESS_FILES:-}"
  local KARTOOS_STALL_TIMEOUT="${KARTOOS_STALL_TIMEOUT:-0}"
  local minimum_idle_timeout=600
  (( long_crawl_idle )) && minimum_idle_timeout=14400
  if [[ ! "$KARTOOS_STALL_TIMEOUT" =~ ^[0-9]+$ ]] || (( KARTOOS_STALL_TIMEOUT < minimum_idle_timeout )); then
    KARTOOS_STALL_TIMEOUT="$minimum_idle_timeout"
  fi

  # Direct callers often wrap a command with GNU timeout rather than
  # kartoos_run_tool. Derive the UI's maximum from that actual wrapper so a
  # previous command's timeout value cannot leak into this command's row.
  if [[ "${watch_args[0]:-}" == "timeout" ]]; then
    local timeout_duration="" skip_timeout_option=0
    for arg in "${watch_args[@]:1}"; do
      if (( skip_timeout_option )); then
        skip_timeout_option=0
        continue
      fi
      case "$arg" in
        -k|--kill-after|-s|--signal|-p|--preserve-status) skip_timeout_option=1 ;;
        --kill-after=*|--signal=*|-v|--verbose|-f|--foreground) ;;
        -*) ;;
        *) timeout_duration="$arg"; break ;;
      esac
    done
    if [[ "$timeout_duration" =~ ^[0-9]+$ ]]; then
      KARTOOS_TOOL_TIMEOUT="$timeout_duration"
    fi
  fi

  # Watch redirected output and named result files for every tool, including
  # finding-only scanners: their stats or result stream is the activity signal.
  for fd in 1 2; do
    progress_file="/proc/${BASHPID}/fd/${fd}"
    [[ -f "$progress_file" ]] && watched_files+=("$progress_file")
  done
  for ((index = 0; index < ${#watch_args[@]}; index++)); do
    case "${watch_args[index]}" in
      -o|--output|-output|--output-file|-jle)
        output_path="${watch_args[index+1]:-}"
        [[ -n "$output_path" && "$output_path" != -* ]] && watched_files+=("$output_path")
        ;;
      -l)
        if [[ "${KARTOOS_ACTIVE_TOOL:-}" == "cloud_enum" ]]; then
          output_path="${watch_args[index+1]:-}"
          [[ -n "$output_path" && "$output_path" != -* ]] && watched_files+=("$output_path")
        fi
        ;;
    esac
  done
  for progress_file in "${watched_files[@]}"; do
    case "|${KARTOOS_PROGRESS_FILES}|" in
      *"|${progress_file}|"*) ;;
      *) KARTOOS_PROGRESS_FILES="${KARTOOS_PROGRESS_FILES:+${KARTOOS_PROGRESS_FILES}|}${progress_file}" ;;
    esac
  done
  export KARTOOS_PROGRESS_FILES KARTOOS_STALL_TIMEOUT

  # For a concurrent command group, the parent owns the keyboard. Child
  # commands watch a shared pause marker instead of racing to read /dev/tty.
  if [[ "${KARTOOS_CENTRAL_PAUSE:-0}" -eq 1 && -n "${KARTOOS_CTRL_DIR:-}" ]]; then
    while :; do
      if [[ -f "${KARTOOS_CTRL_DIR}/abort" || -f "${KARTOOS_CTRL_DIR}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
        return 130
      fi
      if [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; then
        while [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; do
          [[ -f "${KARTOOS_CTRL_DIR}/abort" || -f "${KARTOOS_CTRL_DIR}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && return 130
          sleep 0.2
        done
      fi
      "$@" &
      child_pid=$!
      command_started_at="$SECONDS"
      heartbeat_at=$((SECONDS + 60))
      check_at=$((SECONDS + 5))
      last_progress_at="$SECONDS"
      snapshot="$(_kartoos_progress_snapshot)"
      paused=0
      while kill -0 "$child_pid" 2>/dev/null; do
        if [[ -f "${KARTOOS_CTRL_DIR}/abort" || -f "${KARTOOS_CTRL_DIR}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
          _kartoos_stop_controlled_child "$child_pid"
          return 130
        fi
        if [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; then
          paused=1
          _kartoos_stop_controlled_child "$child_pid"
          while [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; do
            [[ -f "${KARTOOS_CTRL_DIR}/abort" || -f "${KARTOOS_CTRL_DIR}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]] && return 130
            sleep 0.2
          done
          break
        fi
        if _kartoos_controlled_tick "$child_pid" "$command_started_at" "$heartbeat_at" "$check_at" "$snapshot" "$last_progress_at"; then
          snapshot="$KARTOOS_WATCH_SNAPSHOT"
          last_progress_at="$KARTOOS_WATCH_LAST_PROGRESS"
          heartbeat_at="$KARTOOS_WATCH_HEARTBEAT_AT"
          check_at="$KARTOOS_WATCH_CHECK_AT"
        else
          return 124
        fi
        sleep 0.1
      done
      (( paused )) && continue
      if wait "$child_pid"; then rc=0; else rc=$?; fi
      return "$rc"
    done
  fi

  # /dev/tty can exist in a container even when there is no controlling
  # terminal. Check the inherited descriptors first to avoid noisy open
  # failures in Docker and other non-interactive runners.
  if _kartoos_has_control_tty && command -v stty >/dev/null 2>&1; then
    tty_state="$(stty -g </dev/tty 2>/dev/null || true)"
    if [[ -n "$tty_state" ]] && stty -echo -icanon min 0 time 1 </dev/tty 2>/dev/null; then
      KARTOOS_PAUSE_TTY_STATE="$tty_state"
      tty_interactive=1
    fi
  fi

  while :; do
    "$@" &
    child_pid=$!
    command_started_at="$SECONDS"
    heartbeat_at=$((SECONDS + 60))
    check_at=$((SECONDS + 5))
    last_progress_at="$SECONDS"
    snapshot="$(_kartoos_progress_snapshot)"
    while kill -0 "$child_pid" 2>/dev/null; do
      key=""
      if (( tty_interactive )); then
        IFS= read -r -s -n 1 -t 0.1 key </dev/tty || true
      fi
      if [[ -f "${KARTOOS_CTRL_DIR:-/nonexistent}/abort" || -f "${KARTOOS_CTRL_DIR:-/nonexistent}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
        _kartoos_stop_controlled_child "$child_pid"
        _kartoos_restore_pause_tty
        return 130
      fi
      if (( tty_interactive )) && [[ "$key" == $'\x10' ]]; then
        paused=1
        _kartoos_stop_controlled_child "$child_pid"
        printf '\r\033[K%s%s[~] Scan paused. Press Ctrl+P to rerun this command.%s\n' \
          "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_YELLOW" "$KARTOOS_CLR_RESET" >/dev/tty
        _kartoos_append_log "[~] Scan paused at command: $*"
        while :; do
          if [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
            _kartoos_restore_pause_tty
            return 130
          fi
          key=""
          IFS= read -r -s -n 1 -t 0.1 key </dev/tty || true
          if [[ "$key" == $'\x10' ]]; then
            printf '%s%s[~] Rerunning the interrupted command...%s\n' \
              "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_YELLOW" "$KARTOOS_CLR_RESET" >/dev/tty
            _kartoos_append_log "[~] Rerunning interrupted command: $*"
            break
          fi
        done
        break
      fi
      if [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
        _kartoos_stop_controlled_child "$child_pid"
        _kartoos_restore_pause_tty
        return 130
      fi
      if _kartoos_controlled_tick "$child_pid" "$command_started_at" "$heartbeat_at" "$check_at" "$snapshot" "$last_progress_at"; then
        snapshot="$KARTOOS_WATCH_SNAPSHOT"
        last_progress_at="$KARTOOS_WATCH_LAST_PROGRESS"
        heartbeat_at="$KARTOOS_WATCH_HEARTBEAT_AT"
        check_at="$KARTOOS_WATCH_CHECK_AT"
      else
        _kartoos_restore_pause_tty
        return 124
      fi
      (( tty_interactive )) || sleep 0.1
    done

    if (( paused )); then
      paused=0
      continue
    fi
    if wait "$child_pid"; then rc=0; else rc=$?; fi
    _kartoos_restore_pause_tty
    return "$rc"
  done
}

_kartoos_run_controlled() {
  # Limit aggregate external-command concurrency with atomic directory slots;
  # this keeps parallel stages from exceeding the network and process budget.
  local slot_dir="" slots_dir="" rc=0 slot waiting_reported=0 active_tool="${KARTOOS_ACTIVE_TOOL:-command}"
  local max_commands=3
  [[ "${KARTOOS_LOW_BANDWIDTH:-0}" -eq 1 ]] && max_commands=2

  # Each pipeline run shares one control directory across its stages. Claim
  # one of three atomic directory slots before starting any external command.
  if [[ -z "${KARTOOS_CTRL_DIR:-}" || ! -d "${KARTOOS_CTRL_DIR}" ]]; then
    _kartoos_run_controlled_inner "$@"
    return $?
  fi
  slots_dir="${KARTOOS_CTRL_DIR}/command-slots"
  if ! mkdir -p "$slots_dir" 2>/dev/null; then
    printf '[command-limit] unable to initialize the command semaphore\n' >&2
    return 1
  fi

  while :; do
    if [[ -f "${KARTOOS_CTRL_DIR}/abort" || -f "${KARTOOS_CTRL_DIR}/skip-current" || "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
      return 130
    fi
    for ((slot = 1; slot <= max_commands; slot++)); do
      slot_dir="${slots_dir}/${slot}"
      if mkdir "$slot_dir" 2>/dev/null; then
        if (( waiting_reported )); then
          _kartoos_ui_event running "$active_tool"
          if [[ "${KARTOOS_PARALLEL_GROUP:-0}" -eq 1 ]] && _kartoos_has_control_tty; then
            printf '%s  [~] %-18s running (slot available)%s\n' "$KARTOOS_CLR_CYAN" "$active_tool" "$KARTOOS_CLR_RESET" >/dev/tty
          fi
        fi
        printf '%s\n' "$$" > "${slot_dir}/owner" 2>/dev/null || true
        if _kartoos_run_controlled_inner "$@"; then rc=0; else rc=$?; fi
        rm -f "${slot_dir}/owner" 2>/dev/null || true
        rmdir "$slot_dir" 2>/dev/null || true
        return "$rc"
      fi
    done
    if (( ! waiting_reported )); then
      _kartoos_ui_event waiting "$active_tool" "waiting for one of ${max_commands} command slots"
      if [[ "${KARTOOS_PARALLEL_GROUP:-0}" -eq 1 ]] && _kartoos_has_control_tty; then
        printf '%s  [~] %-18s waiting for a command slot%s\n' "$KARTOOS_CLR_YELLOW" "$active_tool" "$KARTOOS_CLR_RESET" >/dev/tty
      fi
      waiting_reported=1
    fi
    sleep 0.1
  done
}

kartoos_run_tool() {
  # Public tool adapter: initialize API wiring, add tool-specific config paths,
  # then route execution through the shared command controls.
  if [[ $# -lt 1 ]]; then
    printf 'Error: kartoos_run_tool requires a tool name.\n' >&2
    return 1
  fi

  init_kartoos_api_configs || return $?

  local tool="$1"
  shift

  # Wall-clock caps are opt-in. Progress-aware callers use the idle watchdog;
  # long-running tools are allowed to finish when they keep producing output.
  local KARTOOS_TOOL_TIMEOUT="${KARTOOS_TOOL_TIMEOUT:-0}"
  export KARTOOS_TOOL_TIMEOUT

  local -a prefix=()
  if [[ "${KARTOOS_TOOL_TIMEOUT:-0}" =~ ^[0-9]+$ ]] && (( ${KARTOOS_TOOL_TIMEOUT:-0} > 0 )); then
    prefix=(timeout -k 3 "$KARTOOS_TOOL_TIMEOUT")
  fi

  case "$tool" in
    subfinder)
      if [[ -n "${KARTOOS_SUBFINDER_CONFIG:-}" && -f "${KARTOOS_SUBFINDER_CONFIG}" ]] && ! _kartoos_has_cli_flag "-pc,-provider-config" "$@"; then
        _kartoos_run_controlled "${prefix[@]}" subfinder -pc "$KARTOOS_SUBFINDER_CONFIG" "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" subfinder "$@"
      fi
      ;;
    amass)
      if [[ $# -ge 1 ]]; then
        local subcmd="$1"
        case "$subcmd" in
          enum|intel|track)
            shift
            if [[ -n "${KARTOOS_AMASS_CONFIG:-}" && -f "${KARTOOS_AMASS_CONFIG}" ]] && ! _kartoos_has_cli_flag "-config" "$@"; then
              _kartoos_run_controlled "${prefix[@]}" amass "$subcmd" -config "$KARTOOS_AMASS_CONFIG" "$@"
            else
              _kartoos_run_controlled "${prefix[@]}" amass "$subcmd" "$@"
            fi
            ;;
          *)
            _kartoos_run_controlled "${prefix[@]}" amass "$@"
            ;;
        esac
      else
        _kartoos_run_controlled "${prefix[@]}" amass
      fi
      ;;
    gau)
      if [[ -n "${KARTOOS_GAU_CONFIG:-}" && -f "${KARTOOS_GAU_CONFIG}" ]] && ! _kartoos_has_cli_flag "--config" "$@"; then
        _kartoos_run_controlled "${prefix[@]}" gau --config "$KARTOOS_GAU_CONFIG" "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" gau "$@"
      fi
      ;;
    github-subdomains)
      if [[ -n "${KARTOOS_GITHUB_TOKENS_FILE:-}" && -f "${KARTOOS_GITHUB_TOKENS_FILE}" ]] && ! _kartoos_has_cli_flag "-t" "$@"; then
        _kartoos_run_controlled "${prefix[@]}" github-subdomains -t "$KARTOOS_GITHUB_TOKENS_FILE" "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" github-subdomains "$@"
      fi
      ;;
    nuclei)
      if [[ -n "${KARTOOS_NUCLEI_CONFIG:-}" && -f "${KARTOOS_NUCLEI_CONFIG}" ]] && ! _kartoos_has_cli_flag "-config" "$@"; then
        _kartoos_run_controlled "${prefix[@]}" nuclei -config "$KARTOOS_NUCLEI_CONFIG" "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" nuclei "$@"
      fi
      ;;
    interactsh-client)
      if [[ -n "${KARTOOS_INTERACTSH_CONFIG:-}" && -f "${KARTOOS_INTERACTSH_CONFIG}" ]] && ! _kartoos_has_cli_flag "-config" "$@"; then
        _kartoos_run_controlled "${prefix[@]}" interactsh-client -config "$KARTOOS_INTERACTSH_CONFIG" "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" interactsh-client "$@"
      fi
      ;;
    chaos)
      if [[ -z "${PDCP_API_KEY:-}" && -n "${CHAOS_KEY:-}" ]]; then
        PDCP_API_KEY="$CHAOS_KEY" _kartoos_run_controlled "${prefix[@]}" chaos "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" chaos "$@"
      fi
      ;;
    trufflehog)
      if [[ -n "${KARTOOS_GITHUB_TOKEN_PRIMARY:-}" && "${KARTOOS_GITHUB_TOKEN_PRIMARY}" != "${GITHUB_TOKEN:-}" ]]; then
        GITHUB_TOKEN="$KARTOOS_GITHUB_TOKEN_PRIMARY" _kartoos_run_controlled "${prefix[@]}" trufflehog "$@"
      else
        _kartoos_run_controlled "${prefix[@]}" trufflehog "$@"
      fi
      ;;
    *)
      _kartoos_run_controlled "${prefix[@]}" "$tool" "$@"
      ;;
  esac
}
