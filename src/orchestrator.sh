#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/flags.sh
source "${SCRIPT_DIR}/lib/flags.sh"

parse_kartoos_flags "$@" || exit $?

if [[ "$KARTOOS_HELP" -eq 1 ]]; then
  print_kartoos_help
  exit 0
fi

export KARTOOS_ORCHESTRATOR=1

KARTOOS_CTRL_DIR="$(mktemp -d)"
export KARTOOS_CTRL_DIR
KARTOOS_UI_EVENTS_FILE="${KARTOOS_CTRL_DIR}/ui-events"
: > "$KARTOOS_UI_EVENTS_FILE"
export KARTOOS_UI_EVENTS_FILE
KARTOOS_IN_STAGE=0
KARTOOS_PARALLEL_PID_1=""
KARTOOS_PARALLEL_PID_2=""
KARTOOS_DASHBOARD_MODE=0
KARTOOS_CENTRAL_PAUSE=0
KARTOOS_CONCURRENT_MODE=0

_cleanup_orchestrator() {
  _kartoos_restore_pause_tty
  rm -rf -- "${KARTOOS_CTRL_DIR}"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap '_cleanup_orchestrator' EXIT

_orchestrator_sigint() {
  if [[ -n "${KARTOOS_PARALLEL_PID_1:-}" || -n "${KARTOOS_PARALLEL_PID_2:-}" ]]; then
    local now_ms prev_ms
    now_ms="$(_kartoos_now_ms)"
    prev_ms="$(_kartoos_read_sigint_ms)"
    _kartoos_write_sigint_ms "$now_ms"
    if [[ "$prev_ms" =~ ^[0-9]+$ ]] && (( prev_ms > 0 && (now_ms - prev_ms) <= 2000 )); then
      : > "${KARTOOS_CTRL_DIR}/abort" 2>/dev/null || true
      [[ -n "$KARTOOS_PARALLEL_PID_1" ]] && kill -TERM "$KARTOOS_PARALLEL_PID_1" 2>/dev/null || true
      [[ -n "$KARTOOS_PARALLEL_PID_2" ]] && kill -TERM "$KARTOOS_PARALLEL_PID_2" 2>/dev/null || true
      printf '\n%s%s[!] Pipeline aborted by user (Ctrl+C)%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_RED" "$KARTOOS_CLR_RESET"
      exit 130
    fi
    [[ -n "$KARTOOS_PARALLEL_PID_1" ]] && kill -INT "$KARTOOS_PARALLEL_PID_1" 2>/dev/null || true
    [[ -n "$KARTOOS_PARALLEL_PID_2" ]] && kill -INT "$KARTOOS_PARALLEL_PID_2" 2>/dev/null || true
    return 0
  fi
  if [[ "${KARTOOS_IN_STAGE:-0}" -eq 1 ]]; then
    # Stage script handles single Ctrl+C (skip tool) and writes abort marker on double Ctrl+C.
    return 0
  fi
  local now_ms prev_ms
  now_ms="$(_kartoos_now_ms)"
  prev_ms="$(_kartoos_read_sigint_ms)"
  _kartoos_write_sigint_ms "$now_ms"
  if [[ "$prev_ms" =~ ^[0-9]+$ ]] && (( prev_ms > 0 && (now_ms - prev_ms) <= 2000 )); then
    : > "${KARTOOS_CTRL_DIR}/abort" 2>/dev/null || true
    printf '\n%s%s[!] Pipeline aborted by user (Ctrl+C)%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_RED" "$KARTOOS_CLR_RESET"
    _kartoos_append_log "[!] Pipeline aborted by user (Ctrl+C)"
    exit 130
  fi
}
trap '_orchestrator_sigint' INT

init_kartoos_output_tree "$KARTOOS_TARGET" "$KARTOOS_NO_VULN" "$KARTOOS_MODE" "$KARTOOS_NO_PORTSCAN" "$KARTOOS_NO_SCREENSHOTS" || exit $?
check_target_dns "$KARTOOS_TARGET"

vuln_status="enabled"
if [[ "$KARTOOS_NO_VULN" -eq 1 ]]; then
  vuln_status="skipped (--no-vuln)"
fi

portscan_status="enabled"
if [[ "$KARTOOS_NO_PORTSCAN" -eq 1 ]]; then
  portscan_status="skipped (--no-portscan)"
fi

screenshots_status="enabled"
if [[ "$KARTOOS_NO_SCREENSHOTS" -eq 1 ]]; then
  screenshots_status="skipped (--no-screenshots)"
fi

kartoos_log "orchestrator" "Target: ${KARTOOS_TARGET} | Mode: ${KARTOOS_MODE} | Port scanning: ${portscan_status} | Screenshots: ${screenshots_status} | Vulnerability scanning: ${vuln_status} | Args: $*"
if [[ -n "${KARTOOS_HOST_OUT:-}" ]]; then
  kartoos_log "orchestrator" "Output tree: ${KARTOOS_RUN_DIR} (host: ${KARTOOS_HOST_OUT})"
else
  kartoos_log "orchestrator" "Output tree: ${KARTOOS_RUN_DIR}"
fi

print_kartoos_banner

stages=(
  "01_discovery.sh|01_discovery"
  "02_infrastructure.sh|02_infrastructure"
  "03_probing.sh|03_probing"
  "04_crawling.sh|04_crawling"
  "05_httpx.sh|05_httpx"
  "06_screenshots.sh|06_screenshots"
  "07_vuln.sh|07_vuln"
)

total_stages="${#stages[@]}"
idx=0
failed_count=0
aborted=0
parallel_done=0

declare -A dashboard_tools=() dashboard_status=() dashboard_detail=() stage_status=()

for entry in "${stages[@]}"; do
  IFS='|' read -r stage_file stage_id <<< "$entry"
  stage_status[$stage_id]=waiting
  while IFS= read -r tool; do
    [[ -n "$tool" ]] || continue
    dashboard_tools["${stage_id}|${tool}"]=1
    dashboard_status["${stage_id}|${tool}"]=waiting
    dashboard_detail["${stage_id}|${tool}"]=""
  done < <(awk '/kartoos_ui_tool_(start|skip) "/ { s=$0; sub(/^.*kartoos_ui_tool_(start|skip) "/,"",s); sub(/".*/,"",s); if (s != "") print s }' "${SCRIPT_DIR}/${stage_file}" | awk '!seen[$0]++')
done

_dashboard_state_text() {
  case "$1" in
    running) printf 'RUNNING' ;;
    completed) printf 'COMPLETED' ;;
    timeout) printf 'TIMED OUT' ;;
    error) printf 'ERROR' ;;
    skipped) printf 'SKIPPED' ;;
    paused) printf 'PAUSED' ;;
    *) printf 'WAITING' ;;
  esac
}

_draw_parallel_dashboard() {
  local -a stage_ids=(01_discovery 02_infrastructure 03_probing 04_crawling 05_httpx 06_screenshots 07_vuln)
  local -a tool_keys=()
  local id name key state detail running_count=0 completed_count=0 error_count=0
  [[ -t 1 ]] && printf '\033[H\033[2J'
  printf '%s%sKARTOOS — concurrent stage dashboard%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_CYAN" "$KARTOOS_CLR_RESET"
  printf 'Maximum simultaneous external commands: 3\n'
  printf 'Ctrl+P pauses/resumes both stages | Ctrl+C skips current tools; twice aborts\n\n'
  mapfile -t tool_keys < <(printf '%s\n' "${!dashboard_tools[@]}" | sort)
  for id in "${stage_ids[@]}"; do
    state="${stage_status[$id]:-waiting}"
    printf '%-18s %s\n' "$id" "$(_dashboard_state_text "$state")"
    for key in "${tool_keys[@]}"; do
      [[ "$key" == "$id|"* ]] || continue
      name="${key#*|}"
      state="${dashboard_status[$key]:-waiting}"
      [[ "$state" == running && -f "${KARTOOS_CTRL_DIR}/pause" ]] && state=paused
      detail="${dashboard_detail[$key]:-}"
      printf '  %-22s %-10s %s\n' "$name" "$(_dashboard_state_text "$state")" "$detail"
      case "$state" in running) running_count=$((running_count + 1));; completed|skipped) completed_count=$((completed_count + 1));; error|timeout) error_count=$((error_count + 1));; esac
    done
    printf '\n'
  done
  [[ -f "${KARTOOS_CTRL_DIR}/pause" ]] && printf '%sPAUSED — press Ctrl+P to resume%s\n' "$KARTOOS_CLR_YELLOW" "$KARTOOS_CLR_RESET"
  printf 'Commands: %d running | %d completed/skipped | %d error/timeout\n' "$running_count" "$completed_count" "$error_count"
}

_run_parallel_discovery_dependents() {
  local stage1="$SCRIPT_DIR/03_probing.sh" stage2="$SCRIPT_DIR/04_crawling.sh"
  local stage1_log="${KARTOOS_RUN_DIR}/recon/03-scans/logs/03_probing.log"
  local stage2_log="${KARTOOS_RUN_DIR}/recon/04-urls/logs/04_crawling.log"
  local tool event_count=0 i=0 key state detail tty_state="" rc1=0 rc2=0 redraw=1
  mkdir -p "$(dirname "$stage1_log")" "$(dirname "$stage2_log")"
  stage_status[03_probing]=running
  stage_status[04_crawling]=running
  KARTOOS_DASHBOARD_MODE=1
  KARTOOS_CENTRAL_PAUSE=1
  KARTOOS_CONCURRENT_MODE=1
  export KARTOOS_DASHBOARD_MODE KARTOOS_CENTRAL_PAUSE KARTOOS_CONCURRENT_MODE
  KARTOOS_CURRENT_STAGE=03_probing "$stage1" "$@" > "$stage1_log" 2>&1 &
  KARTOOS_PARALLEL_PID_1=$!
  KARTOOS_CURRENT_STAGE=04_crawling "$stage2" "$@" > "$stage2_log" 2>&1 &
  KARTOOS_PARALLEL_PID_2=$!

  if [[ -r /dev/tty ]] && command -v stty >/dev/null 2>&1; then
    tty_state="$(stty -g </dev/tty 2>/dev/null || true)"
    if [[ -n "$tty_state" ]]; then
      KARTOOS_PAUSE_TTY_STATE="$tty_state"
      stty -echo -icanon min 0 time 1 </dev/tty 2>/dev/null || true
    fi
  fi
  while kill -0 "$KARTOOS_PARALLEL_PID_1" 2>/dev/null || kill -0 "$KARTOOS_PARALLEL_PID_2" 2>/dev/null; do
    if [[ -r /dev/tty ]]; then
      local keypress=""
      IFS= read -r -s -n 1 -t 0.1 keypress </dev/tty || true
      if [[ "$keypress" == $'\x10' ]]; then
        if [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; then
          rm -f "${KARTOOS_CTRL_DIR}/pause"
          _kartoos_append_log "[~] Concurrent stages resumed by Ctrl+P"
        else
          : > "${KARTOOS_CTRL_DIR}/pause"
          _kartoos_append_log "[~] Concurrent stages paused by Ctrl+P"
        fi
      fi
    else
      sleep 0.2
    fi
    local -a event_lines=()
    mapfile -t event_lines < "$KARTOOS_UI_EVENTS_FILE" 2>/dev/null || true
    while (( i < ${#event_lines[@]} )); do
      IFS=$'\t' read -r id name state detail <<< "${event_lines[$i]}"
      key="${id}|${name}"
      if [[ -n "${dashboard_tools[$key]:-}" ]]; then
        dashboard_status[$key]="$state"
        dashboard_detail[$key]="$detail"
      elif [[ "${name##* }" == "$id" && -n "${stage_status[$id]:-}" ]]; then
        stage_status[$id]="$state"
      fi
      ((i += 1))
    done
    if [[ -t 1 ]] || (( i > event_count )) || (( redraw )); then
      _draw_parallel_dashboard
      event_count=$i
      redraw=0
    fi
    sleep 0.25
  done
  _kartoos_restore_pause_tty
  if wait "$KARTOOS_PARALLEL_PID_1"; then rc1=0; else rc1=$?; fi
  if wait "$KARTOOS_PARALLEL_PID_2"; then rc2=0; else rc2=$?; fi
  KARTOOS_PARALLEL_PID_1=""
  KARTOOS_PARALLEL_PID_2=""
  KARTOOS_DASHBOARD_MODE=0
  KARTOOS_CENTRAL_PAUSE=0
  KARTOOS_CONCURRENT_MODE=0
  export KARTOOS_DASHBOARD_MODE KARTOOS_CENTRAL_PAUSE KARTOOS_CONCURRENT_MODE
  [[ "$rc1" -eq 0 ]] && stage_status[03_probing]=completed || stage_status[03_probing]=error
  [[ "$rc2" -eq 0 ]] && stage_status[04_crawling]=completed || stage_status[04_crawling]=error
  while IFS=$'\t' read -r id name state detail; do
    [[ -n "$id" ]] || continue
    key="${id}|${name}"
    if [[ -n "${dashboard_tools[$key]:-}" ]]; then
      dashboard_status[$key]="$state"
      dashboard_detail[$key]="$detail"
    elif [[ "${name##* }" == "$id" && -n "${stage_status[$id]:-}" ]]; then
      stage_status[$id]="$state"
    fi
  done < "$KARTOOS_UI_EVENTS_FILE"
  _draw_parallel_dashboard
  printf '\nLogs: %s | %s\n' "$stage1_log" "$stage2_log"
  if [[ -f "${KARTOOS_CTRL_DIR}/abort" || "$rc1" -eq 130 || "$rc2" -eq 130 ]]; then
    aborted=1
    return 130
  fi
  (( rc1 != 0 || rc2 != 0 )) && return 1
  return 0
}

for entry in "${stages[@]}"; do
  idx=$((idx + 1))
  IFS='|' read -r stage_script mod_name <<< "$entry"
  mod_label="${idx}/${total_stages} ${mod_name}"
  KARTOOS_CURRENT_STAGE="$mod_name"

  if [[ "$stage_script" == "04_crawling.sh" && "$parallel_done" -eq 1 ]]; then
    parallel_done=0
    continue
  fi

  if [[ "$stage_script" == "03_probing.sh" ]]; then
    KARTOOS_UI_MOD_START_MS="$(_kartoos_now_ms)"
    kartoos_ui_module_start "$mod_label" "${KARTOOS_MODE} | concurrent with 04_crawling"
    KARTOOS_IN_STAGE=1
    pair_rc=0
    _run_parallel_discovery_dependents "$@" || pair_rc=$?
    KARTOOS_IN_STAGE=0
    if [[ -f "${KARTOOS_CTRL_DIR}/abort" || "$pair_rc" -eq 130 ]]; then
      aborted=1
      kartoos_ui_module_fail "$mod_label"
      break
    elif [[ "$pair_rc" -eq 0 ]]; then
      kartoos_ui_module_done "$mod_label" "completed with crawling"
      kartoos_ui_module_done "4/${total_stages} 04_crawling"
    else
      failed_count=$((failed_count + 1))
      kartoos_ui_module_fail "$mod_label"
      kartoos_ui_module_fail "4/${total_stages} 04_crawling"
    fi
    parallel_done=1
    continue
  fi

  if [[ "$stage_script" == "06_screenshots.sh" && "$KARTOOS_NO_SCREENSHOTS" -eq 1 ]]; then
    kartoos_ui_module_skip "$mod_label"
    continue
  fi

  if [[ "$stage_script" == "07_vuln.sh" && "$KARTOOS_NO_VULN" -eq 1 ]]; then
    kartoos_ui_module_skip "$mod_label"
    continue
  fi

  kartoos_ui_module_start "$mod_label" "${KARTOOS_MODE}"
  stage_status[$mod_name]=running
  KARTOOS_IN_STAGE=1
  stage_rc=0
  KARTOOS_CURRENT_STAGE="$mod_name" "${SCRIPT_DIR}/${stage_script}" "$@" || stage_rc=$?
  KARTOOS_IN_STAGE=0

  if [[ -f "${KARTOOS_CTRL_DIR}/abort" || "$stage_rc" -eq 130 ]]; then
    aborted=1
    kartoos_ui_module_fail "$mod_label"
    break
  elif [[ "$stage_rc" -eq 0 ]]; then
    stage_status[$mod_name]=completed
    kartoos_ui_module_done "$mod_label"
  else
    stage_status[$mod_name]=error
    failed_count=$((failed_count + 1))
    kartoos_ui_module_fail "$mod_label"
  fi
done

printf '\n'
if (( aborted )); then
  kartoos_ui_module_fail "pipeline"
  exit 130
elif (( failed_count == 0 )); then
  kartoos_ui_module_done "pipeline"
else
  kartoos_ui_module_fail "pipeline"
fi
