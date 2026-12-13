#!/usr/bin/env bash
set -euo pipefail

# The orchestrator validates one target, creates shared run/control state, and
# executes the seven stage scripts in order while keeping partial results usable.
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
KARTOOS_CENTRAL_PAUSE=0

_cleanup_orchestrator() {
  # The orchestrator owns the shared controls directory and also tears down API
  # config material if the process exits before the normal stage cleanup path.
  _kartoos_restore_pause_tty
  rm -rf -- "${KARTOOS_CTRL_DIR}"
  if declare -F cleanup_kartoos_api_configs >/dev/null 2>&1; then
    cleanup_kartoos_api_configs
  fi
}
trap '_cleanup_orchestrator' EXIT

_orchestrator_sigint() {
  # Outside a stage, interpret the two-press Ctrl+C gesture centrally; stages
  # handle the first press themselves so they can stop only the active tool.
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
for entry in "${stages[@]}"; do
  # Stages are deliberately sequential because each one enriches files that
  # later stages use as their complete target inventory.
  idx=$((idx + 1))
  IFS='|' read -r stage_script mod_name <<< "$entry"
  mod_label="${idx}/${total_stages} ${mod_name}"
  KARTOOS_CURRENT_STAGE="$mod_name"

  if [[ "$stage_script" == "06_screenshots.sh" && "$KARTOOS_NO_SCREENSHOTS" -eq 1 ]]; then
    kartoos_ui_module_skip "$mod_label"
    continue
  fi

  if [[ "$stage_script" == "07_vuln.sh" && "$KARTOOS_NO_VULN" -eq 1 ]]; then
    kartoos_ui_module_skip "$mod_label"
    continue
  fi

  kartoos_ui_module_start "$mod_label" "${KARTOOS_MODE}"
  KARTOOS_IN_STAGE=1
  stage_rc=0
  KARTOOS_CURRENT_STAGE="$mod_name" "${SCRIPT_DIR}/${stage_script}" "$@" || stage_rc=$?
  KARTOOS_IN_STAGE=0

  if [[ -f "${KARTOOS_CTRL_DIR}/abort" || "$stage_rc" -eq 130 ]]; then
    aborted=1
    kartoos_ui_module_fail "$mod_label"
    break
  elif [[ "$stage_rc" -eq 0 ]]; then
    kartoos_ui_module_done "$mod_label"
  else
    failed_count=$((failed_count + 1))
    kartoos_ui_module_fail "$mod_label"
  fi
done

# Keep the published run tree focused on artifacts with content. Empty output
# files are only useful as internal stage markers, and the pipeline has
# finished consuming those by this point.
find "$KARTOOS_RUN_DIR" -type f -empty -delete 2>/dev/null || true

printf '\n'
if (( aborted )); then
  kartoos_ui_module_fail "pipeline"
  exit 130
elif (( failed_count == 0 )); then
  kartoos_ui_module_done "pipeline"
else
  kartoos_ui_module_fail "pipeline"
  exit 1
fi
