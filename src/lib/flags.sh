#!/usr/bin/env bash

# Shared pipeline state, terminal UI, target validation, and output layout.
# Stage scripts source this once and use the same helpers for consistent logs,
# controls, profiles, and filesystem paths.

FLAGS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=src/lib/api_env.sh
if [[ -f "${FLAGS_LIB_DIR}/api_env.sh" ]]; then
  source "${FLAGS_LIB_DIR}/api_env.sh"
fi

KARTOOS_TARGET=""
KARTOOS_MODE="standard"
KARTOOS_NO_VULN=0
KARTOOS_NO_PORTSCAN=0
KARTOOS_NO_SCREENSHOTS=0
KARTOOS_LOW_BANDWIDTH=0
KARTOOS_HELP=0

KARTOOS_CLR_RESET=""
KARTOOS_CLR_BOLD=""
KARTOOS_CLR_GREEN=""
KARTOOS_CLR_RED=""
KARTOOS_CLR_YELLOW=""
KARTOOS_CLR_CYAN=""

_kartoos_setup_colors() {
  # Keep output readable in redirected logs and honor the standard NO_COLOR
  # setting; color is enabled only for terminals or an explicit override.
  KARTOOS_CLR_RESET=""
  KARTOOS_CLR_BOLD=""
  KARTOOS_CLR_GREEN=""
  KARTOOS_CLR_RED=""
  KARTOOS_CLR_YELLOW=""
  KARTOOS_CLR_CYAN=""

  if [[ -n "${NO_COLOR:-}" ]]; then
    return 0
  fi
  if [[ -t 1 || "${KARTOOS_FORCE_COLOR:-0}" -eq 1 ]]; then
    KARTOOS_CLR_RESET=$'\033[0m'
    KARTOOS_CLR_BOLD=$'\033[1m'
    KARTOOS_CLR_GREEN=$'\033[0;32m'
    KARTOOS_CLR_RED=$'\033[0;31m'
    KARTOOS_CLR_YELLOW=$'\033[0;33m'
    KARTOOS_CLR_CYAN=$'\033[0;36m'
  fi
}

_kartoos_setup_colors

_kartoos_now_ms() {
  # Return epoch milliseconds for elapsed-time and double-Ctrl+C detection.
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local sec="${EPOCHREALTIME%.*}"
    local frac="${EPOCHREALTIME#*.}000"
    printf '%s' "$(( 10#$sec * 1000 + 10#${frac:0:3} ))"
  else
    printf '%s' "$(( SECONDS * 1000 ))"
  fi
}

_kartoos_clock() {
  # Provide a short local clock label for human-facing status lines.
  local now_clock=""
  printf -v now_clock '%(%H:%M:%S)T' -1 2>/dev/null || now_clock="$(date '+%H:%M:%S')"
  printf '%s' "$now_clock"
}

_kartoos_format_duration() {
  # Format elapsed time from a stored start timestamp without changing it.
  local start_ms="${1:-0}"
  local end_ms
  end_ms="$(_kartoos_now_ms)"
  local elapsed_ms=$(( end_ms - start_ms ))
  if (( elapsed_ms < 0 )); then
    elapsed_ms=0
  fi
  if (( elapsed_ms < 60000 )); then
    printf '%d.%ds' "$(( elapsed_ms / 1000 ))" "$(( (elapsed_ms % 1000) / 100 ))"
  else
    local total_secs=$(( elapsed_ms / 1000 ))
    local mins=$(( total_secs / 60 ))
    local secs=$(( total_secs % 60 ))
    if (( mins < 60 )); then
      printf '%dm%02ds' "$mins" "$secs"
    else
      printf '%dh%02dm%02ds' "$(( mins / 60 ))" "$(( mins % 60 ))" "$secs"
    fi
  fi
}

KARTOOS_UI_PIPE_START_MS="$(_kartoos_now_ms)"
KARTOOS_UI_MOD_START_MS=""
KARTOOS_UI_TOOL_START_MS=""
KARTOOS_UI_TOOL_LIVE=0
KARTOOS_TOOL_INTERRUPTED=0
KARTOOS_ACTIVE_TOOL=""
KARTOOS_UI_TOOL_STARTS=()
KARTOOS_UI_PARALLEL_TOOLS=()
KARTOOS_UI_PARALLEL_ROW_COUNT=0
KARTOOS_UI_PARALLEL_FINISHED=0
KARTOOS_LAST_SIGINT_MS=0
KARTOOS_CTRL_OWNER=0
KARTOOS_CURRENT_STAGE="${KARTOOS_CURRENT_STAGE:-unknown}"

_kartoos_ui_event() {
  # Append machine-readable state transitions for the optional dashboard; tabs
  # and newlines are flattened to preserve one event per line.
  [[ -n "${KARTOOS_UI_EVENTS_FILE:-}" ]] || return 0
  local state="$1" name="$2" detail="${3:-}"
  detail="${detail//$'\t'/ }"
  detail="${detail//$'\n'/ }"
  printf '%s\t%s\t%s\t%s\n' "$KARTOOS_CURRENT_STAGE" "$name" "$state" "$detail" >> "$KARTOOS_UI_EVENTS_FILE" 2>/dev/null || true
}

kartoos_cleanup_ctrl() {
  # Background command subshells inherit the owner flag. Only the process that
  # created the directory may remove the shared semaphore/control files.
  if [[ "${KARTOOS_CTRL_OWNER:-0}" -eq 1 && "${BASH_SUBSHELL:-0}" -eq 0 && -n "${KARTOOS_CTRL_DIR:-}" && -d "${KARTOOS_CTRL_DIR}" ]]; then
    rm -rf -- "${KARTOOS_CTRL_DIR}"
  fi
}

_kartoos_read_sigint_ms() {
  # Read the shared Ctrl+C timestamp from disk so sibling stage processes agree.
  if [[ -n "${KARTOOS_CTRL_DIR:-}" && -f "${KARTOOS_CTRL_DIR}/last_sigint_ms" ]]; then
    cat "${KARTOOS_CTRL_DIR}/last_sigint_ms" 2>/dev/null || printf '0'
  else
    printf '%s' "${KARTOOS_LAST_SIGINT_MS:-0}"
  fi
}

_kartoos_write_sigint_ms() {
  # Persist the latest interrupt time for the orchestrator and stage scripts.
  local ms="$1"
  KARTOOS_LAST_SIGINT_MS="$ms"
  if [[ -n "${KARTOOS_CTRL_DIR:-}" && -d "${KARTOOS_CTRL_DIR}" ]]; then
    printf '%s\n' "$ms" > "${KARTOOS_CTRL_DIR}/last_sigint_ms" 2>/dev/null || true
  fi
}

_kartoos_stage_sigint() {
  # First Ctrl+C skips the active command; a second within two seconds writes an
  # abort marker that every controlled command observes.
  local now_ms prev_ms
  now_ms="$(_kartoos_now_ms)"
  prev_ms="$(_kartoos_read_sigint_ms)"
  _kartoos_write_sigint_ms "$now_ms"

  if [[ "$prev_ms" =~ ^[0-9]+$ ]] && (( prev_ms > 0 && (now_ms - prev_ms) <= 2000 )); then
    if [[ -n "${KARTOOS_CTRL_DIR:-}" && -d "${KARTOOS_CTRL_DIR}" ]]; then
      : > "${KARTOOS_CTRL_DIR}/abort" 2>/dev/null || true
    fi
    if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
      printf '\r\033[K'
      KARTOOS_UI_TOOL_LIVE=0
    fi
    printf '%s%s[!] Pipeline aborted by user (Ctrl+C)%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_RED" "$KARTOOS_CLR_RESET"
    _kartoos_append_log "[!] Pipeline aborted by user (Ctrl+C)"
    exit 130
  fi

  KARTOOS_TOOL_INTERRUPTED=1
}

kartoos_tool_was_interrupted() {
  # Normalize the local interrupt flag and shell's conventional 130 exit code.
  local rc="${1:-0}"
  [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 || "$rc" -eq 130 ]]
}

kartoos_tool_was_timed_out() {
  # Treat watchdog TERM escalation and GNU timeout exits as timeout outcomes.
  local rc="${1:-0}"
  [[ "$rc" -eq 124 || "$rc" -eq 137 ]]
}

_kartoos_append_log() {
  # Add a timestamp to persistent run.log while keeping stdout status concise.
  if [[ -n "${KARTOOS_LOG_FILE:-}" && -w "${KARTOOS_LOG_FILE}" ]]; then
    local clock_now
    clock_now="$(_kartoos_clock)"
    printf '[%s] %s\n' "$clock_now" "$1" >> "$KARTOOS_LOG_FILE"
  fi
}

_kartoos_prune_empty_files() {
  # Remove only zero-byte placeholders from completed stage output directories.
  local output_dir
  for output_dir in "$@"; do
    [[ -d "$output_dir" ]] || continue
    find "$output_dir" -type f -empty -delete 2>/dev/null || true
  done
}

kartoos_log() {
  # Emit a component-tagged message and mirror it into the timestamped log.
  local component="$1"
  shift
  local line
  line="$(printf '[%s] %s' "$component" "$*")"
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\n'
    KARTOOS_UI_TOOL_LIVE=0
  fi
  printf '%s\n' "$line"
  _kartoos_append_log "$line"
}

kartoos_ui_module_start() {
  # Record the module transition and draw its section header unless dashboard
  # mode is consuming only structured events.
  local module_name="$1"
  local detail="${2:-}"
  _kartoos_ui_event running "$module_name" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\n'
    KARTOOS_UI_TOOL_LIVE=0
  fi
  KARTOOS_UI_MOD_START_MS="$(_kartoos_now_ms)"
  local clock_now
  clock_now="$(_kartoos_clock)"
  local title="-- [${clock_now}] ${module_name}"
  if [[ -n "$detail" ]]; then
    title="${title} | ${detail}"
  fi
  local line="${title} "
  while (( ${#line} < 64 )); do
    line="${line}-"
  done
  line="${line}--"
  printf '\n%s%s%s%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_CYAN" "$line" "$KARTOOS_CLR_RESET"
  _kartoos_append_log "$line"
}

kartoos_ui_module_done() {
  # Close a module or whole-pipeline row with elapsed time and a success event.
  local module_name="$1"
  local detail="${2:-}"
  _kartoos_ui_event completed "$module_name" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\n'
    KARTOOS_UI_TOOL_LIVE=0
  fi
  local start_ms="${KARTOOS_UI_MOD_START_MS:-$(_kartoos_now_ms)}"
  local suffix=""
  if [[ "$module_name" == "pipeline" ]]; then
    start_ms="${KARTOOS_UI_PIPE_START_MS:-$start_ms}"
    suffix=" | $(_kartoos_clock)"
  fi
  local elapsed
  elapsed="$(_kartoos_format_duration "$start_ms")"
  local text="[+] ${module_name} done"
  if [[ -n "$detail" ]]; then
    text="${text} (${detail})"
  fi
  text="${text} (${elapsed})${suffix}"
  printf '%s%s%s%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_GREEN" "$text" "$KARTOOS_CLR_RESET"
  _kartoos_append_log "$text"
}

kartoos_ui_module_fail() {
  # Close a module or whole-pipeline row with elapsed time and an error event.
  local module_name="$1"
  local detail="${2:-}"
  _kartoos_ui_event error "$module_name" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\n'
    KARTOOS_UI_TOOL_LIVE=0
  fi
  local start_ms="${KARTOOS_UI_MOD_START_MS:-$(_kartoos_now_ms)}"
  local suffix=""
  if [[ "$module_name" == "pipeline" ]]; then
    start_ms="${KARTOOS_UI_PIPE_START_MS:-$start_ms}"
    suffix=" | $(_kartoos_clock)"
  fi
  local elapsed
  elapsed="$(_kartoos_format_duration "$start_ms")"
  local text="[x] ${module_name} error"
  [[ -n "$detail" ]] && text+=" (${detail})"
  text+=" (${elapsed})${suffix}"
  printf '%s%s%s%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_RED" "$text" "$KARTOOS_CLR_RESET"
  _kartoos_append_log "$text"
}

kartoos_finish_stage() {
  # Convert a stage's collected failures into one consistent final status.
  local stage_name="$1" detail="${2:-}" failures="${3:-0}"
  if [[ ! "$failures" =~ ^[0-9]+$ ]]; then
    printf 'Error: invalid failure count for stage %s.\n' "$stage_name" >&2
    return 2
  fi
  if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
    if (( failures > 0 )); then
      kartoos_ui_module_fail "$stage_name" "${failures} tool error(s)"
    else
      kartoos_ui_module_done "$stage_name" "$detail"
    fi
  fi
  (( failures == 0 ))
}

kartoos_ui_module_skip() {
  # Record intentional skips separately from failures in both UI and dashboard.
  local module_name="$1"
  _kartoos_ui_event skipped "$module_name"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\n'
    KARTOOS_UI_TOOL_LIVE=0
  fi
  local text="[-] ${module_name} skipped"
  printf '\n%s%s%s\n' "$KARTOOS_CLR_YELLOW" "$text" "$KARTOOS_CLR_RESET"
  _kartoos_append_log "$text"
}

_kartoos_ui_finish_tool_line() {
  # Replace the active or matching parallel row when possible, otherwise print
  # a normal completion line for non-interactive logs.
  local color="$1"
  local text="$2"
  if _kartoos_ui_update_parallel_line "$color" "$text"; then
    _kartoos_append_log "$text"
    return 0
  fi
  if [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\r\033[K%s%s%s\n' "$color" "$text" "$KARTOOS_CLR_RESET"
    KARTOOS_UI_TOOL_LIVE=0
  else
    printf '%s%s%s\n' "$color" "$text" "$KARTOOS_CLR_RESET"
  fi
  _kartoos_append_log "$text"
}

kartoos_ui_parallel_reset() {
  # Clear row bookkeeping after all commands in the current parallel group end.
  KARTOOS_UI_PARALLEL_TOOLS=()
  KARTOOS_UI_PARALLEL_ROW_COUNT=0
  KARTOOS_UI_PARALLEL_FINISHED=0
}

_kartoos_ui_update_parallel_line() {
  # Redraw a tool's existing terminal row in place to avoid noisy repeated lines.
  local color="$1" text="$2" finish="${3:-1}" idx row move_up tool
  tool="${text:6:18}"
  tool="${tool%% *}"
  [[ -t 1 && ${#KARTOOS_UI_PARALLEL_TOOLS[@]} -gt 0 ]] || return 1
  for idx in "${!KARTOOS_UI_PARALLEL_TOOLS[@]}"; do
    if [[ "${KARTOOS_UI_PARALLEL_TOOLS[$idx]}" == "$tool" ]]; then
      row=$((idx + 1))
      move_up=$((KARTOOS_UI_PARALLEL_ROW_COUNT - row + 1))
      printf '\033[s\033[%dA\r\033[K%s%s%s\033[u' "$move_up" "$color" "$text" "$KARTOOS_CLR_RESET"
      if [[ "$finish" -eq 1 ]]; then
        KARTOOS_UI_PARALLEL_FINISHED=$((KARTOOS_UI_PARALLEL_FINISHED + 1))
        if (( KARTOOS_UI_PARALLEL_FINISHED >= KARTOOS_UI_PARALLEL_ROW_COUNT )); then
          kartoos_ui_parallel_reset
        fi
      fi
      return 0
    fi
  done
  return 1
}

kartoos_ui_tool_heartbeat() {
  # Refresh a long-running tool's elapsed time and append its latest useful
  # progress-file line when the tool exposes one.
  local tool="$1" elapsed_s="${2:-0}" limit_s="${3:-0}" mins secs elapsed limit_text=""
  local log_detail="${5:-1}"
  local progress_detail=""
  [[ "$elapsed_s" =~ ^[0-9]+$ ]] || elapsed_s=0
  [[ "$limit_s" =~ ^[0-9]+$ ]] || limit_s=0
  mins=$((elapsed_s / 60))
  secs=$((elapsed_s % 60))
  elapsed="${mins}m$(printf '%02d' "$secs")s"
  if (( limit_s > 0 )); then
    limit_text=" / max $((limit_s / 60))m"
  fi
  if [[ -n "${4:-}" && -s "${4}" ]]; then
    progress_detail="$(tail -n 1 -- "$4" 2>/dev/null | tr -d '\r' | sed -E 's/\x1B\[[0-9;]*[A-Za-z]//g; s/[[:space:]]+/ /g; s/^ //; s/ $//' | cut -c1-100)"
  fi
  local detail="still running (${elapsed}${limit_text})"
  [[ -n "$progress_detail" ]] && detail="${detail} | ${progress_detail}"
  _kartoos_ui_event running "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0

  local text
  if [[ -n "$progress_detail" ]]; then
    printf -v text '  [~] %-18s %s' "$tool" "$detail"
  else
    printf -v text '  [~] %-18s still running (%s%s)' "$tool" "$elapsed" "$limit_text"
  fi
  if [[ "${KARTOOS_PARALLEL_GROUP:-0}" -eq 1 && -t 1 ]]; then
    _kartoos_ui_update_parallel_line "$KARTOOS_CLR_CYAN" "$text" 0 || true
  elif [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\r\033[K%s%s%s' "$KARTOOS_CLR_CYAN" "$text" "$KARTOOS_CLR_RESET"
  else
    printf '%s%s%s\n' "$KARTOOS_CLR_CYAN" "$text" "$KARTOOS_CLR_RESET"
  fi
  if [[ "$log_detail" != "0" ]]; then
    _kartoos_append_log "$text"
  fi
}

kartoos_ui_tool_watchdog() {
  # Make an idle-watchdog stop visible as a timeout event while retaining its
  # distinct explanation from an explicit wall-clock cap.
  local tool="$1" elapsed_s="${2:-0}" idle_s="${3:-0}"
  local elapsed_m=$((elapsed_s / 60)) idle_m=$((idle_s / 60))
  local detail="no output or file progress for ${idle_m}m; stopping command after ${elapsed_m}m"
  _kartoos_ui_event timeout "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && return 0
  local text
  printf -v text '  [~] %-18s no output for %dm; stopping' "$tool" "$idle_m"
  if [[ "${KARTOOS_PARALLEL_GROUP:-0}" -eq 1 && -t 1 ]]; then
    _kartoos_ui_update_parallel_line "$KARTOOS_CLR_YELLOW" "$text" 0 || true
  elif [[ "${KARTOOS_UI_TOOL_LIVE:-0}" -eq 1 && -t 1 ]]; then
    printf '\r\033[K%s%s%s' "$KARTOOS_CLR_YELLOW" "$text" "$KARTOOS_CLR_RESET"
  else
    printf '%s%s%s\n' "$KARTOOS_CLR_YELLOW" "$text" "$KARTOOS_CLR_RESET"
  fi
  _kartoos_append_log "$text"
}

_kartoos_ui_tool_elapsed() {
  # Retrieve and remove a tool's recorded start time so repeated runs of the
  # same tool can be measured independently.
  local tool="$1" start_ms="" idx
  KARTOOS_UI_LAST_ELAPSED=""
  for ((idx = 0; idx + 1 < ${#KARTOOS_UI_TOOL_STARTS[@]}; idx += 2)); do
    if [[ "${KARTOOS_UI_TOOL_STARTS[$idx]}" == "$tool" ]]; then
      start_ms="${KARTOOS_UI_TOOL_STARTS[$((idx + 1))]}"
      KARTOOS_UI_TOOL_STARTS=("${KARTOOS_UI_TOOL_STARTS[@]:0:idx}" "${KARTOOS_UI_TOOL_STARTS[@]:$((idx + 2))}")
      break
    fi
  done
  if [[ -z "$start_ms" && "${KARTOOS_ACTIVE_TOOL:-}" == "$tool" ]]; then
    start_ms="${KARTOOS_UI_TOOL_START_MS:-}"
  fi
  if [[ "${KARTOOS_ACTIVE_TOOL:-}" == "$tool" ]]; then
    KARTOOS_ACTIVE_TOOL=""
    KARTOOS_TOOL_INTERRUPTED=0
    KARTOOS_UI_TOOL_START_MS=""
  fi
  if [[ -n "$start_ms" ]]; then
    KARTOOS_UI_LAST_ELAPSED="$(_kartoos_format_duration "$start_ms")"
  fi
}

_kartoos_ui_tool_record_start() {
  # Store one start timestamp per tool name, replacing stale entries on reruns.
  local tool="$1" start_ms="$2" idx
  for ((idx = 0; idx + 1 < ${#KARTOOS_UI_TOOL_STARTS[@]}; idx += 2)); do
    if [[ "${KARTOOS_UI_TOOL_STARTS[$idx]}" == "$tool" ]]; then
      KARTOOS_UI_TOOL_STARTS[$((idx + 1))]="$start_ms"
      return 0
    fi
  done
  KARTOOS_UI_TOOL_STARTS+=("$tool" "$start_ms")
}

kartoos_ui_tool_start() {
  # Initialize timing and announce a tool run in terminal and event output.
  local tool="$1"
  _kartoos_ui_event running "$tool"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && {
    KARTOOS_TOOL_INTERRUPTED=0
    KARTOOS_ACTIVE_TOOL="$tool"
    KARTOOS_UI_TOOL_START_MS="$(_kartoos_now_ms)"
    _kartoos_ui_tool_record_start "$tool" "$KARTOOS_UI_TOOL_START_MS"
    return 0
  }
  KARTOOS_TOOL_INTERRUPTED=0
  KARTOOS_ACTIVE_TOOL="$tool"
  KARTOOS_UI_TOOL_START_MS="$(_kartoos_now_ms)"
  _kartoos_ui_tool_record_start "$tool" "$KARTOOS_UI_TOOL_START_MS"
  local clock_now
  clock_now="$(_kartoos_clock)"
  local text
  printf -v text '  [~] %-18s looking... (%s)' "$tool" "$clock_now"
  if [[ "${KARTOOS_PARALLEL_GROUP:-0}" -eq 1 ]]; then
    KARTOOS_UI_TOOL_LIVE=0
    if [[ -t 1 ]]; then
      KARTOOS_UI_PARALLEL_ROW_COUNT=$((KARTOOS_UI_PARALLEL_ROW_COUNT + 1))
      KARTOOS_UI_PARALLEL_TOOLS+=("$tool")
      printf '%s%s%s\n' "$KARTOOS_CLR_CYAN" "$text" "$KARTOOS_CLR_RESET"
    fi
    _kartoos_append_log "$text"
    return 0
  elif [[ -t 1 ]]; then
    printf '%s%s%s' "$KARTOOS_CLR_CYAN" "$text" "$KARTOOS_CLR_RESET"
    KARTOOS_UI_TOOL_LIVE=1
  else
    printf '%s%s%s\n' "$KARTOOS_CLR_CYAN" "$text" "$KARTOOS_CLR_RESET"
    KARTOOS_UI_TOOL_LIVE=0
  fi
  _kartoos_append_log "$text"
}

kartoos_ui_tool_done() {
  # Finish a tool row, adding elapsed time while keeping its result detail.
  local tool="$1"
  local detail="${2:-done}"
  _kartoos_ui_event completed "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && {
    _kartoos_ui_tool_elapsed "$tool"
    return 0
  }
  local elapsed=""
  _kartoos_ui_tool_elapsed "$tool"
  elapsed="$KARTOOS_UI_LAST_ELAPSED"
  local msg="$detail"
  if [[ -n "$elapsed" ]]; then
    msg="${msg} (${elapsed})"
  fi
  local text
  printf -v text '  [+] %-18s %s' "$tool" "$msg"
  _kartoos_ui_finish_tool_line "$KARTOOS_CLR_GREEN" "$text"
}

kartoos_ui_tool_timeout() {
  # Report an explicit command timeout and close the tool's timing record.
  local tool="$1"
  local detail="${2:-time limit reached}"
  _kartoos_ui_event timeout "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && {
    _kartoos_ui_tool_elapsed "$tool"
    return 0
  }
  local elapsed=""
  _kartoos_ui_tool_elapsed "$tool"
  elapsed="$KARTOOS_UI_LAST_ELAPSED"
  local msg="timed out (${detail})"
  if [[ -n "$elapsed" ]]; then
    msg="${msg} (${elapsed})"
  fi
  local text
  printf -v text '  [~] %-18s %s' "$tool" "$msg"
  _kartoos_ui_finish_tool_line "$KARTOOS_CLR_YELLOW" "$text"
}

kartoos_ui_tool_fail() {
  # Report non-timeout failures without dropping the command's exit context.
  local tool="$1"
  local detail="${2:-}"
  _kartoos_ui_event error "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && {
    _kartoos_ui_tool_elapsed "$tool"
    return 0
  }
  local elapsed=""
  _kartoos_ui_tool_elapsed "$tool"
  elapsed="$KARTOOS_UI_LAST_ELAPSED"
  local msg="error"
  if [[ -n "$elapsed" ]]; then
    if [[ -n "$detail" ]]; then
      msg="error (${detail}) (${elapsed})"
    else
      msg="error (${elapsed})"
    fi
  elif [[ -n "$detail" ]]; then
    msg="error (${detail})"
  fi
  local text
  printf -v text '  [x] %-18s %s' "$tool" "$msg"
  _kartoos_ui_finish_tool_line "$KARTOOS_CLR_RED" "$text"
}

kartoos_ui_tool_skip() {
  # Report a deliberate skip, such as a user interrupt or missing prerequisite.
  local tool="$1"
  local detail="${2:-}"
  _kartoos_ui_event skipped "$tool" "$detail"
  [[ "${KARTOOS_DASHBOARD_MODE:-0}" -eq 1 ]] && {
    _kartoos_ui_tool_elapsed "$tool"
    return 0
  }
  _kartoos_ui_tool_elapsed "$tool"
  local msg="skipped"
  if [[ -n "$detail" ]]; then
    msg="skipped (${detail})"
  fi
  local text
  printf -v text '  [-] %-18s %s' "$tool" "$msg"
  _kartoos_ui_finish_tool_line "$KARTOOS_CLR_YELLOW" "$text"
}

kartoos_wait_parallel_jobs() {
  # Own keyboard input while sibling commands run, fan pause/skip markers out
  # to them, then wait until every PID has exited before the stage continues.
  local -a pids=("$@")
  local pid active keypress="" tty_state=""
  (( ${#pids[@]} > 0 )) || return 0
  KARTOOS_CENTRAL_PAUSE=1
  export KARTOOS_CENTRAL_PAUSE
  if _kartoos_has_control_tty && command -v stty >/dev/null 2>&1; then
    tty_state="$(stty -g </dev/tty 2>/dev/null || true)"
    if [[ -n "$tty_state" ]]; then
      KARTOOS_PAUSE_TTY_STATE="$tty_state"
      stty -echo -icanon min 0 time 1 </dev/tty 2>/dev/null || true
    fi
  fi
  while :; do
    active=0
    for pid in "${pids[@]}"; do
      kill -0 "$pid" 2>/dev/null && active=1
    done
    (( active )) || break

    if _kartoos_has_control_tty; then
      keypress=""
      IFS= read -r -s -n 1 -t 0.1 keypress </dev/tty || true
      if [[ "$keypress" == $'\x10' ]]; then
        if [[ -f "${KARTOOS_CTRL_DIR}/pause" ]]; then
          rm -f "${KARTOOS_CTRL_DIR}/pause"
          _kartoos_append_log "[~] Parallel commands resumed by Ctrl+P"
        else
          : > "${KARTOOS_CTRL_DIR}/pause"
          _kartoos_append_log "[~] Parallel commands paused by Ctrl+P"
        fi
      fi
    else
      sleep 0.1
    fi
    if [[ "${KARTOOS_TOOL_INTERRUPTED:-0}" -eq 1 ]]; then
      : > "${KARTOOS_CTRL_DIR}/skip-current" 2>/dev/null || true
    fi
  done
  _kartoos_restore_pause_tty
  rm -f "${KARTOOS_CTRL_DIR}/pause" "${KARTOOS_CTRL_DIR}/skip-current" 2>/dev/null || true
  KARTOOS_CENTRAL_PAUSE=0
  KARTOOS_TOOL_INTERRUPTED=0
  export KARTOOS_CENTRAL_PAUSE
}

_kartoos_banner_box_line() {
  # Keep visible banner padding aligned separately from ANSI-colored text.
  local plain="$1"
  local styled="${2:-$1}"
  local inner_w=68
  local vis_len=${#plain}
  local pad=$(( inner_w - 2 - vis_len ))
  (( pad < 0 )) && pad=0
  printf '%s║%s  %s%*s%s║%s\n' \
    "$KARTOOS_CLR_CYAN" "$KARTOOS_CLR_RESET" \
    "$styled" "$pad" "" \
    "$KARTOOS_CLR_CYAN" "$KARTOOS_CLR_RESET"
}

_kartoos_banner_wrap_kv() {
  # Split long output paths or target values across fixed-width banner rows.
  local label="$1"
  local val="$2"
  local val_color="${3:-}"
  local prefix
  printf -v prefix '%-8s: ' "$label"
  local cont_prefix="          "
  local max_chunk=56

  if (( ${#val} <= max_chunk )); then
    local plain="${prefix}${val}"
    local styled="${prefix}${val_color}${val}${KARTOOS_CLR_RESET}"
    _kartoos_banner_box_line "$plain" "$styled"
    return 0
  fi

  local first=1
  local rest="$val"
  while [[ -n "$rest" ]]; do
    local chunk="${rest:0:$max_chunk}"
    rest="${rest:$max_chunk}"
    if (( first )); then
      _kartoos_banner_box_line "${prefix}${chunk}" "${prefix}${val_color}${chunk}${KARTOOS_CLR_RESET}"
      first=0
    else
      _kartoos_banner_box_line "${cont_prefix}${chunk}" "${cont_prefix}${val_color}${chunk}${KARTOOS_CLR_RESET}"
    fi
  done
}

print_kartoos_banner() {
  # Show the chosen target, profile, switches, and output paths once at startup.
  local target_disp="${KARTOOS_TARGET:-}"
  local mode_disp="${KARTOOS_MODE:-standard}"
  local port_disp="enabled"
  local shot_disp="enabled"
  local vuln_disp="enabled"
  local out_disp="${KARTOOS_RUN_DIR:-}"
  if [[ -n "${KARTOOS_HOST_OUT:-}" && -n "$out_disp" ]]; then
    out_disp="${out_disp} (host: ${KARTOOS_HOST_OUT})"
  fi

  [[ "${KARTOOS_NO_PORTSCAN:-0}" -eq 1 ]] && port_disp="skipped"
  [[ "${KARTOOS_NO_SCREENSHOTS:-0}" -eq 1 ]] && shot_disp="skipped"
  [[ "${KARTOOS_NO_VULN:-0}" -eq 1 ]] && vuln_disp="skipped"

  printf '%s%s\n' "$KARTOOS_CLR_BOLD" "$KARTOOS_CLR_CYAN"
  cat <<'EOF'
╔════════════════════════════════════════════════════════════════════╗
║   ██╗  ██╗ █████╗ ██████╗ ████████╗ ██████╗  ██████╗ ███████╗      ║
║   ██║ ██╔╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔═══██╗██╔════╝      ║
║   █████╔╝ ███████║██████╔╝   ██║   ██║   ██║██║   ██║███████╗      ║
║   ██╔═██╗ ██╔══██║██╔══██╗   ██║   ██║   ██║██║   ██║╚════██║      ║
║   ██║  ██╗██║  ██║██║  ██║   ██║   ╚██████╔╝╚██████╔╝███████║      ║
║   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝      ║
║             Automated 7-Stage Reconnaissance Pipeline              ║
EOF
  printf '%s' "$KARTOOS_CLR_RESET"
  if [[ -n "$target_disp" ]]; then
    printf '%s╠════════════════════════════════════════════════════════════════════╣%s\n' "$KARTOOS_CLR_CYAN" "$KARTOOS_CLR_RESET"
    local mode_clr="$KARTOOS_CLR_GREEN"
    [[ "$mode_disp" == "deep" ]] && mode_clr="$KARTOOS_CLR_RED"
    [[ "$mode_disp" == "quick" ]] && mode_clr="$KARTOOS_CLR_YELLOW"

    local left_plain right_plain
    printf -v left_plain 'Target  : %s' "$target_disp"
    printf -v right_plain 'Mode : %s' "$mode_disp"
    if (( ${#left_plain} + ${#right_plain} + 4 <= 64 )); then
      local gap=$(( 64 - ${#left_plain} - ${#right_plain} ))
      local combined_plain="${left_plain}$(printf '%*s' "$gap" '')${right_plain}"
      local combined_styled="Target  : ${KARTOOS_CLR_BOLD}${target_disp}${KARTOOS_CLR_RESET}$(printf '%*s' "$gap" '')Mode : ${KARTOOS_CLR_BOLD}${mode_clr}${mode_disp}${KARTOOS_CLR_RESET}"
      _kartoos_banner_box_line "$combined_plain" "$combined_styled"
    else
      _kartoos_banner_wrap_kv "Target" "$target_disp" "$KARTOOS_CLR_BOLD"
      _kartoos_banner_wrap_kv "Mode" "$mode_disp" "${KARTOOS_CLR_BOLD}${mode_clr}"
    fi

    local mod_plain="Portscan: ${port_disp} | Screenshots: ${shot_disp} | Vuln: ${vuln_disp}"
    local port_clr="$KARTOOS_CLR_GREEN" shot_clr="$KARTOOS_CLR_GREEN" vuln_clr="$KARTOOS_CLR_GREEN"
    [[ "$port_disp" == "skipped" ]] && port_clr="$KARTOOS_CLR_YELLOW"
    [[ "$shot_disp" == "skipped" ]] && shot_clr="$KARTOOS_CLR_YELLOW"
    [[ "$vuln_disp" == "skipped" ]] && vuln_clr="$KARTOOS_CLR_YELLOW"
    local mod_styled="Portscan: ${port_clr}${port_disp}${KARTOOS_CLR_RESET} | Screenshots: ${shot_clr}${shot_disp}${KARTOOS_CLR_RESET} | Vuln: ${vuln_clr}${vuln_disp}${KARTOOS_CLR_RESET}"
    _kartoos_banner_box_line "$mod_plain" "$mod_styled"

    [[ -n "$out_disp" ]] && _kartoos_banner_wrap_kv "Output" "$out_disp" ""
  fi
  printf '%s╚════════════════════════════════════════════════════════════════════╝%s\n' "$KARTOOS_CLR_CYAN" "$KARTOOS_CLR_RESET"
  printf '%s  Controls: Ctrl+C skips | Ctrl+C twice aborts | Ctrl+P pauses/resumes%s\n' "$KARTOOS_CLR_YELLOW" "$KARTOOS_CLR_RESET"
  printf '  Parallel commands: up to 3 (2 with --low-bandwidth)\n'
}

print_kartoos_help() {
  # Display the bundled CLI reference so launchers and container runs stay in sync.
  local help_file="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/help.txt"
  if [[ -r "$help_file" ]]; then
    cat "$help_file"
  else
    printf 'Usage: kartoos <target> [OPTIONS]\nRun kartoos --help from the repository for complete help.\n'
  fi
}

_kartoos_domain_mode() {
  # Classify a Unicode/ASCII hostname before selecting its normalization path.
  local LC_ALL=C
  local domain="$1"
  local printable_ascii_re='^[!-~]+$'
  local domain_chars_re='^[A-Za-z0-9.-]+$'
  local xn_re='(^|\.)[Xx][Nn]--'

  if [[ -z "$domain" || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  if [[ "$domain" =~ $printable_ascii_re ]]; then
    if [[ ! "$domain" =~ $domain_chars_re ]]; then
      return 1
    fi
    if [[ "$domain" =~ $xn_re ]]; then
      KARTOOS_DOMAIN_KIND="idn_ascii"
    else
      KARTOOS_DOMAIN_KIND="ascii"
    fi
  else
    KARTOOS_DOMAIN_KIND="idn"
  fi
  return 0
}

_kartoos_is_valid_ascii_domain() {
  # Validate DNS label syntax and length after IDNs have been converted to ASCII.
  local LC_ALL=C
  local domain="$1"

  # Reject empty strings, overly long domains, whitespace, or malformed dot placement
  if [[ -z "$domain" || ${#domain} -gt 253 || "$domain" =~ [[:cntrl:][:space:]] ]]; then
    return 1
  fi
  if [[ "$domain" != *.* || "$domain" == .* || "$domain" == *. || "$domain" == *..* ]]; then
    return 1
  fi

  local IFS='.'
  local -a labels=()
  read -r -a labels <<< "$domain"

  if (( ${#labels[@]} < 2 )); then
    return 1
  fi

  local label
  local label_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
  local xn_label_re='^[Xx][Nn]--[A-Za-z0-9][A-Za-z0-9-]{1,57}[A-Za-z0-9]$'
  for label in "${labels[@]}"; do
    if [[ -z "$label" || ${#label} -gt 63 || ! "$label" =~ $label_re ]]; then
      return 1
    fi
    if [[ "$label" == [Xx][Nn]--* && ! "$label" =~ $xn_label_re ]]; then
      return 1
    fi
  done

  # TLD must be >= 2 letters (e.g. com, io) or punycode (xn--...)
  local tld="${labels[$((${#labels[@]} - 1))]}"
  local tld_alpha_re='^[A-Za-z]{2,63}$'
  if [[ ! "$tld" =~ $tld_alpha_re && ! "$tld" =~ $xn_label_re ]]; then
    return 1
  fi

  return 0
}

_kartoos_find_python() {
  # Locate a usable Python interpreter for IDN conversion when available.
  if command -v python3 >/dev/null 2>&1; then
    printf 'python3\n'
  elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)' >/dev/null 2>&1; then
    printf 'python\n'
  fi
}

_kartoos_lowercase_domain() {
  # Normalize case and remove a trailing root dot without altering label content.
  local domain="$1"
  local KARTOOS_DOMAIN_KIND=""
  if _kartoos_domain_mode "$domain" && [[ "$KARTOOS_DOMAIN_KIND" != "idn" ]]; then
    LC_ALL=C printf '%s' "$domain" | LC_ALL=C tr 'A-Z' 'a-z'
    return 0
  fi

  local py_cmd
  py_cmd="$(_kartoos_find_python)"
  if [[ -n "$py_cmd" ]]; then
    printf '%s' "$domain" | "$py_cmd" -c 'import sys; sys.stdout.write(sys.stdin.buffer.read().decode("utf-8").lower())'
  else
    printf '%s' "$domain" | tr '[:upper:]' '[:lower:]'
  fi
}

_kartoos_to_ascii_domain() {
  # Convert Unicode labels to IDNA form using Python's IDNA codec, with a safe
  # fallback for environments where Python is unavailable.
  local domain="$1"
  local KARTOOS_DOMAIN_KIND=""
  if _kartoos_domain_mode "$domain" && [[ "$KARTOOS_DOMAIN_KIND" != "idn" ]]; then
    LC_ALL=C printf '%s' "$domain" | LC_ALL=C tr 'A-Z' 'a-z'
    return 0
  fi

  local py_cmd
  py_cmd="$(_kartoos_find_python)"
  if [[ -n "$py_cmd" ]]; then
    printf '%s' "$domain" | "$py_cmd" -c '
import encodings.idna as idna_mod, sys
d = sys.stdin.buffer.read().decode("utf-8")
sys.stdout.write(".".join(idna_mod.ToASCII(lbl).decode("ascii").lower() for lbl in d.split(".")))
'
  else
    printf '%s' "$domain"
  fi
}

is_valid_domain() {
  # Accept ordinary DNS names and Unicode IDNs while rejecting URL/path syntax.
  local domain="$1"
  local KARTOOS_DOMAIN_KIND=""

  _kartoos_domain_mode "$domain" || return 1

  if [[ "$KARTOOS_DOMAIN_KIND" == "ascii" ]]; then
    _kartoos_is_valid_ascii_domain "$domain"
    return $?
  fi

  local py_cmd
  py_cmd="$(_kartoos_find_python)"

  if [[ -n "$py_cmd" ]]; then
    printf '%s' "$domain" | "$py_cmd" -c '
import encodings.idna as idna_mod, re, sys, unicodedata

ASCII_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
ASCII_TLD_RE = re.compile(r"^[A-Za-z]{2,63}$")

def valid_idn_chars(label):
    if not label or label[0] == "-" or label[-1] == "-":
        return False
    for i, ch in enumerate(label):
        o = ord(ch)
        if o < 0x80:
            if not (("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch == "-"):
                return False
            continue
        cat = unicodedata.category(ch)
        if i == 0 and cat[0] == "M":
            return False
        if cat[0] != "L" and cat not in ("Mn", "Mc", "Nd"):
            return False
    return True

try:
    domain = sys.stdin.buffer.read().decode("utf-8")
except UnicodeDecodeError:
    raise SystemExit(1)

if not domain or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in domain):
    raise SystemExit(1)
if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in domain:
    raise SystemExit(1)

labels = domain.split(".")
if len(labels) < 2:
    raise SystemExit(1)

ascii_labels = []
decoded_tld = ""
for idx, label in enumerate(labels):
    if not label:
        raise SystemExit(1)
    if all(ord(c) < 0x80 for c in label):
        if len(label) > 63 or not ASCII_LABEL_RE.match(label):
            raise SystemExit(1)
        lower = label.lower()
        if lower.startswith("xn--"):
            if len(lower) <= 4:
                raise SystemExit(1)
            try:
                u = idna_mod.ToUnicode(lower)
                a = idna_mod.ToASCII(u).decode("ascii").lower()
            except Exception:
                raise SystemExit(1)
            if a != lower or all(ord(c) < 0x80 for c in u) or not valid_idn_chars(u):
                raise SystemExit(1)
            if idx == len(labels) - 1:
                decoded_tld = u
        ascii_labels.append(lower)
    else:
        if label.lower().startswith("xn--") or not valid_idn_chars(label):
            raise SystemExit(1)
        try:
            a = idna_mod.ToASCII(label).decode("ascii").lower()
            u = idna_mod.ToUnicode(a)
            a2 = idna_mod.ToASCII(u).decode("ascii").lower()
        except Exception:
            raise SystemExit(1)
        if a != a2 or len(a) > 63 or not ASCII_LABEL_RE.match(a):
            raise SystemExit(1)
        if idx == len(labels) - 1:
            decoded_tld = u
        ascii_labels.append(a)

if len(".".join(ascii_labels)) > 253:
    raise SystemExit(1)

tld = ascii_labels[-1]
if tld.startswith("xn--"):
    if not decoded_tld or not any(unicodedata.category(c)[0] == "L" for c in decoded_tld):
        raise SystemExit(1)
elif not ASCII_TLD_RE.match(tld):
    raise SystemExit(1)
'
    return $?
  fi

  if [[ "$KARTOOS_DOMAIN_KIND" == "idn_ascii" ]]; then
    _kartoos_is_valid_ascii_domain "$domain"
    return $?
  fi

  return 1
}

check_target_dns() {
  # Fail early for a target that cannot resolve, avoiding a full empty scan.
  local target="$1"
  local lookup_host="${KARTOOS_TARGET_ASCII:-}"
  if [[ -z "$lookup_host" ]]; then
    lookup_host="$(_kartoos_to_ascii_domain "$target")"
  fi
  local resolved=""

  if command -v dnsx >/dev/null 2>&1; then
    resolved="$(printf '%s\n' "$lookup_host" | dnsx -silent -a -aaaa -ns -soa -retry 1 -timeout 3s 2>/dev/null || true)"
  elif command -v getent >/dev/null 2>&1; then
    resolved="$(getent hosts "$lookup_host" 2>/dev/null || true)"
  else
    return 0
  fi

  if [[ -z "$resolved" ]]; then
    if [[ "$lookup_host" != "$target" ]]; then
      kartoos_log "orchestrator" "Warning: \"${target}\" (${lookup_host}) has no resolving NS/SOA/A/AAAA records (possible typo or offline network). Continuing anyway." >&2
    else
      kartoos_log "orchestrator" "Warning: \"${target}\" has no resolving NS/SOA/A/AAAA records (possible typo or offline network). Continuing anyway." >&2
    fi
  fi
}

resolve_output_root() {
  # Resolve the requested output root relative to the caller, not this library.
  if [[ -n "${KARTOOS_OUT_ROOT:-}" ]]; then
    printf '%s\n' "$KARTOOS_OUT_ROOT"
  elif [[ -d "/output" ]]; then
    printf '/output\n'
  else
    printf '/workspace\n'
  fi
}

init_kartoos_output_tree() {
  # Create a timestamped per-target run tree and export stable paths consumed by
  # every stage, including summary and log locations.
  local target="$1"
  local no_vuln="$2"
  local mode="${3:-${KARTOOS_MODE:-standard}}"
  local no_portscan="${4:-${KARTOOS_NO_PORTSCAN:-0}}"
  local no_screenshots="${5:-${KARTOOS_NO_SCREENSHOTS:-0}}"
  local out_root
  out_root="$(resolve_output_root)"

  if [[ -e "$out_root" && ! -d "$out_root" ]]; then
    printf 'Error: Output root "%s" exists inside container and is not a directory.\n' "$out_root" >&2
    return 1
  fi

  if ! mkdir -p "$out_root" 2>/dev/null; then
    printf 'Error: Cannot create output root "%s" inside container. Check mount and Docker file-sharing permissions.\n' "$out_root" >&2
    return 1
  fi

  local timestamp="${KARTOOS_RUN_TIMESTAMP:-}"
  if [[ -z "$timestamp" ]]; then
    timestamp="$(date -u '+%Y-%m-%d_%H-%M-%S.%N')"
    if [[ "$timestamp" == *N ]]; then
      timestamp="${timestamp%.*}.$$"
    fi
  elif [[ ! "$timestamp" =~ ^[A-Za-z0-9_.-]+$ || "$timestamp" == *..* ]]; then
    printf 'Error: Invalid KARTOOS_RUN_TIMESTAMP "%s".\n' "$timestamp" >&2
    return 1
  fi

  local run_dir="${out_root}/${target}/${timestamp}"
  local recon_dir="${run_dir}/recon"
  local js_dir="${run_dir}/javascript"
  local shots_dir="${run_dir}/screenshots"
  local vuln_dir="${run_dir}/vuln-analysis"

  local -a stage_dirs=(
    "${recon_dir}/01-subdomains"
    "${recon_dir}/01-subdomains/logs"
    "${recon_dir}/02-infrastructure"
    "${recon_dir}/02-infrastructure/logs"
    "${recon_dir}/03-scans"
    "${recon_dir}/03-scans/hosts"
    "${recon_dir}/03-scans/logs"
    "${recon_dir}/04-urls"
    "${recon_dir}/04-urls/hosts"
    "${recon_dir}/04-urls/logs"
    "${recon_dir}/05-content-discovery"
    "${recon_dir}/05-content-discovery/hosts"
    "${recon_dir}/05-content-discovery/logs"
    "${recon_dir}/06-httpx"
    "${recon_dir}/06-httpx/hosts"
    "${recon_dir}/06-httpx/logs"
    "${js_dir}/beautified"
    "${js_dir}/hosts"
    "${js_dir}/logs"
  )
  if [[ "$no_screenshots" -eq 0 ]]; then
    stage_dirs+=("${shots_dir}" "${shots_dir}/hosts" "${shots_dir}/logs")
  fi
  if [[ "$no_vuln" -eq 0 ]]; then
    stage_dirs+=("${vuln_dir}" "${vuln_dir}/hosts" "${vuln_dir}/logs")
  fi

  if ! mkdir -p "${stage_dirs[@]}" 2>/dev/null; then
    printf 'Error: Unable to create output tree under "%s". Check host directory permissions and Docker file-sharing settings.\n' "$out_root" >&2
    return 1
  fi

  local log_file="${run_dir}/run.log"
  if ! : >> "$log_file" 2>/dev/null; then
    printf 'Error: Output directory "%s" is not writable from inside Docker. Check permissions or Docker file-sharing settings.\n' "$run_dir" >&2
    return 1
  fi

  export KARTOOS_OUT_ROOT="$out_root"
  export KARTOOS_RUN_DIR="$run_dir"
  export KARTOOS_RUN_TIMESTAMP="$timestamp"
  export KARTOOS_LOG_FILE="$log_file"
  export KARTOOS_ALL_SUBDOMAINS_FILE="${recon_dir}/01-subdomains/all_subdomains.txt"
  export KARTOOS_ALIVE_DNS_FILE="${recon_dir}/01-subdomains/alive_subdomains_dns.txt"
  export KARTOOS_ALIVE_HTTP_FILE="${recon_dir}/01-subdomains/alive_subdomains_http.txt"
  export KARTOOS_ALIVE_SUBDOMAINS_FILE="${recon_dir}/01-subdomains/alive_subdomains_dns.txt"
  export KARTOOS_RECON_DIR="$recon_dir"
  export KARTOOS_SUBDOMAINS_DIR="${recon_dir}/01-subdomains"
  export KARTOOS_INFRA_DIR="${recon_dir}/02-infrastructure"
  export KARTOOS_DNS_INFRA_DIR="${recon_dir}/02-infrastructure"
  export KARTOOS_DNS_DIR="${recon_dir}/02-infrastructure"
  export KARTOOS_IPS_FILE="${recon_dir}/02-infrastructure/ips.txt"
  export KARTOOS_SUBDOMAIN_IP_MAP_FILE="${recon_dir}/02-infrastructure/subdomain_ip_map.txt"
  export KARTOOS_SCANS_DIR="${recon_dir}/03-scans"
  export KARTOOS_SCREENSHOTS_DIR="$shots_dir"
  export KARTOOS_URLS_DIR="${recon_dir}/04-urls"
  export KARTOOS_CONTENT_DIR="${recon_dir}/05-content-discovery"
  export KARTOOS_HTTPX_DIR="${recon_dir}/06-httpx"
  export KARTOOS_JS_DIR="$js_dir"
  export KARTOOS_VULN_DIR="$vuln_dir"

  if declare -F init_kartoos_api_configs >/dev/null 2>&1; then
    init_kartoos_api_configs || return $?
  fi
}

parse_kartoos_flags() {
  # Parse profile/switch arguments, validate their combinations, and normalize
  # the one authorized target before any output or network activity starts.
  KARTOOS_TARGET=""
  KARTOOS_MODE="standard"
  KARTOOS_NO_VULN=0
  KARTOOS_NO_PORTSCAN=0
  KARTOOS_NO_SCREENSHOTS=0
  KARTOOS_LOW_BANDWIDTH=0
  KARTOOS_HELP=0

  local mode_set=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        KARTOOS_HELP=1
        return 0
        ;;
      --quick)
        if [[ "$mode_set" -eq 1 && "$KARTOOS_MODE" != "quick" ]]; then
          printf 'Error: --quick and --deep cannot be used together.\n' >&2
          return 1
        fi
        KARTOOS_MODE="quick"
        mode_set=1
        shift
        ;;
      --deep)
        if [[ "$mode_set" -eq 1 && "$KARTOOS_MODE" != "deep" ]]; then
          printf 'Error: --quick and --deep cannot be used together.\n' >&2
          return 1
        fi
        KARTOOS_MODE="deep"
        mode_set=1
        shift
        ;;
      --no-vuln)
        KARTOOS_NO_VULN=1
        shift
        ;;
      --no-portscan)
        KARTOOS_NO_PORTSCAN=1
        shift
        ;;
      --no-screenshots)
        KARTOOS_NO_SCREENSHOTS=1
        shift
        ;;
      --low-bandwidth)
        KARTOOS_LOW_BANDWIDTH=1
        shift
        ;;
      -*)
        printf 'Error: Unknown flag "%s". Run with -h or --help for usage.\n' "$1" >&2
        return 1
        ;;
      *)
        if [[ -n "$KARTOOS_TARGET" ]]; then
          printf 'Error: Unexpected extra argument "%s". Only one target domain is allowed.\n' "$1" >&2
          return 1
        fi
        if ! is_valid_domain "$1"; then
          printf 'Error: Invalid target "%s". Expected a valid domain name like example.com.\n' "$1" >&2
          return 1
        fi
        KARTOOS_TARGET="$(_kartoos_lowercase_domain "$1")"
        KARTOOS_TARGET_ASCII="$(_kartoos_to_ascii_domain "$1")"
        export KARTOOS_TARGET KARTOOS_TARGET_ASCII
        shift
        ;;
    esac
  done

  if [[ -z "$KARTOOS_TARGET" ]]; then
    printf 'Error: Missing target domain. Usage: kartoos <target> [OPTIONS] (or -h/--help).\n' >&2
    return 1
  fi

  export KARTOOS_MODE KARTOOS_NO_VULN KARTOOS_NO_PORTSCAN KARTOOS_NO_SCREENSHOTS
}

init_kartoos_stage() {
  # Load shared run state for a standalone stage invocation as well as the full
  # orchestrator path, then prepare that stage's result and log directories.
  local stage_name="$1"
  local stage_desc="$2"
  shift 2

  parse_kartoos_flags "$@" || return $?

  if [[ "$KARTOOS_HELP" -eq 1 ]]; then
    printf 'Usage: %s.sh <target> [--quick | --deep] [--low-bandwidth] [--no-vuln] [--no-portscan] [--no-screenshots]\n' "$stage_name"
    printf '       %s.sh -h | --help\n' "$stage_name"
    printf 'Stage: %s\n' "$stage_desc"
    printf 'Profiles: standard is the default; --quick and --deep are mutually exclusive.\n'
    exit 0
  fi

  if [[ "$stage_name" == "06_screenshots" && "$KARTOOS_NO_SCREENSHOTS" -eq 1 ]]; then
    if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
      kartoos_ui_module_skip "$stage_name" "--no-screenshots"
    fi
    exit 0
  fi

  if [[ "$stage_name" == "07_vuln" && "$KARTOOS_NO_VULN" -eq 1 ]]; then
    if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
      kartoos_ui_module_skip "$stage_name" "--no-vuln"
    fi
    exit 0
  fi

  if [[ -z "${KARTOOS_RUN_DIR:-}" ]]; then
    init_kartoos_output_tree "$KARTOOS_TARGET" "$KARTOOS_NO_VULN" "$KARTOOS_MODE" "$KARTOOS_NO_PORTSCAN" "$KARTOOS_NO_SCREENSHOTS" || return $?
  fi

  case "$stage_name" in
    01_discovery)      KARTOOS_STAGE_DIR="${KARTOOS_SUBDOMAINS_DIR}" ;;
    02_infrastructure) KARTOOS_STAGE_DIR="${KARTOOS_INFRA_DIR}" ;;
    03_probing)        KARTOOS_STAGE_DIR="${KARTOOS_SCANS_DIR}" ;;
    04_crawling)       KARTOOS_STAGE_DIR="${KARTOOS_URLS_DIR}" ;;
    05_httpx)          KARTOOS_STAGE_DIR="${KARTOOS_HTTPX_DIR}" ;;
    06_screenshots)    KARTOOS_STAGE_DIR="${KARTOOS_SCREENSHOTS_DIR}" ;;
    07_vuln)           KARTOOS_STAGE_DIR="${KARTOOS_VULN_DIR}" ;;
    *)                 KARTOOS_STAGE_DIR="${KARTOOS_RUN_DIR}/${stage_name}" ;;
  esac

  if ! mkdir -p "$KARTOOS_STAGE_DIR" 2>/dev/null; then
    printf 'Error: Unable to create stage directory "%s".\n' "$KARTOOS_STAGE_DIR" >&2
    return 1
  fi
  export KARTOOS_STAGE_DIR

  if [[ -z "${KARTOOS_CTRL_DIR:-}" ]]; then
    KARTOOS_CTRL_DIR="$(mktemp -d)"
    KARTOOS_CTRL_OWNER=1
    export KARTOOS_CTRL_DIR
  fi
  trap '_kartoos_stage_sigint' INT

  if [[ "${KARTOOS_ORCHESTRATOR:-0}" -eq 0 ]]; then
    kartoos_ui_module_start "$stage_name" "${KARTOOS_MODE}"
  fi
  _kartoos_append_log "[${stage_name}] Starting (${stage_desc}) | target=${KARTOOS_TARGET} | mode=${KARTOOS_MODE} | no_vuln=${KARTOOS_NO_VULN} | no_portscan=${KARTOOS_NO_PORTSCAN} | no_screenshots=${KARTOOS_NO_SCREENSHOTS} | out=${KARTOOS_STAGE_DIR}"
}
