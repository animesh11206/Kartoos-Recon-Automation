#!/usr/bin/env python3
"""Run Naabu while sampling its local metrics endpoint for live progress."""

import json
import os
import signal
import subprocess
import sys
import time
import urllib.request


def read_metrics(url):
    """Read one short-timeout snapshot from Naabu's local metrics endpoint."""
    try:
        request = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=2) as response:
            value = json.load(response)
        return value if isinstance(value, dict) else None
    except (OSError, ValueError):
        return None


def write_progress(path, metrics):
    """Convert metrics into a human-readable status line using atomic replacement."""
    if not metrics:
        return
    try:
        hosts = int(metrics.get("hosts", 0))
        with_port = int(metrics.get("hosts_with_port", 0))
        packets = int(metrics.get("packets", 0))
        total = int(metrics.get("total", 0))
        errors = int(metrics.get("errors", 0))
        percent = min(100, int(packets * 100 / total)) if total > 0 else 0
        line = (
            f"Targets: {hosts} | Hosts with open ports: {with_port} | "
            f"Probes: {packets}/{total} ({percent}%) | Errors: {errors}"
        )
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as output:
            output.write(line + "\n")
        os.replace(temporary, path)
    except (OSError, TypeError, ValueError):
        return


def main(argv):
    """Run Naabu as a child, periodically publish metrics, and forward stop signals."""
    # Naabu owns the scan; this wrapper only polls its localhost metrics endpoint
    # so the outer idle watchdog sees meaningful progress during quiet scans.
    if len(argv) < 5:
        print("usage: naabu_monitor.py PROGRESS_FILE METRICS_URL INTERVAL -- COMMAND...", file=sys.stderr)
        return 2

    progress_file, metrics_url = argv[1], argv[2]
    try:
        interval = max(1.0, float(argv[3]))
    except ValueError:
        print("invalid metrics polling interval", file=sys.stderr)
        return 2
    if argv[4] != "--" or len(argv) < 6:
        print("expected -- followed by the Naabu command", file=sys.stderr)
        return 2

    process = subprocess.Popen(argv[5:], stdout=subprocess.DEVNULL)
    stop_signal = 0

    def request_stop(signum, _frame):
        nonlocal stop_signal
        stop_signal = signum
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    try:
        while process.poll() is None and stop_signal == 0:
            write_progress(progress_file, read_metrics(metrics_url))
            time.sleep(interval)
        write_progress(progress_file, read_metrics(metrics_url))
        return 128 + stop_signal if stop_signal else (process.returncode or 0)
    finally:
        if process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                process.kill()
                process.wait()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
