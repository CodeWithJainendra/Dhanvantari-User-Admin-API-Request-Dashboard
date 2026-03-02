#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME_DIR="$ROOT_DIR/.runtime"

stop_from_pid_file() {
  local pid_file="$1"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      sleep 0.5
      if kill -0 "$pid" >/dev/null 2>&1; then
        kill -9 "$pid" >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$pid_file"
  fi
}

stop_from_pid_file "$RUNTIME_DIR/client-tunnel.pid"
stop_from_pid_file "$RUNTIME_DIR/server-tunnel.pid"
stop_from_pid_file "$RUNTIME_DIR/client.pid"
stop_from_pid_file "$RUNTIME_DIR/server.pid"

echo "Cloudflare stack stopped."
