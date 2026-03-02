#!/usr/bin/env bash
export PATH="/opt/homebrew/bin:$PATH"
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME_DIR="$ROOT_DIR/.runtime"
mkdir -p "$RUNTIME_DIR"

SERVER_DIR="$ROOT_DIR/server"
CLIENT_DIR="$ROOT_DIR/client"

SERVER_PORT="${SERVER_LOCAL_PORT:-4400}"
CLIENT_PORT="${CLIENT_LOCAL_PORT:-4173}"

SERVER_PID_FILE="$RUNTIME_DIR/server.pid"
CLIENT_PID_FILE="$RUNTIME_DIR/client.pid"
SERVER_TUNNEL_PID_FILE="$RUNTIME_DIR/server-tunnel.pid"
CLIENT_TUNNEL_PID_FILE="$RUNTIME_DIR/client-tunnel.pid"

SERVER_LOG="$RUNTIME_DIR/server.log"
CLIENT_LOG="$RUNTIME_DIR/client.log"
SERVER_TUNNEL_LOG="$RUNTIME_DIR/server-tunnel.log"
CLIENT_TUNNEL_LOG="$RUNTIME_DIR/client-tunnel.log"

OUTPUT_JSON="$RUNTIME_DIR/cloudflare-urls.json"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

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

wait_for_port() {
  local port="$1"
  local label="$2"
  local retries=60
  local delay=1

  for _ in $(seq 1 "$retries"); do
    if (echo >"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then
      return 0
    fi
    sleep "$delay"
  done

  echo "$label did not become ready on port: $port" >&2
  exit 1
}

extract_trycloudflare_url() {
  local log_file="$1"
  local retries=90
  local delay=1
  local url=""

  for _ in $(seq 1 "$retries"); do
    if [[ -f "$log_file" ]]; then
      url="$(rg -o "https://[a-zA-Z0-9-]+\\.trycloudflare\\.com" "$log_file" | tail -n1 || true)"
      if [[ -n "$url" ]]; then
        echo "$url"
        return 0
      fi
    fi
    sleep "$delay"
  done

  echo "Could not find trycloudflare URL in $log_file" >&2
  exit 1
}

start_server() {
  local client_origin="$1"
  rm -f "$SERVER_LOG"

  (
    cd "$SERVER_DIR"
    PORT="$SERVER_PORT" CLIENT_URL="$client_origin" npm run dev
  ) >"$SERVER_LOG" 2>&1 &

  echo $! > "$SERVER_PID_FILE"
  wait_for_port "$SERVER_PORT" "Backend"
}

start_client() {
  local api_base_url="$1"
  rm -f "$CLIENT_LOG"

  (
    cd "$CLIENT_DIR"
    VITE_API_BASE_URL="$api_base_url" npm run dev -- --host 0.0.0.0 --port "$CLIENT_PORT"
  ) >"$CLIENT_LOG" 2>&1 &

  echo $! > "$CLIENT_PID_FILE"
  wait_for_port "$CLIENT_PORT" "Dashboard"
}

start_tunnel() {
  local local_url="$1"
  local log_file="$2"
  local pid_file="$3"

  rm -f "$log_file"
  cloudflared tunnel --protocol http2 --no-autoupdate --url "$local_url" >"$log_file" 2>&1 &
  echo $! > "$pid_file"
}

require_cmd cloudflared
require_cmd curl
require_cmd rg
require_cmd npm

stop_from_pid_file "$CLIENT_TUNNEL_PID_FILE"
stop_from_pid_file "$SERVER_TUNNEL_PID_FILE"
stop_from_pid_file "$CLIENT_PID_FILE"
stop_from_pid_file "$SERVER_PID_FILE"

start_server "http://localhost:${CLIENT_PORT}"

start_tunnel "http://127.0.0.1:${SERVER_PORT}" "$SERVER_TUNNEL_LOG" "$SERVER_TUNNEL_PID_FILE"
BACKEND_PUBLIC_URL="$(extract_trycloudflare_url "$SERVER_TUNNEL_LOG")"

start_client "$BACKEND_PUBLIC_URL"

start_tunnel "http://127.0.0.1:${CLIENT_PORT}" "$CLIENT_TUNNEL_LOG" "$CLIENT_TUNNEL_PID_FILE"
DASHBOARD_PUBLIC_URL="$(extract_trycloudflare_url "$CLIENT_TUNNEL_LOG")"

# Restart backend with real public dashboard origin for strict origin checks.
stop_from_pid_file "$SERVER_PID_FILE"
start_server "$DASHBOARD_PUBLIC_URL"

cat > "$OUTPUT_JSON" <<JSON
{
  "generatedAt": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "dashboard": {
    "local": "http://127.0.0.1:${CLIENT_PORT}",
    "public": "${DASHBOARD_PUBLIC_URL}"
  },
  "backend": {
    "local": "http://127.0.0.1:${SERVER_PORT}",
    "public": "${BACKEND_PUBLIC_URL}"
  },
  "pids": {
    "server": "$(cat "$SERVER_PID_FILE")",
    "client": "$(cat "$CLIENT_PID_FILE")",
    "serverTunnel": "$(cat "$SERVER_TUNNEL_PID_FILE")",
    "clientTunnel": "$(cat "$CLIENT_TUNNEL_PID_FILE")"
  }
}
JSON

echo "Cloudflare stack is up."
echo "Dashboard: ${DASHBOARD_PUBLIC_URL}"
echo "Backend:   ${BACKEND_PUBLIC_URL}"
echo "Saved JSON: ${OUTPUT_JSON}"
