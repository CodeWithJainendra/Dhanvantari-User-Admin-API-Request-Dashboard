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
SERVER_NPM_SCRIPT="${SERVER_NPM_SCRIPT:-start}"
AUTO_FIX_DNS="${AUTO_FIX_DNS:-false}"
DNS_SERVICE_NAME="${DNS_SERVICE_NAME:-Wi-Fi}"

SERVER_PID_FILE="$RUNTIME_DIR/server.pid"
CLIENT_PID_FILE="$RUNTIME_DIR/client.pid"
SERVER_TUNNEL_PID_FILE="$RUNTIME_DIR/server-tunnel.pid"
CLIENT_TUNNEL_PID_FILE="$RUNTIME_DIR/client-tunnel.pid"

SERVER_LOG="$RUNTIME_DIR/server.log"
CLIENT_LOG="$RUNTIME_DIR/client.log"
SERVER_TUNNEL_LOG="$RUNTIME_DIR/server-tunnel.log"
CLIENT_TUNNEL_LOG="$RUNTIME_DIR/client-tunnel.log"

OUTPUT_JSON="$RUNTIME_DIR/cloudflare-urls.json"

cleanup_on_error() {
  stop_from_pid_file "$CLIENT_TUNNEL_PID_FILE"
  stop_from_pid_file "$SERVER_TUNNEL_PID_FILE"
  stop_from_pid_file "$CLIENT_PID_FILE"
  stop_from_pid_file "$SERVER_PID_FILE"
}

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
    # Never signal pid 0 (current process group) or invalid/non-numeric values.
    if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      sleep 0.5
      if kill -0 "$pid" >/dev/null 2>&1; then
        kill -9 "$pid" >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$pid_file"
  fi
}

free_port() {
  local port="$1"
  local pids
  pids="$(lsof -ti "tcp:${port}" -sTCP:LISTEN 2>/dev/null || true)"
  if [[ -z "$pids" ]]; then
    return 0
  fi

  for pid in $pids; do
    kill "$pid" >/dev/null 2>&1 || true
  done
  sleep 0.5

  pids="$(lsof -ti "tcp:${port}" -sTCP:LISTEN 2>/dev/null || true)"
  if [[ -n "$pids" ]]; then
    for pid in $pids; do
      kill -9 "$pid" >/dev/null 2>&1 || true
    done
  fi
}

assert_pid_running() {
  local pid_file="$1"
  local label="$2"
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  if [[ -z "$pid" ]] || ! kill -0 "$pid" >/dev/null 2>&1; then
    echo "$label process is not running" >&2
    exit 1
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

wait_for_public_url() {
  local url="$1"
  local label="$2"
  local retries=90

  for _ in $(seq 1 "$retries"); do
    local code
    code="$(curl -sS -o /dev/null -w '%{http_code}' "$url" || true)"
    if [[ "$code" != "000" && "$code" != "530" ]]; then
      return 0
    fi
    sleep 1
  done

  if [[ -f "$SERVER_TUNNEL_LOG" ]] && rg -q "_v2-origintunneld|i/o timeout|Could not lookup srv records" "$SERVER_TUNNEL_LOG"; then
    cat >&2 <<EOF
Tunnel DNS resolution failed while waiting for: $url
Try:
  ./scripts/stop-cloudflare-stack.sh
  pkill -f cloudflared || true
  networksetup -setdnsservers "$DNS_SERVICE_NAME" 1.1.1.1 8.8.8.8
  ./scripts/start-cloudflare-stack.sh
EOF
  fi
  echo "$label did not become reachable: $url" >&2
  exit 1
}

dns_srv_resolves() {
  if ! command -v dig >/dev/null 2>&1; then
    return 0
  fi
  local records
  records="$(dig +short SRV _v2-origintunneld._tcp.argotunnel.com 2>/dev/null || true)"
  [[ -n "${records// /}" ]]
}

ensure_tunnel_dns_ready() {
  if dns_srv_resolves; then
    return 0
  fi

  if [[ "$AUTO_FIX_DNS" == "true" ]] && command -v networksetup >/dev/null 2>&1; then
    echo "DNS SRV lookup failed; applying fallback DNS (1.1.1.1, 8.8.8.8) on '$DNS_SERVICE_NAME'..."
    networksetup -setdnsservers "$DNS_SERVICE_NAME" 1.1.1.1 8.8.8.8 >/dev/null 2>&1 || true
    sleep 1
    if dns_srv_resolves; then
      return 0
    fi
  fi

  cat >&2 <<EOF
DNS preflight failed for Cloudflare Tunnel SRV lookup.
Run:
  networksetup -setdnsservers "$DNS_SERVICE_NAME" 1.1.1.1 8.8.8.8
Then retry:
  ./scripts/start-cloudflare-stack.sh
Or set AUTO_FIX_DNS=true to let this script attempt it automatically.
EOF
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
  free_port "$SERVER_PORT"

  nohup bash -lc "
    cd "$SERVER_DIR"
    PORT="$SERVER_PORT" CLIENT_URL="$client_origin" npm run "$SERVER_NPM_SCRIPT"
  " >"$SERVER_LOG" 2>&1 < /dev/null &

  echo $! > "$SERVER_PID_FILE"
  wait_for_port "$SERVER_PORT" "Backend"
  assert_pid_running "$SERVER_PID_FILE" "Backend"
}

start_client() {
  local api_base_url="$1"
  rm -f "$CLIENT_LOG"
  free_port "$CLIENT_PORT"

  nohup bash -lc "
    cd "$CLIENT_DIR"
    VITE_API_BASE_URL="$api_base_url" npm run dev -- --host 0.0.0.0 --port "$CLIENT_PORT" --strictPort
  " >"$CLIENT_LOG" 2>&1 < /dev/null &

  echo $! > "$CLIENT_PID_FILE"
  wait_for_port "$CLIENT_PORT" "Dashboard"
  assert_pid_running "$CLIENT_PID_FILE" "Dashboard"
}

start_tunnel() {
  local local_url="$1"
  local log_file="$2"
  local pid_file="$3"

  rm -f "$log_file"
  nohup cloudflared tunnel --protocol http2 --no-autoupdate --url "$local_url" >"$log_file" 2>&1 < /dev/null &
  echo $! > "$pid_file"
  sleep 1
  assert_pid_running "$pid_file" "Tunnel ($local_url)"
}

require_cmd cloudflared
require_cmd curl
require_cmd rg
require_cmd npm
require_cmd lsof
trap cleanup_on_error ERR

stop_from_pid_file "$CLIENT_TUNNEL_PID_FILE"
stop_from_pid_file "$SERVER_TUNNEL_PID_FILE"
stop_from_pid_file "$CLIENT_PID_FILE"
stop_from_pid_file "$SERVER_PID_FILE"
free_port "$SERVER_PORT"
free_port "$CLIENT_PORT"
# Vite can auto-shift to next port on conflict, which breaks tunnel assumptions.
free_port "$((CLIENT_PORT + 1))"
ensure_tunnel_dns_ready

start_server "http://localhost:${CLIENT_PORT}"

start_tunnel "http://127.0.0.1:${SERVER_PORT}" "$SERVER_TUNNEL_LOG" "$SERVER_TUNNEL_PID_FILE"
BACKEND_PUBLIC_URL="$(extract_trycloudflare_url "$SERVER_TUNNEL_LOG")"

start_client "$BACKEND_PUBLIC_URL"

start_tunnel "http://127.0.0.1:${CLIENT_PORT}" "$CLIENT_TUNNEL_LOG" "$CLIENT_TUNNEL_PID_FILE"
DASHBOARD_PUBLIC_URL="$(extract_trycloudflare_url "$CLIENT_TUNNEL_LOG")"

# Restart backend with real public dashboard origin for strict origin checks.
stop_from_pid_file "$SERVER_PID_FILE"
start_server "$DASHBOARD_PUBLIC_URL"

wait_for_public_url "${BACKEND_PUBLIC_URL}/health" "Backend tunnel"
wait_for_public_url "${DASHBOARD_PUBLIC_URL}" "Dashboard tunnel"
trap - ERR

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
