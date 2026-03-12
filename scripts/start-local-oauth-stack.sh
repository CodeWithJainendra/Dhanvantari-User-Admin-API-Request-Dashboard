#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUNTIME_DIR="$ROOT_DIR/.runtime"
mkdir -p "$RUNTIME_DIR"

SERVER_DIR="$ROOT_DIR/server"
CLIENT_DIR="$ROOT_DIR/client"
SERVER_ENV_FILE="$SERVER_DIR/.env"
SERVER_ENV_EXAMPLE="$SERVER_DIR/.env.example"

SERVER_PORT="${SERVER_LOCAL_PORT:-4000}"
CLIENT_PORT="${CLIENT_LOCAL_PORT:-5173}"
DB_PORT="${PGPORT:-5432}"
DB_HOST="${PGHOST:-127.0.0.1}"
DB_USER="${PGUSER:-$USER}"
DB_NAME="${PGDATABASE:-doctorsapp_oauth}"
OIDC_CLIENT_ID="${OIDC_CLIENT_ID:-doctorsapp-web}"
OIDC_REDIRECT_URI="${OIDC_REDIRECT_URI:-http://127.0.0.1:${CLIENT_PORT}/callback}"
OIDC_SCOPE="${OIDC_SCOPE:-openid profile email offline_access}"
AUTO_OPEN_LOGIN="${AUTO_OPEN_LOGIN:-true}"
RESET_OAUTH_STACK="${RESET_OAUTH_STACK:-false}"
GENERATED_ADMIN_PASSWORD=""

SERVER_PID_FILE="$RUNTIME_DIR/local-server.pid"
CLIENT_PID_FILE="$RUNTIME_DIR/local-client.pid"
SERVER_LOG="$RUNTIME_DIR/local-server.log"
CLIENT_LOG="$RUNTIME_DIR/local-client.log"
SUMMARY_JSON="$RUNTIME_DIR/local-stack.json"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

random_token() {
  node -e "console.log(require('crypto').randomBytes(Number(process.argv[1] || 32)).toString('base64url'))" "${1:-32}"
}

random_admin_password() {
  echo "Adm!$(random_token 12)9"
}

set_env_value() {
  local file="$1"
  local key="$2"
  local value="$3"

  if grep -qE "^${key}=" "$file"; then
    awk -v k="$key" -v v="$value" 'BEGIN{FS=OFS=\"=\"} $1==k{$0=k\"=\"v}1' "$file" > "${file}.tmp"
    mv "${file}.tmp" "$file"
  else
    printf "\n%s=%s\n" "$key" "$value" >> "$file"
  fi
}

ensure_server_env() {
  if [[ ! -f "$SERVER_ENV_FILE" ]]; then
    if [[ ! -f "$SERVER_ENV_EXAMPLE" ]]; then
      echo "Missing $SERVER_ENV_EXAMPLE" >&2
      exit 1
    fi

    cp "$SERVER_ENV_EXAMPLE" "$SERVER_ENV_FILE"
    GENERATED_ADMIN_PASSWORD="$(random_admin_password)"
    set_env_value "$SERVER_ENV_FILE" "COOKIE_SIGNING_SECRET" "$(random_token 48)"
    set_env_value "$SERVER_ENV_FILE" "FACE_AUTH_CALLBACK_SECRET" "$(random_token 24)"
    set_env_value "$SERVER_ENV_FILE" "ADMIN_DEFAULT_PASSWORD" "$GENERATED_ADMIN_PASSWORD"
    set_env_value "$SERVER_ENV_FILE" "STRICT_SESSION_BINDING" "true"
    set_env_value "$SERVER_ENV_FILE" "ALLOW_DEMO_LOGIN" "false"
  fi

  local signing_secret
  signing_secret="$(grep -E '^COOKIE_SIGNING_SECRET=' "$SERVER_ENV_FILE" | head -n1 | cut -d'=' -f2- || true)"
  if [[ -z "$signing_secret" || "$signing_secret" == "change-me-to-a-long-random-string" ]]; then
    set_env_value "$SERVER_ENV_FILE" "COOKIE_SIGNING_SECRET" "$(random_token 48)"
  fi

  if ! grep -qE '^STRICT_SESSION_BINDING=' "$SERVER_ENV_FILE"; then
    set_env_value "$SERVER_ENV_FILE" "STRICT_SESSION_BINDING" "true"
  fi
  if ! grep -qE '^ALLOW_DEMO_LOGIN=' "$SERVER_ENV_FILE"; then
    set_env_value "$SERVER_ENV_FILE" "ALLOW_DEMO_LOGIN" "false"
  fi

  local face_callback_secret
  face_callback_secret="$(grep -E '^FACE_AUTH_CALLBACK_SECRET=' "$SERVER_ENV_FILE" | head -n1 | cut -d'=' -f2- || true)"
  if [[ -z "$face_callback_secret" ]]; then
    set_env_value "$SERVER_ENV_FILE" "FACE_AUTH_CALLBACK_SECRET" "$(random_token 24)"
  fi
}

stop_from_pid_file() {
  local pid_file="$1"
  if [[ -f "$pid_file" ]]; then
    local pid
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      sleep 0.5
      if kill -0 "$pid" >/dev/null 2>&1; then
        kill -9 "$pid" >/dev/null 2>&1 || true
      fi
    fi
    rm -f "$pid_file"
  fi
}

wait_for_http() {
  local url="$1"
  local label="$2"
  local retries=90

  for _ in $(seq 1 "$retries"); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done

  echo "$label did not become ready: $url" >&2
  exit 1
}

urlencode() {
  node -e "console.log(encodeURIComponent(process.argv[1]))" "$1"
}

build_authorize_url() {
  local verifier
  local challenge
  local state
  local nonce
  verifier="$(node -e "console.log(require('crypto').randomBytes(64).toString('base64url'))")"
  challenge="$(node -e "console.log(require('crypto').createHash('sha256').update(process.argv[1]).digest('base64url'))" "$verifier")"
  state="$(node -e "console.log(require('crypto').randomBytes(16).toString('hex'))")"
  nonce="$(node -e "console.log(require('crypto').randomBytes(16).toString('hex'))")"

  local encoded_redirect
  local encoded_scope
  encoded_redirect="$(urlencode "$OIDC_REDIRECT_URI")"
  encoded_scope="$(urlencode "$OIDC_SCOPE")"

  echo "http://127.0.0.1:${SERVER_PORT}/oauth/authorize?response_type=code&client_id=${OIDC_CLIENT_ID}&redirect_uri=${encoded_redirect}&scope=${encoded_scope}&state=${state}&code_challenge=${challenge}&code_challenge_method=S256&nonce=${nonce}"
}

open_in_browser() {
  local url="$1"
  if [[ "$AUTO_OPEN_LOGIN" != "true" ]]; then
    return 0
  fi

  if command -v open >/dev/null 2>&1; then
    open "$url" >/dev/null 2>&1 || true
    return 0
  fi
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$url" >/dev/null 2>&1 || true
    return 0
  fi
}

ensure_pg_binaries_in_path() {
  if [[ -x "/opt/homebrew/opt/postgresql@16/bin/createdb" ]]; then
    export PATH="/opt/homebrew/opt/postgresql@16/bin:$PATH"
  fi
}

ensure_postgres_service() {
  ensure_pg_binaries_in_path

  if command -v pg_isready >/dev/null 2>&1 && pg_isready -h "$DB_HOST" -p "$DB_PORT" >/dev/null 2>&1; then
    return 0
  fi

  if command -v brew >/dev/null 2>&1; then
    if ! brew list postgresql@16 >/dev/null 2>&1; then
      echo "Installing PostgreSQL 16 via Homebrew..."
      brew install postgresql@16
    fi

    echo "Starting PostgreSQL service..."
    brew services start postgresql@16 >/dev/null
    ensure_pg_binaries_in_path
  fi

  require_cmd pg_isready
  if ! pg_isready -h "$DB_HOST" -p "$DB_PORT" >/dev/null 2>&1; then
    echo "PostgreSQL is not reachable at $DB_HOST:$DB_PORT" >&2
    exit 1
  fi
}

ensure_database() {
  local exists
  exists="$(psql -h "$DB_HOST" -U "$DB_USER" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'" || true)"
  if [[ "$exists" != "1" ]]; then
    createdb -h "$DB_HOST" -U "$DB_USER" "$DB_NAME"
  fi
}

install_dependencies() {
  echo "Installing server dependencies..."
  (cd "$SERVER_DIR" && npm install)
  echo "Installing client dependencies..."
  (cd "$CLIENT_DIR" && npm install)
}

migrate_and_import() {
  local database_url="postgres://${DB_USER}@${DB_HOST}:${DB_PORT}/${DB_NAME}"
  echo "Running DB migrations..."
  (
    cd "$SERVER_DIR"
    DB_MODE=postgres DATABASE_URL="$database_url" npm run db:migrate
  )

  if [[ -f "$ROOT_DIR/data/app-db.json" ]]; then
    echo "Importing file DB state..."
    local import_args=()
    if [[ "$RESET_OAUTH_STACK" == "true" ]]; then
      import_args+=(--truncate)
    fi
    (
      cd "$SERVER_DIR"
      DB_MODE=postgres DATABASE_URL="$database_url" DB_IMPORT_SOURCE="../data/app-db.json" npm run db:import-file -- "${import_args[@]}"
    )
  fi
}

start_backend() {
  local database_url="postgres://${DB_USER}@${DB_HOST}:${DB_PORT}/${DB_NAME}"
  rm -f "$SERVER_LOG"
  (
    cd "$SERVER_DIR"
    DB_MODE=postgres DATABASE_URL="$database_url" PORT="$SERVER_PORT" CLIENT_URL="http://127.0.0.1:${CLIENT_PORT}" npm run dev
  ) >"$SERVER_LOG" 2>&1 &
  echo $! > "$SERVER_PID_FILE"
  wait_for_http "http://127.0.0.1:${SERVER_PORT}/health" "Backend"
}

start_client() {
  rm -f "$CLIENT_LOG"
  (
    cd "$CLIENT_DIR"
    VITE_API_BASE_URL="http://127.0.0.1:${SERVER_PORT}" npm run dev -- --host 127.0.0.1 --port "$CLIENT_PORT"
  ) >"$CLIENT_LOG" 2>&1 &
  echo $! > "$CLIENT_PID_FILE"
  wait_for_http "http://127.0.0.1:${CLIENT_PORT}" "Client"
}

write_summary() {
  cat > "$SUMMARY_JSON" <<JSON
{
  "generatedAt": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "backend": "http://127.0.0.1:${SERVER_PORT}",
  "client": "http://127.0.0.1:${CLIENT_PORT}",
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "name": "${DB_NAME}"
  },
  "pids": {
    "server": "$(cat "$SERVER_PID_FILE")",
    "client": "$(cat "$CLIENT_PID_FILE")"
  },
  "logs": {
    "server": "${SERVER_LOG}",
    "client": "${CLIENT_LOG}"
  }
}
JSON
}

require_cmd npm
require_cmd curl
require_cmd node

stop_from_pid_file "$CLIENT_PID_FILE"
stop_from_pid_file "$SERVER_PID_FILE"

ensure_server_env
ensure_postgres_service
require_cmd psql
require_cmd createdb

install_dependencies
ensure_database
migrate_and_import
start_backend
start_client
write_summary

AUTHORIZE_URL="$(build_authorize_url)"
open_in_browser "$AUTHORIZE_URL"

echo "Local OAuth stack is up."
echo "Backend: http://127.0.0.1:${SERVER_PORT}"
echo "Client:  http://127.0.0.1:${CLIENT_PORT}"
echo "OAuth Login URL: ${AUTHORIZE_URL}"
echo "Summary: ${SUMMARY_JSON}"
if [[ -n "$GENERATED_ADMIN_PASSWORD" ]]; then
  echo "Generated admin credentials -> username: Admin | password: ${GENERATED_ADMIN_PASSWORD}"
fi
echo "Logs:"
echo "  - ${SERVER_LOG}"
echo "  - ${CLIENT_LOG}"
