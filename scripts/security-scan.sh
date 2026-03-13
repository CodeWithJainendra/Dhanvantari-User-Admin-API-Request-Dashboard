#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

fail=0

scan() {
  local label="$1"
  local pattern="$2"
  shift 2
  if rg -n --hidden --no-ignore-vcs -g '!**/.git/**' -g '!**/node_modules/**' "$pattern" "$@" >/tmp/security-scan.out 2>/dev/null; then
    echo "[security-scan] Potential ${label} detected:"
    cat /tmp/security-scan.out
    fail=1
  fi
}

scan "private-key material" "BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY" .
scan "AWS access key" "AKIA[0-9A-Z]{16}" .
scan "hardcoded encryption key assignment" "APP_ENCRYPTION_KEY\\s*=\\s*[A-Za-z0-9+/=]{20,}" . \
  -g '!server/.env.example' \
  -g '!**/*.md'

if [[ "$fail" -ne 0 ]]; then
  echo "[security-scan] FAILED"
  exit 1
fi

echo "[security-scan] OK"

