#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PYTHON_BIN="${PYTHON_BIN:-$(command -v python3 || command -v python)}"
STORAGE_DIR="${ESIGN_LOCAL_STORAGE_DIR:-/home/site/esign-data/storage}"
export ESIGN_LOCAL_STORAGE_DIR="${STORAGE_DIR}"
mkdir -p "${STORAGE_DIR}"

# Supervised background worker: runs alongside Uvicorn and automatically restarts if it stops.
# Multiple concurrent worker instances are safe because email_outbox and finalization use DB leases.
WORKER_PID=""
SUPERVISOR_PID=""

run_worker_supervisor() {
  trap 'if [ -n "${WORKER_PID}" ]; then kill "${WORKER_PID}" 2>/dev/null || true; fi; exit 0' TERM INT
  while true; do
    "${PYTHON_BIN}" -m app.worker &
    WORKER_PID=$!
    wait "${WORKER_PID}" || true
    echo "[azure-startup] background worker stopped; restarting in 3s..." >&2
    sleep 3
  done
}

run_worker_supervisor &
SUPERVISOR_PID=$!

cleanup() {
  if [ -n "${SUPERVISOR_PID}" ]; then
    kill "${SUPERVISOR_PID}" 2>/dev/null || true
    wait "${SUPERVISOR_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT TERM INT

LOG_CONFIG_ARGS=()
if [ -f "app/uvicorn_log_config.json" ]; then
  LOG_CONFIG_ARGS=(--log-config "app/uvicorn_log_config.json")
elif [ -f "/app/app/uvicorn_log_config.json" ]; then
  LOG_CONFIG_ARGS=(--log-config "/app/app/uvicorn_log_config.json")
fi

"${PYTHON_BIN}" -m uvicorn app.main:app \
  --host 0.0.0.0 \
  --port "${PORT:-8000}" \
  --no-proxy-headers \
  "${LOG_CONFIG_ARGS[@]}"
