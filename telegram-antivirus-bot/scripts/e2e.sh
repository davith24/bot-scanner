#!/bin/sh
# Starts the production stack in an isolated Compose project with a fake
# Telegram server, runs the end-to-end tests and removes the project again.
# Pass --keep to leave it running.
set -eu
cd "$(dirname "$0")/.."

compose() {
    docker compose -p telegram-antivirus-e2e --env-file tests/e2e/test.env \
        -f docker-compose.yml -f tests/e2e/compose.yml "$@"
}
cleanup() {
    status=$?
    [ "$status" -eq 0 ] || compose logs --tail 60 bot worker migrate signature-updater || true
    [ "${1:-}" = "--keep" ] || compose down --volumes --remove-orphans >/dev/null 2>&1
    exit "$status"
}
trap 'cleanup "${1:-}"' EXIT

compose up -d --build --wait --wait-timeout 420
PYTHON="${PYTHON:-.venv/bin/python}"
"$PYTHON" -m pytest tests/e2e -m e2e -q --timeout 300 -p no:cacheprovider
