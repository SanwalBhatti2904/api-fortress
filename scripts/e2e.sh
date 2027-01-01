#!/usr/bin/env bash
# Browser end-to-end test: fresh data dir, mock API + app, headless Chromium via Playwright.
#   scripts/e2e.sh [bin-dir]        (default: build/linux-amd64, falls back to ./build)
# Requires: Node.js and the `playwright` npm package with a Chromium browser (dev-time test tool only).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/build/linux-amd64}"
[ -x "$BIN/apifortress" ] || BIN="$ROOT/build"
[ -x "$BIN/apifortress" ] && [ -x "$BIN/mockapi" ] || { echo "binaries not found in $BIN (run scripts/build-linux.sh)"; exit 2; }
APP=127.0.0.1:${AF_PORT:-8421}
DATA="$(mktemp -d)"; OUT="${AF_E2E_OUT:-$ROOT/e2e-out}"; rm -rf "$OUT"
ANALYZER=""; [ -x "$BIN/apifortress-analyzer" ] && ANALYZER="-analyzer $BIN/apifortress-analyzer"
cleanup() { kill ${MOCK_PID:-} ${APP_PID:-} 2>/dev/null || true; rm -rf "$DATA"; }
trap cleanup EXIT
echo '{"local_test_mode": false}' >"$DATA/sys.off.json"
"$BIN/mockapi" >"$DATA/mock.log" 2>&1 & MOCK_PID=$!
"$BIN/apifortress" -open=false -addr "$APP" -data "$DATA/data" -web "$ROOT/web" -sysconfig "$DATA/sys.off.json" $ANALYZER >"$DATA/app.log" 2>&1 & APP_PID=$!
for i in $(seq 1 50); do curl -fs "http://$APP/api/health" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fs "http://$APP/api/health" >/dev/null || { echo "app did not start"; cat "$DATA/app.log"; exit 1; }
cd "$ROOT"
NODE_PATH="${NODE_PATH:-$(npm root -g 2>/dev/null)}" node e2e/happy_path.js "http://$APP" "$OUT"
