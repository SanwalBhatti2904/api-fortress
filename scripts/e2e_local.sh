#!/usr/bin/env bash
# Browser E2E for LOCAL TEST MODE: starts the mock + app with local_test_mode=true (via a temp
# sys config), runs e2e/local_test_mode.js, cleans up.   scripts/e2e_local.sh [bin-dir]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/build/linux-amd64}"; [ -x "$BIN/apifortress" ] || BIN="$ROOT/build"
[ -x "$BIN/apifortress" ] && [ -x "$BIN/mockapi" ] || { echo "binaries not found in $BIN (run scripts/build-linux.sh)"; exit 2; }
APP=127.0.0.1:${AF_PORT:-8421}; WORK="$(mktemp -d)"; OUT="${AF_E2E_OUT:-$ROOT/e2e-local-out}"; rm -rf "$OUT"
echo '{"local_test_mode": true}' >"$WORK/sys.config.json"
ANALYZER=(); [ -x "$BIN/apifortress-analyzer" ] && ANALYZER=(-analyzer "$BIN/apifortress-analyzer")
cleanup() { kill ${MOCK_PID:-} ${APP_PID:-} 2>/dev/null || true; rm -rf "$WORK"; }; trap cleanup EXIT
"$BIN/mockapi" >/dev/null 2>&1 & MOCK_PID=$!
"$BIN/apifortress" -open=false -addr "$APP" -data "$WORK/data" -web "$ROOT/web" -sysconfig "$WORK/sys.config.json" "${ANALYZER[@]}" >"$WORK/app.log" 2>&1 & APP_PID=$!
for i in $(seq 1 50); do curl -fs "http://$APP/api/health" >/dev/null 2>&1 && break; sleep 0.2; done
curl -fs "http://$APP/api/health" >/dev/null || { echo "app did not start"; cat "$WORK/app.log"; exit 1; }
cd "$ROOT"; NODE_PATH="${NODE_PATH:-$(npm root -g 2>/dev/null)}" node e2e/local_test_mode.js "http://$APP" "$OUT"
