#!/usr/bin/env bash
# Performance smoke: 60-endpoint active assessment. Asserts completion < 60 s, peak RSS < 400 MB,
# /api/stats < 200 ms. Linux only (reads /proc). Prints the measured numbers.
#   scripts/perf_smoke.sh [bin-dir] [endpoint-count]
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/build/linux-amd64}"; [ -x "$BIN/apifortress" ] || BIN="$ROOT/build"
N="${2:-60}"; PORT="${AF_PORT:-8421}"; B="http://127.0.0.1:$PORT"; WORK="$(mktemp -d)"
ANALYZER=(); [ -x "$BIN/apifortress-analyzer" ] && ANALYZER=(-analyzer "$BIN/apifortress-analyzer")
cleanup() { kill ${MOCK_PID:-} ${APP_PID:-} 2>/dev/null; wait 2>/dev/null; rm -rf "$WORK"; }; trap cleanup EXIT
echo '{"local_test_mode": false}' >"$WORK/sys.off.json"
"$BIN/mockapi" >/dev/null 2>&1 & MOCK_PID=$!
"$BIN/apifortress" -open=false -addr "127.0.0.1:$PORT" -data "$WORK/data" -web "$ROOT/web" -sysconfig "$WORK/sys.off.json" "${ANALYZER[@]}" >/dev/null 2>&1 & APP_PID=$!
for i in $(seq 1 60); do curl -fs "$B/api/health" >/dev/null 2>&1 && break; sleep 0.2; done
J='Content-Type: application/json'; fail=0
j() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
curl -s -H "$J" -X PUT $B/api/settings -d '{"allow_private_networks":true,"max_requests_per_run":5000,"request_delay_ms":'"${AF_DELAY_MS:-0}"'}' >/dev/null
PID=$(curl -s -H "$J" -X POST $B/api/projects -d '{"name":"Perf","environment":"development"}' | j "d['id']")
curl -s -H "$J" -X POST $B/api/projects/$PID/targets -d '{"host":"127.0.0.1:9319"}' >/dev/null
python3 "$ROOT/scripts/gen_perf_spec.py" "$N" | python3 -c "import sys,json;print(json.dumps({'spec':sys.stdin.read()}))" >"$WORK/imp.json"
IMP=$(curl -s -H "$J" -X POST $B/api/projects/$PID/endpoints/import -d @"$WORK/imp.json" | j "d['imported']")
echo "imported endpoints : $IMP"; [ "$IMP" = "$N" ] || { echo "FAIL: expected $N endpoints"; exit 1; }
T0=$(date +%s.%N)
AID=$(curl -s -H "$J" -X POST $B/api/projects/$PID/assessments -d '{"mode":"active","confirm":true}' | j "d['id']")
while :; do S=$(curl -s $B/api/assessments/$AID | j "d['status']"); [ "$S" != running ] && break; sleep 0.25; done
DUR=$(python3 -c "print(round($(date +%s.%N)-$T0,2))")
A=$(curl -s $B/api/assessments/$AID)
REQS=$(echo "$A" | j "d['requests']"); FIND=$(echo "$A" | j "d['findings']")
PEAK_KB=$(grep VmHWM /proc/$APP_PID/status | awk '{print $2}'); PEAK_MB=$((PEAK_KB/1024))
# /api/stats latency: 30 samples
LAT=$(for i in $(seq 1 30); do curl -s -o /dev/null -w '%{time_total}\n' $B/api/stats; done | sort -n)
MAX_MS=$(echo "$LAT" | tail -1 | awk '{printf "%.1f", $1*1000}'); P50_MS=$(echo "$LAT" | sed -n 15p | awk '{printf "%.1f", $1*1000}')
echo "status             : $S"
echo "duration           : ${DUR}s   (limit 60s)"
echo "requests / findings: $REQS / $FIND"
echo "app peak RSS       : ${PEAK_MB} MB   (limit 400 MB)"
echo "/api/stats latency : p50 ${P50_MS} ms, max ${MAX_MS} ms over 30 calls with $FIND findings (limit 200 ms)"
python3 - <<PY || fail=1
import sys
ok=True
def chk(n,c):
    global ok; print(("PASS  " if c else "FAIL  ")+n); ok&=c
chk("assessment completed", "$S"=="completed")
chk("completed in < 60s", $DUR<60)
chk("peak memory < 400 MB", $PEAK_MB<400)
chk("/api/stats < 200 ms (max)", $MAX_MS<200)
sys.exit(0 if ok else 1)
PY
exit $fail
