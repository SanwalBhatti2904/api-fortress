#!/usr/bin/env bash
# Smoke test for LOCAL TEST MODE (sys.config.json) with hard assertions; exits non-zero on failure.
#   scripts/smoke_local.sh [bin-dir]        Needs: bash, curl, python3.
# Proves: the feature is absent when the mode is off; startup refuses unsafe configs; only loopback
# targets are accepted; only GET/HEAD/OPTIONS are sent; redirects to other services are not followed;
# global settings are untouched; the normal flow keeps all its rules.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/build/linux-amd64}"; [ -x "$BIN/apifortress" ] || BIN="$ROOT/build"
[ -x "$BIN/apifortress" ] && [ -x "$BIN/mockapi" ] || { echo "binaries not found in $BIN"; exit 2; }
PORT="${AF_PORT:-8421}"; B="http://127.0.0.1:$PORT"; WORK="$(mktemp -d)"; PASS=0; FAIL=0
cleanup() { kill ${MOCK_PID:-} ${APP_PID:-} ${P1:-} ${P2:-} 2>/dev/null; wait 2>/dev/null; rm -rf "$WORK"; }; trap cleanup EXIT
ok(){ PASS=$((PASS+1)); echo "  PASS  $1"; }; bad(){ FAIL=$((FAIL+1)); echo "  FAIL  $1${2:+ — $2}"; }
eq(){ [ "$2" = "$3" ] && ok "$1 ($2)" || bad "$1" "got '$2', want '$3'"; }
req(){ local m=$1 p=$2 d=${3:-}; shift 3 2>/dev/null || shift 2
  if [ -n "$d" ]; then CODE=$(curl -s -o "$WORK/body" -w '%{http_code}' -X "$m" -H 'Content-Type: application/json' "$@" "$B$p" -d "$d")
  else CODE=$(curl -s -o "$WORK/body" -w '%{http_code}' -X "$m" "$@" "$B$p"); fi; }
py(){ python3 -c "import sys,json; d=json.load(open('$WORK/body')); print($1)" 2>/dev/null; }
wait_run(){ for i in $(seq 1 120); do req GET /api/assessments/$1; [ "$(py "d['status']")" != running ] && return; sleep 0.25; done; }
start_app(){ "$BIN/apifortress" -open=false -addr "127.0.0.1:$PORT" -data "$WORK/data$1" -web "$ROOT/web" -sysconfig "$2" >"$WORK/app$1.log" 2>&1 & APP_PID=$!
  for i in $(seq 1 60); do curl -fs "$B/api/health" >/dev/null 2>&1 && return; sleep 0.2; done; }
stop_app(){ kill $APP_PID 2>/dev/null; wait $APP_PID 2>/dev/null; }
echo '{"local_test_mode": false}' >"$WORK/off.json"; echo '{"local_test_mode": true}' >"$WORK/on.json"

cat >"$WORK/rec.py" <<'PY'
import http.server,sys
port=int(sys.argv[1]); log=sys.argv[2]; redirect=sys.argv[3] if len(sys.argv)>3 else ""
class H(http.server.BaseHTTPRequestHandler):
    def _h(self):
        open(log,"a").write(f"{self.command} {self.path}\n")
        if redirect and self.path.startswith("/redir"):
            self.send_response(302); self.send_header("Location",redirect); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type","application/json"); self.send_header("Server","nginx/1.24.0"); self.end_headers(); self.wfile.write(b'{"ok":true}')
    do_GET=do_POST=do_PUT=do_DELETE=do_PATCH=do_OPTIONS=do_HEAD=_h
    def log_message(self,*a): pass
http.server.HTTPServer(("127.0.0.1",port),H).serve_forever()
PY
"$BIN/mockapi" >/dev/null 2>&1 & MOCK_PID=$!
: >"$WORK/probe.log"; : >"$WORK/secret.log"
python3 "$WORK/rec.py" 9555 "$WORK/probe.log" "http://127.0.0.1:9556/secret" & P1=$!
python3 "$WORK/rec.py" 9556 "$WORK/secret.log" & P2=$!
sleep 0.5

echo "== mode OFF (the default): the feature must not exist"
start_app A "$WORK/off.json"
req GET /api/meta; eq "meta.local_test_mode" "$(py "d['local_test_mode']")" False; eq "meta.version" "$(py "d['version']")" 1.2.0
req POST /api/direct-scan '{"url":"http://127.0.0.1:9319","mode":"active"}'; eq "POST /api/direct-scan -> 404" "$CODE" 404
req GET /api/direct-scan/status; eq "GET /api/direct-scan/status -> 404" "$CODE" 404
req GET /api/projects; eq "no project was created" "$(py "len(d)")" 0
stop_app

echo "== startup refusals"
"$BIN/apifortress" -open=false -addr 0.0.0.0:8497 -data "$WORK/dX" -web "$ROOT/web" -sysconfig "$WORK/on.json" >"$WORK/x.log" 2>&1; RC=$?
[ $RC -ne 0 ] && grep -q "loopback" "$WORK/x.log" && ok "non-loopback -addr refused in local test mode (exit $RC)" || bad "non-loopback bind refused" "rc=$RC $(tail -1 "$WORK/x.log")"
echo '{"local_test_mod": true}' >"$WORK/typo.json"
"$BIN/apifortress" -open=false -addr 127.0.0.1:8497 -data "$WORK/dY" -web "$ROOT/web" -sysconfig "$WORK/typo.json" >"$WORK/y.log" 2>&1; RC=$?
[ $RC -ne 0 ] && grep -q "unknown field" "$WORK/y.log" && ok "typo in sys.config.json refused (exit $RC)" || bad "typo refused" "rc=$RC"
echo '{"local_test_mode": "yes"}' >"$WORK/str.json"
"$BIN/apifortress" -open=false -addr 127.0.0.1:8497 -data "$WORK/dZ" -web "$ROOT/web" -sysconfig "$WORK/str.json" >"$WORK/z.log" 2>&1; RC=$?
[ $RC -ne 0 ] && ok "non-boolean local_test_mode refused (exit $RC)" || bad "non-boolean refused"
"$BIN/apifortress" -open=false -addr 0.0.0.0:8497 -data "$WORK/dW" -web "$ROOT/web" -sysconfig "$WORK/off.json" >"$WORK/w.log" 2>&1 & W=$!; sleep 1.2
kill -0 $W 2>/dev/null && ok "non-loopback bind is still allowed when the mode is OFF" || bad "mode-off non-loopback bind"; kill $W 2>/dev/null; wait $W 2>/dev/null

echo "== mode ON"
start_app B "$WORK/on.json"
grep -q "LOCAL TEST MODE IS ON" "$WORK/appB.log" && ok "startup banner printed" || bad "startup banner"
req GET /api/meta; eq "meta.local_test_mode" "$(py "d['local_test_mode']")" True; eq "meta.direct_scan_only_ui" "$(py "d['direct_scan_only_ui']")" True
req GET /api/direct-scan/status; eq "status endpoint exists" "$CODE" 200

echo "== every non-loopback target is rejected (and nothing is created or contacted)"
BADN=0; TOTAL=0
for t in "http://example.com" "http://8.8.8.8" "http://10.0.0.5:8080" "http://192.168.1.1" "http://172.16.0.9" "http://169.254.169.254/latest/meta-data" \
  "http://[fe80::1]/" "http://0.0.0.0:80" "http://127.0.0.1.evil.com" "http://localhost.evil.com" "http://127.0.0.1@evil.com/" "http://user:pw@127.0.0.1:80" \
  "http://2130706433" "http://0x7f.0.0.1" "ftp://127.0.0.1" "file:///etc/passwd" "http://127.0.0.1:99999" ""; do
  TOTAL=$((TOTAL+1)); req POST /api/direct-scan "{\"url\":\"$t\",\"mode\":\"active\"}"; [ "$CODE" = 403 ] || { BADN=$((BADN+1)); echo "    accepted/other: '$t' -> $CODE"; }; done
eq "rejected with 403 ($TOTAL targets)" "$BADN" 0
req GET /api/projects; eq "rejected scans created no project" "$(py "len(d)")" 0
req POST /api/direct-scan '{"url":"http://127.0.0.1:9319","mode":"bogus"}'; eq "invalid mode -> 400" "$CODE" 400
req POST /api/direct-scan '{"url":"http://127.0.0.1:9319","paths":["/a b"]}'; eq "invalid path -> 400" "$CODE" 400
req POST /api/direct-scan '{"url":"http://127.0.0.1:9319"}' -H 'Origin: http://evil.example'; eq "cross-origin direct scan blocked" "$CODE" 403
req POST /api/direct-scan '{"url":"http://127.0.0.1:9319"}' -H 'Host: evil.example:8421'; eq "foreign Host header blocked" "$CODE" 403

echo "== active direct scan of the mock: no project, target or confirmation needed"
req POST /api/direct-scan '{"url":"127.0.0.1:9319","mode":"active","paths":["/api/v1/status","/api/v1/products","/api/v1/orders","/api/v1/admin/stats","/api/v1/throttle-demo"]}'
eq "202 Accepted" "$CODE" 202; AID=$(py "d['assessment']['id']"); eq "host normalised" "$(py "d['host']")" 127.0.0.1:9319
wait_run $AID; eq "completed" "$(py "d['status']")" completed
expect_gt(){ [ "$2" -gt "$3" ] && ok "$1 ($2)" || bad "$1" "$2 <= $3"; }
expect_gt "requests were sent" "$(py "d['requests']")" 5
expect_gt "findings produced" "$(py "d['findings']")" 5
eq "audit marker local_test in config" "$(py "json.loads(d['config'])['local_test']")" True
req GET /api/settings; eq "global allow_private_networks untouched" "$(py "d['allow_private_networks']")" False
eq "global verify_tls untouched" "$(py "d['verify_tls']")" True

echo "== only safe methods; spec servers[] ignored; templates substituted"
python3 - >"$WORK/body2.json" <<'PY'
import json
p={'/items/{id}':{m:{'responses':{'200':{'description':'ok'}}} for m in ['get','post','put','delete','patch']}}
print(json.dumps({'url':'http://127.0.0.1:9555','mode':'active','spec':json.dumps({'openapi':'3.0.0','info':{'title':'m','version':'1'},'servers':[{'url':'https://evil.example'}],'paths':p})}))
PY
: >"$WORK/probe.log"
req POST /api/direct-scan "$(cat "$WORK/body2.json")"; eq "spec scan accepted" "$CODE" 202; AID2=$(py "d['assessment']['id']"); wait_run $AID2
eq "completed" "$(py "d['status']")" completed
eq "mutating requests received" "$(grep -cE '^(POST|PUT|PATCH|DELETE|TRACE|CONNECT)' "$WORK/probe.log")" 0
expect_gt "safe requests received" "$(grep -cE '^(GET|HEAD|OPTIONS)' "$WORK/probe.log")" 0
grep -q '%7B' "$WORK/probe.log" && bad "path template unresolved" || ok "path templates substituted"
req GET "/api/assessments/$AID2/findings"; eq "SCOPE-002 for the 4 skipped operations" "$(py "sum(1 for f in d if f['check_id']=='SCOPE-002')")" 4

echo "== redirects to another loopback service are never followed"
: >"$WORK/probe.log"; : >"$WORK/secret.log"
req POST /api/direct-scan '{"url":"http://127.0.0.1:9555","mode":"active","paths":["/redir"]}'; AID3=$(py "d['assessment']['id']"); wait_run $AID3
expect_gt "the scanned service was contacted" "$(wc -l <"$WORK/probe.log")" 0
eq "the redirect target (other port) was never contacted" "$(wc -l <"$WORK/secret.log")" 0

echo "== passive mode sends nothing"
: >"$WORK/probe.log"
req POST /api/direct-scan '{"url":"http://127.0.0.1:9555","paths":["/p1","/p2"]}'; eq "default mode is passive" "$(py "d['mode']")" passive; AID4=$(py "d['assessment']['id']"); wait_run $AID4
eq "passive requests sent" "$(py "d['requests']")" 0; eq "target saw nothing" "$(wc -l <"$WORK/probe.log")" 0

echo "== project reuse and the normal flow keeps its rules"
req GET /api/projects; eq "exactly one Local Test project" "$(py "[p['name'] for p in d]")" "['Local Test']"; PID=$(py "d[0]['id']")
req GET /api/projects/$PID/targets; eq "loopback hosts authorized (9319, 9555)" "$(py "len(d)")" 2
req POST /api/projects/$PID/assessments '{"mode":"active"}'; eq "normal active assessment still needs confirm:true" "$CODE" 403
req POST /api/projects/$PID/endpoints '{"host":"169.254.169.254","method":"GET","path":"/"}'; eq "metadata host still rejected (normal flow)" "$CODE" 403
req POST /api/projects/$PID/endpoints '{"host":"127.0.0.1:9777","method":"GET","path":"/"}'; eq "unauthorized loopback host still rejected (normal flow)" "$CODE" 403
stop_app
echo; echo "RESULT: $PASS passed, $FAIL failed"; [ "$FAIL" -eq 0 ]
