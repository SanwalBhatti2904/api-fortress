#!/usr/bin/env bash
# API Fortress end-to-end smoke test (curl) with HARD assertions. Exits non-zero on any failure.
#   scripts/smoke.sh [bin-dir]          default: build/linux-amd64 (falls back to ./build)
# Starts its own mock API (127.0.0.1:9319), a safety-probe logging server (127.0.0.1:9555) and the
# app (127.0.0.1:${AF_PORT:-8421}) on a throw-away data directory, walks the whole flow, cleans up.
# Needs: bash, curl, python3.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/build/linux-amd64}"; [ -x "$BIN/apifortress" ] || BIN="$ROOT/build"
[ -x "$BIN/apifortress" ] && [ -x "$BIN/mockapi" ] || { echo "binaries not found in $BIN (run scripts/build-linux.sh)"; exit 2; }
PORT="${AF_PORT:-8421}"; B="http://127.0.0.1:$PORT"
WORK="$(mktemp -d)"; PASS=0; FAIL=0
ANALYZER=(); [ -x "$BIN/apifortress-analyzer" ] && ANALYZER=(-analyzer "$BIN/apifortress-analyzer")
cleanup() { kill ${MOCK_PID:-} ${APP_PID:-} ${LOG_PID:-} 2>/dev/null; wait 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1${2:+ — $2}"; }
expect_eq() { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1" "got '$2', want '$3'"; fi; }
expect_true() { if [ "$2" = "True" ]; then ok "$1"; else bad "$1" "${3:-condition false}"; fi; }
# req METHOD PATH [JSON-BODY] [extra curl args...] -> sets CODE and BODY (file $WORK/body)
req() { local m=$1 p=$2 d=${3:-}; shift 3 2>/dev/null || shift 2
  if [ -n "$d" ]; then CODE=$(curl -s -o "$WORK/body" -w '%{http_code}' -X "$m" -H 'Content-Type: application/json' "$@" "$B$p" -d "$d")
  else CODE=$(curl -s -o "$WORK/body" -w '%{http_code}' -X "$m" "$@" "$B$p"); fi; }
py() { python3 -c "import sys,json; d=json.load(open('$WORK/body')); print($1)" 2>/dev/null; }

echo "== starting stack"
echo '{"local_test_mode": false}' >"$WORK/sys.off.json"
"$BIN/mockapi" >"$WORK/mock.log" 2>&1 & MOCK_PID=$!
python3 - >>"$WORK/probe.log" 2>&1 <<'PY' & LOG_PID=$!
import http.server,sys
class H(http.server.BaseHTTPRequestHandler):
    def _h(self):
        sys.stdout.write(f"{self.command} {self.path}\n"); sys.stdout.flush()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(b'{"ok":true}')
    do_GET=do_POST=do_PUT=do_DELETE=do_PATCH=do_OPTIONS=do_HEAD=_h
    def log_message(self,*a): pass
http.server.HTTPServer(("127.0.0.1",9555),H).serve_forever()
PY
"$BIN/apifortress" -open=false -addr "127.0.0.1:$PORT" -data "$WORK/data" -web "$ROOT/web" -sysconfig "$WORK/sys.off.json" "${ANALYZER[@]}" >"$WORK/app.log" 2>&1 & APP_PID=$!
for i in $(seq 1 60); do curl -fs "$B/api/health" >/dev/null 2>&1 && break; sleep 0.2; done

echo "== health, meta, headers"
req GET /api/health; expect_eq "GET /api/health" "$CODE" 200
expect_eq "version" "$(py "d['version']")" "1.2.0"
req GET /api/meta; expect_eq "meta privacy statement" "$(py "'no telemetry' in d['privacy']")" "True"
HDRS=$(curl -s -D - -o /dev/null "$B/api/health")
echo "$HDRS" | grep -qi "content-security-policy: .*script-src 'self'" && ok "CSP header present" || bad "CSP header present"

echo "== settings (partial update must not clobber TLS verification)"
req PUT /api/settings '{"allow_private_networks":true}'; expect_eq "PUT /api/settings" "$CODE" 200
expect_eq "verify_tls stays true" "$(py "d['verify_tls']")" "True"
expect_eq "private networks enabled" "$(py "d['allow_private_networks']")" "True"

echo "== project, target, import"
req POST /api/projects '{"name":"Smoke","environment":"development"}'; expect_eq "create project" "$CODE" 201
PID=$(py "d['id']")
req POST /api/projects/$PID/targets '{"host":"127.0.0.1:9319","note":"mock"}'; expect_eq "authorize mock target" "$CODE" 201
python3 -c "import json;print(json.dumps({'spec':open('$ROOT/samples/mock-retail-openapi.json').read()}))" >"$WORK/imp.json"
req POST /api/projects/$PID/endpoints/import "$(cat "$WORK/imp.json")"; expect_eq "import sample spec" "$CODE" 201
expect_eq "endpoints imported" "$(py "d['imported']")" 11
req GET "/api/projects/$PID/endpoints?limit=5&offset=5"; expect_eq "paged endpoints" "$CODE" 200
expect_eq "page size" "$(py "len(d['endpoints'])")" 5
expect_eq "page total" "$(py "d['total']")" 11
req GET "/api/projects/$PID/endpoints?limit=50&q=orders&method=GET"; expect_eq "filtered total (GET + 'orders')" "$(py "d['total']")" 2

echo "== boundaries"
req POST /api/projects/$PID/endpoints '{"host":"169.254.169.254","method":"GET","path":"/latest/meta-data"}'; expect_eq "cloud metadata host rejected" "$CODE" 403
req POST /api/projects/$PID/assessments '{"mode":"active"}'; expect_eq "active without confirm" "$CODE" 403
req POST /api/projects '{"name":"csrf","environment":"development"}' -H 'Origin: http://evil.example'; expect_eq "cross-origin write blocked" "$CODE" 403
req GET /api/health "" -H 'Host: evil.example:8421'; expect_eq "foreign Host header blocked" "$CODE" 403
req DELETE /api/projects/99999/targets/1; expect_eq "unknown project -> 404" "$CODE" 404

echo "== passive assessment (no requests)"
req POST /api/projects/$PID/assessments '{"mode":"passive"}'; expect_eq "start passive (202 Accepted)" "$CODE" 202
AID=$(py "d['id']")
for i in $(seq 1 60); do req GET /api/assessments/$AID; [ "$(py "d['status']")" != "running" ] && break; sleep 0.5; done
expect_eq "passive completed" "$(py "d['status']")" completed
expect_eq "passive sent 0 requests" "$(py "d['requests']")" 0

echo "== credentials (vault)"
req POST /api/vault/passphrase '{"passphrase":"smoke-test-passphrase"}'; expect_eq "unlock vault" "$CODE" 200
BEARER=$(grep -o 'const validBearer = "[^"]*"' "$ROOT/cmd/mockapi/main.go" | cut -d'"' -f2)
req POST /api/projects/$PID/secrets "{\"name\":\"Bearer token\",\"kind\":\"bearer\",\"value\":\"$BEARER\"}"; expect_eq "store bearer credential" "$CODE" 201
expect_true "hint is masked" "$(py "'*' in d['hint'] and '$BEARER' not in str(d)")"
req GET /api/projects/$PID/secrets; expect_true "secret value never listed" "$(py "'$BEARER' not in json.dumps(d)")"

echo "== active assessment"
req POST /api/projects/$PID/assessments '{"mode":"active","confirm":true}'; expect_eq "start active (202 Accepted)" "$CODE" 202
AID=$(py "d['id']"); T0=$(date +%s)
for i in $(seq 1 120); do req GET /api/assessments/$AID; [ "$(py "d['status']")" != "running" ] && break; sleep 0.5; done
expect_eq "active completed" "$(py "d['status']")" completed
expect_eq "progress 100" "$(py "int(d['progress'])")" 100
echo "        (took $(( $(date +%s) - T0 ))s)"
expect_true "requests were sent" "$(py "d['requests']>10")" "requests=$(py "d['requests']")"
CFG="$(py "d['config']")"
req GET "/api/assessments/$AID/findings"
python3 - "$WORK/body" "$BIN/apifortress-analyzer" "$CFG" >"$WORK/find.out" <<'PY'
import json,sys,os
f=json.load(open(sys.argv[1])); ids={x['check_id'] for x in f}
need={'HTTPS-001','HDR-001','RATE-001','DISC-001','METHOD-001','SCOPE-002'}
print("missing_checks="+",".join(sorted(need-ids)) if need-ids else "checks_ok")
print("scope2=%d"%sum(1 for x in f if x['check_id']=='SCOPE-002'))
print("total=%d"%len(f))
print("analyzer_tagged=%d"%sum(1 for x in f if '[Rust analyzer]' in x['evidence']))
print("analyzer_bin=%s"%("yes" if os.path.exists(sys.argv[2]) else "no"))
cfg=json.loads(sys.argv[3]).get('analyzer',{})
print("analyzer_active=%s"%cfg.get('active'))
# no secret in any finding field
print("leak=%s"%("yes" if any(os.popen("grep -o 'const validBearer = \"[^\"]*\"' cmd/mockapi/main.go").read().split('"')[1] in json.dumps(x) for x in f) else "no"))
PY
expect_eq "expected finding categories present" "$(grep -E '^(checks_ok|missing_checks)' "$WORK/find.out")" "checks_ok"
expect_eq "mutating operations skipped (POST, DELETE)" "$(sed -n 's/^scope2=//p' "$WORK/find.out")" 2
expect_eq "no bearer token inside findings" "$(sed -n 's/^leak=//p' "$WORK/find.out")" "no"
if [ "$(sed -n 's/^analyzer_bin=//p' "$WORK/find.out")" = yes ]; then
  expect_true "Rust analyzer evidence merged into findings" "$([ "$(sed -n 's/^analyzer_tagged=//p' "$WORK/find.out")" -gt 0 ] && echo True || echo False)" "none tagged"
  expect_eq "analyzer reported active" "$(sed -n 's/^analyzer_active=//p' "$WORK/find.out")" True
else echo "  SKIP  Rust analyzer checks (no analyzer binary: Go fallback in use)"; fi
req GET /api/stats
expect_true "HTTP status distribution has 2xx and 4xx" "$(py "d['http_status_dist'].get('2xx',0)>0 and d['http_status_dist'].get('4xx',0)>0")" "$(py "d['http_status_dist']")"

echo "== reports + CSV"
curl -s -o "$WORK/r.html" -w '%{http_code}' "$B/api/assessments/$AID/report/html" | grep -q 200 && ok "HTML 200" || bad "HTML 200"
grep -q "<h2>Findings" "$WORK/r.html" && grep -q "<h2>Target Scope" "$WORK/r.html" && ok "HTML has section markers" || bad "HTML section markers"
! grep -q "$BEARER" "$WORK/r.html" && ok "HTML report contains no token" || bad "HTML report leaks token"
curl -s -o "$WORK/r.pdf" "$B/api/assessments/$AID/report/pdf"
[ "$(head -c 5 "$WORK/r.pdf")" = "%PDF-" ] && tail -c 32 "$WORK/r.pdf" | grep -q "%%EOF" && [ "$(stat -c %s "$WORK/r.pdf")" -gt 2000 ] && ok "PDF is valid (%PDF- … %%EOF, $(stat -c %s "$WORK/r.pdf") bytes)" || bad "PDF validity"
if python3 -c "import pypdf" 2>/dev/null; then
  python3 - "$WORK/r.pdf" <<'PY' && ok "PDF pages all carry text; glyphs encode correctly (no '?' for dashes, no UTF-8 mojibake)" || bad "PDF per-page text check"
import sys
from pypdf import PdfReader
r=PdfReader(sys.argv[1]); assert len(r.pages)>=2, "too few pages"
for i,p in enumerate(r.pages,1):
    t=(p.extract_text() or "").strip(); assert len(t)>=40, f"page {i} looks blank"
first=r.pages[0].extract_text()
assert "Security Assessment Report" in first
assert "API Fortress ?" not in first and "\u00b4\u2022" not in first, "mis-encoded punctuation: "+first[:120]
PY
else echo "  SKIP  PDF per-page text check (pip install pypdf to enable)"; fi
curl -s -o "$WORK/r.json" "$B/api/assessments/$AID/report/json"
python3 -c "import json;d=json.load(open('$WORK/r.json'));assert isinstance(d,dict) and len(json.dumps(d))>500" 2>/dev/null && ok "JSON report parses" || bad "JSON report parses"
curl -s -o "$WORK/f.csv" -w '%{http_code} %{content_type}' "$B/api/findings/export.csv?assessment_id=$AID" >"$WORK/csv.meta"
grep -q "^200 text/csv" "$WORK/csv.meta" && ok "CSV export 200 text/csv" || bad "CSV export headers" "$(cat "$WORK/csv.meta")"
python3 - "$WORK/f.csv" "$(sed -n 's/^total=//p' "$WORK/find.out")" <<'PY' && ok "CSV parses; rows == findings" || bad "CSV rows/columns"
import csv,sys
rows=list(csv.reader(open(sys.argv[1],newline='')))
assert rows[0][:5]==['id','assessment_id','project_id','check_id','severity'], rows[0]
assert len(rows)-1==int(sys.argv[2]), (len(rows)-1, sys.argv[2])
assert all(len(r)==len(rows[0]) for r in rows)
PY

echo "== safety probe: mutating methods must never reach a target"
req POST /api/projects '{"name":"SafetyProbe","environment":"development"}'; PID2=$(py "d['id']")
req POST /api/projects/$PID2/targets '{"host":"127.0.0.1:9555"}'
python3 -c "
import json
p={'/items/{id}':{m:{'responses':{'200':{'description':'ok'}}} for m in ['get','post','put','delete','patch']}}
print(json.dumps({'spec':json.dumps({'openapi':'3.0.0','info':{'title':'m','version':'1'},'servers':[{'url':'http://127.0.0.1:9555'}],'paths':p})}))" >"$WORK/imp2.json"
req POST /api/projects/$PID2/endpoints/import "$(cat "$WORK/imp2.json")"; expect_eq "import 5-method spec" "$(py "d['imported']")" 5
: >"$WORK/probe.log"
req POST /api/projects/$PID2/assessments '{"mode":"active","confirm":true}'; AID2=$(py "d['id']")
for i in $(seq 1 60); do req GET /api/assessments/$AID2; [ "$(py "d['status']")" != "running" ] && break; sleep 0.5; done
expect_eq "safety-probe assessment completed" "$(py "d['status']")" completed
BADM=$(grep -E '^(POST|PUT|PATCH|DELETE|TRACE|CONNECT)' "$WORK/probe.log" | wc -l)
SAFEM=$(grep -E '^(GET|HEAD|OPTIONS)' "$WORK/probe.log" | wc -l)
expect_eq "mutating requests received by target" "$BADM" 0
expect_true "safe requests did reach the target ($SAFEM)" "$([ "$SAFEM" -gt 0 ] && echo True || echo False)"
grep -q '%7B' "$WORK/probe.log" && bad "path template sent unresolved" || ok "path templates substituted (/items/1)"

echo "== project scoping"
req POST /api/projects/$PID/targets '{"host":"127.0.0.1:9319"}'
req GET /api/projects/$PID/targets; TID=$(py "d[0]['id']")
req DELETE /api/projects/$PID2/targets/$TID; expect_eq "delete other project's target -> 404" "$CODE" 404
req GET /api/projects/$PID/targets; expect_true "target survived" "$(py "len(d)>=1")"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
