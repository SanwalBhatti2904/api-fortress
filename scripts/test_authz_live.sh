#!/usr/bin/env bash
# Live authorization-boundary tests against a running API Fortress instance.
# Usage: test_authz_live.sh [base_url]     (default http://127.0.0.1:8421)
# Creates and deletes its own scratch project; assumes nothing about existing data.
B=${1:-http://127.0.0.1:8421}
fail=0
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
check() { # name, expected substring, actual
  if echo "$3" | grep -q -- "$2"; then echo "PASS: $1"; else echo "FAIL: $1 — expected /$2/, got: $3"; fail=1; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
J='Content-Type: application/json'

PID=$(curl -s -H "$J" -X POST $B/api/projects -d '{"name":"authz-test","environment":"development"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['id'])") \
  || { echo "FAIL: could not create scratch project"; exit 1; }

# 1. endpoint on cloud-metadata host -> rejected
R=$(curl -s -H "$J" -X POST $B/api/projects/$PID/endpoints -d '{"host":"169.254.169.254","method":"GET","path":"/latest/meta-data"}')
check "metadata host rejected" "not in the authorized target list" "$R"

# 2. import with metadata base URL -> rejected
python3 - >"$TMP" <<'PY'
import json
spec={"openapi":"3.0.0","info":{"title":"x","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}
print(json.dumps({"spec":json.dumps(spec),"base_url":"http://169.254.169.254"}))
PY
R=$(curl -s -H "$J" -X POST $B/api/projects/$PID/endpoints/import -d @"$TMP")
check "metadata import rejected" "not in the authorized target list" "$R"

# 3. private IP -> rejected (private networks must be off for this check)
PRIV=$(curl -s $B/api/settings | python3 -c "import sys,json;print(json.load(sys.stdin)['allow_private_networks'])")
if [ "$PRIV" = "False" ]; then
  R=$(curl -s -H "$J" -X POST $B/api/projects/$PID/endpoints -d '{"host":"10.0.0.5","method":"GET","path":"/"}')
  check "private IP rejected" "not in the authorized target list" "$R"
else
  echo "SKIP: private IP check (allow_private_networks is enabled on this instance)"
fi

# 4. passive assessment on an empty project -> clear error
R=$(curl -s -H "$J" -X POST $B/api/projects/$PID/assessments -d '{"mode":"passive"}')
check "passive needs endpoints" "no endpoints" "$R"

# 5. active without confirmation -> 403 (uses the scratch project, not project 1)
R=$(curl -s -H "$J" -X POST $B/api/projects/$PID/assessments -d '{"mode":"active"}')
check "active requires confirmation" "requires explicit confirmation" "$R"

# 6. unknown project -> 404 on nested routes
check "unknown project is 404" "404" "$(code $B/api/projects/987654/targets)"

# 7. Origin/CSRF guard: cross-origin write blocked, no-Origin (curl) allowed
check "cross-origin POST blocked" "403" "$(code -H 'Origin: http://evil.example' -H "$J" -X POST $B/api/projects -d '{"name":"csrf","environment":"development"}')"
check "same-origin POST allowed" "201" "$(code -H "Origin: $B" -H "$J" -X POST $B/api/projects -d '{"name":"authz-test-2","environment":"development"}')"

# 8. DNS-rebinding guard: foreign Host header rejected
check "foreign Host header blocked" "403" "$(code -H 'Host: evil.example:8421' $B/api/health)"

# 9. CSP present
check "CSP header sent" "script-src 'self'" "$(curl -s -D - -o /dev/null $B/api/health)"

# 10. partial settings update must not disable TLS verification
BEFORE=$(curl -s $B/api/settings | python3 -c "import sys,json;print(json.load(sys.stdin)['verify_tls'])")
curl -s -H "$J" -X PUT $B/api/settings -d "{\"theme\":\"dark\"}" >/dev/null
AFTER=$(curl -s $B/api/settings | python3 -c "import sys,json;print(json.load(sys.stdin)['verify_tls'])")
check "partial settings PUT keeps verify_tls" "$BEFORE" "$AFTER"

# cleanup: remove scratch projects
for p in $(curl -s $B/api/projects | python3 -c "import sys,json;[print(p['id']) for p in json.load(sys.stdin) if p['name'].startswith('authz-test')]"); do
  curl -s -X DELETE $B/api/projects/$p >/dev/null
done
exit $fail
