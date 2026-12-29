#!/usr/bin/env python3
"""Generate an OpenAPI 3 document with N GET endpoints for the mock API's bulk fixture.
   python3 scripts/gen_perf_spec.py [N=60] > spec.json"""
import json, sys
n = int(sys.argv[1]) if len(sys.argv) > 1 else 60
paths = {f"/api/v1/bulk/{i}": {"get": {"summary": f"bulk item {i}", "security": [],
         "responses": {"200": {"description": "ok"}}}} for i in range(1, n + 1)}
print(json.dumps({"openapi": "3.0.0", "info": {"title": f"Perf fixture ({n} endpoints)", "version": "1"},
                  "servers": [{"url": "http://127.0.0.1:9319"}], "paths": paths}))
