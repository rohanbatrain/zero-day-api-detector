#!/usr/bin/env bash
# Full-project verification: compile, lint-ish checks, tests, pipeline and a
# live service + dashboard smoke test. Exits non-zero if anything fails.
#
#   ./scripts/verify_all.sh
#
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ -n "${PYTHON:-}" ]]; then
  PY="$PYTHON"
elif [[ -x .venv/bin/python ]]; then
  PY=".venv/bin/python"
else
  PY="python3"
fi

PORT="${VERIFY_PORT:-8899}"
SERVER_PID=""
PASS=0
FAIL=0
LOG_FILE="$(mktemp -t zero-day-verify.XXXXXX)"
declare -a RESULTS

step() {
  local name="$1"
  shift
  local output
  if output="$("$@" 2>&1)"; then
    RESULTS+=("PASS  $name")
    PASS=$((PASS + 1))
  else
    RESULTS+=("FAIL  $name")
    FAIL=$((FAIL + 1))
    echo "----- $name output -----"
    echo "$output" | tail -20
    echo "------------------------"
  fi
}

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
  fi
  rm -f "$LOG_FILE"
}
trap cleanup EXIT

echo "== 1/8 Python compilation =="
step "python compileall" "$PY" -m compileall -q src service stream retraining scripts deploy tests

echo "== 2/8 Lint =="
if "$PY" -m ruff --version >/dev/null 2>&1; then
  step "ruff check" "$PY" -m ruff check .
else
  RESULTS+=("SKIP  ruff check (install requirements-dev.txt)")
fi

echo "== 3/8 JavaScript syntax + UI integration =="
if command -v node >/dev/null 2>&1; then
  step "node --check dashboard/app.js" node --check dashboard/app.js
  if (cd dashboard/tests && node -e "require('jsdom')" >/dev/null 2>&1); then
    step "ui integration (jsdom)" bash -c "cd dashboard/tests && node ui_test.js"
  elif (cd dashboard/tests && npm ci --silent >/dev/null 2>&1); then
    step "ui integration (jsdom)" bash -c "cd dashboard/tests && node ui_test.js"
  else
    RESULTS+=("SKIP  ui integration (run npm ci in dashboard/tests)")
  fi
else
  RESULTS+=("SKIP  node --check (node not installed)")
  RESULTS+=("SKIP  ui integration (node not installed)")
fi

echo "== 4/8 YAML configuration =="
step "yaml parse" "$PY" -c "
import yaml
for path in ('deploy/docker-compose.yml', 'deploy/envoy/envoy.yaml'):
    with open(path) as handle:
        yaml.safe_load(handle)
print('yaml ok')
"

echo "== 5/8 Test suite =="
step "pytest" "$PY" -m pytest -q

echo "== 6/8 Offline pipeline =="
step "run_pipeline" "$PY" scripts/run_pipeline.py

echo "== 7/8 Live service + dashboard smoke =="
"$PY" -m uvicorn service.main:app --host 127.0.0.1 --port "$PORT" > "$LOG_FILE" 2>&1 &
SERVER_PID=$!
READY=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then READY=1; break; fi
  sleep 0.5
done

if [[ "$READY" == "1" ]]; then
  step "GET /ui" curl -fsS "http://127.0.0.1:$PORT/ui"
  step "GET /ui/static/app.js" curl -fsS "http://127.0.0.1:$PORT/ui/static/app.js"
  step "POST /demo/generate normal" curl -fsS -X POST "http://127.0.0.1:$PORT/demo/generate" \
    -H 'content-type: application/json' -d '{"kind":"normal"}'
  step "POST /demo/generate attack" curl -fsS -X POST "http://127.0.0.1:$PORT/demo/generate" \
    -H 'content-type: application/json' -d '{"kind":"attack","attack_type":"deep_nesting"}'
  step "POST /demo/burst" curl -fsS -X POST "http://127.0.0.1:$PORT/demo/burst" \
    -H 'content-type: application/json' -d '{"kind":"attack","attack_type":"header_stuffing","count":8}'
  step "GET /recent" curl -fsS "http://127.0.0.1:$PORT/recent?limit=5"
  step "GET /alerts" curl -fsS "http://127.0.0.1:$PORT/alerts"
  step "GET /stats" curl -fsS "http://127.0.0.1:$PORT/stats"
  step "SSE /events/stream" bash -c "curl -fsS -N --max-time 3 'http://127.0.0.1:$PORT/events/stream' | grep -m1 '^data:'"
  step "POST /admin/mode" curl -fsS -X POST "http://127.0.0.1:$PORT/admin/mode" \
    -H 'content-type: application/json' -d '{"bootstrap":true}'
else
  RESULTS+=("FAIL  live service did not become healthy")
  FAIL=$((FAIL + 1))
  tail -20 "$LOG_FILE"
fi

echo "== 8/8 Mirror load test (requires docker compose stack) =="
if curl -fsS "http://localhost:10000" >/dev/null 2>&1; then
  step "mirror_load_test" "$PY" scripts/mirror_load_test.py --normal 50 --attacks 10 --burst 20
else
  RESULTS+=("SKIP  mirror_load_test (proxy not running at :10000)")
fi

echo
echo "==================== VERIFICATION SUMMARY ===================="
for line in "${RESULTS[@]}"; do echo "  $line"; done
echo "--------------------------------------------------------------"
echo "  passed: $PASS   failed: $FAIL"
echo "=============================================================="
[[ "$FAIL" -eq 0 ]]
