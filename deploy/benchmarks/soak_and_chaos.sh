#!/usr/bin/env bash
# Reproducible Multi-Node Local SIGKILL Recovery Smoke Test for TrajectDB
#
# Single-crash smoke test. Spins up a live 3-Shard + Stateless Compactor + Distributed
# Coordinator cluster backed by a local file:// object store and ingests 300 synthetic spans
# serially in 15 JSON batches via /api/v1/spans/batch. Every batch receipt must report all of
# its spans ingested and none rejected; the accepted spans are recorded in accepted.json in the
# work directory. One hard SIGKILL then hits shard-1 before any flush. The script requires
# shard-1 to exit with status 137, restarts it, waits for its /readyz and flushes the
# cluster. The check compares every acknowledged span identity and selected field
# (trace_id, span_id, name, model, input_tokens, output_tokens) with what the cluster returns,
# because equal counts and averages can hide one lost span plus one duplicate, and then checks
# distributed AVG/HAVING accuracy. For repeated crashes and sustained load use
# examples/chaos_soak_72h.rs.
set -euo pipefail

BIN="${TRAJECTDB_BIN:-./target/release/trajectdb}"
WORK_DIR=""
OWNED_WORK_DIR=0
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill -TERM "$p" 2>/dev/null || true
  done
  for _ in $(seq 1 40); do
    local alive=0
    for p in "${PIDS[@]:-}"; do
      if kill -0 "$p" 2>/dev/null; then
        alive=1
        break
      fi
    done
    [[ "$alive" -eq 0 ]] && break
    sleep 0.1
  done
  for p in "${PIDS[@]:-}"; do
    kill -KILL "$p" 2>/dev/null || true
  done
  if [[ "$OWNED_WORK_DIR" -eq 1 && -n "$WORK_DIR" && "${KEEP_SOAK_DIR:-0}" != "1" ]]; then
    rm -rf "$WORK_DIR" 2>/dev/null || true
  fi
}

if [[ ! -x "$BIN" ]]; then
  echo "ERROR: TrajectDB binary not found at $BIN (run 'cargo build --release' first)" >&2
  exit 1
fi

if [[ -n "${SOAK_DIR:-}" ]]; then
  mkdir -p "$SOAK_DIR"
  WORK_DIR="$(mktemp -d "${SOAK_DIR%/}/trajectdb_soak_XXXXXX")"
else
  WORK_DIR="$(mktemp -d /tmp/trajectdb_soak_XXXXXX)"
fi
OWNED_WORK_DIR=1
trap cleanup EXIT

echo "==> Starting TrajectDB Multi-Node SIGKILL Recovery Smoke Test in $WORK_DIR"
mkdir -p "$WORK_DIR/obj" "$WORK_DIR/s0" "$WORK_DIR/s1" "$WORK_DIR/s2" "$WORK_DIR/comp_scratch"

# Pick 4 free local ports via Python
read -r P0 P1 P2 PC < <(python3 -c '
import socket
socks = []
ports = []
for _ in range(4):
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    socks.append(s)
for s in socks: s.close()
print(*ports)
')

OBJ_URI="file://$WORK_DIR/obj"

start_shard() {
  local idx="$1" port="$2"
  "$BIN" serve \
    --data "$WORK_DIR/s${idx}" \
    --node-id "soak-shard-${idx}" \
    --bind "127.0.0.1:${port}" \
    --workers 8 \
    --object-store "$OBJ_URI" \
    --object-store-prefix "soak/shard-${idx}" \
    --object-store-primary \
    --scrub-interval-secs 0 \
    >"$WORK_DIR/shard_${idx}.log" 2>&1 &
  # Run in this shell, not a $(...) subshell, so the shard stays a child that `wait` can reap.
  SHARD_PID=$!
}

start_shard 0 "$P0"
PID0=$SHARD_PID; PIDS+=("$PID0")
start_shard 1 "$P1"
PID1=$SHARD_PID; PIDS+=("$PID1")
start_shard 2 "$P2"
PID2=$SHARD_PID; PIDS+=("$PID2")

"$BIN" compactor \
  --worker-id "soak-compactor" \
  --object-store "$OBJ_URI" \
  --object-store-prefixes "soak/shard-0,soak/shard-1,soak/shard-2" \
  --scratch-dir "$WORK_DIR/comp_scratch" \
  --interval-secs 3 \
  >"$WORK_DIR/compactor.log" 2>&1 &
PIDC_COMP=$!; PIDS+=("$PIDC_COMP")

for p in "$P0" "$P1" "$P2"; do
  UP=0
  for _ in $(seq 1 200); do
    if "$BIN" healthcheck --url "http://127.0.0.1:${p}/healthz" --timeout-secs 2 >/dev/null 2>&1; then
      UP=1
      break
    fi
    sleep 0.1
  done
  if [ "$UP" -ne 1 ]; then
    echo "ERROR: shard on port ${p} failed /healthz within 20s" >&2
    exit 1
  fi
done

"$BIN" coordinator \
  --bind "127.0.0.1:${PC}" \
  --workers 16 \
  --state-dir "$WORK_DIR/coord" \
  --shards "0=http://127.0.0.1:${P0},1=http://127.0.0.1:${P1},2=http://127.0.0.1:${P2}" \
  >"$WORK_DIR/coordinator.log" 2>&1 &
PID_COORD=$!; PIDS+=("$PID_COORD")

COORD_UP=0
for _ in $(seq 1 200); do
  if "$BIN" healthcheck --url "http://127.0.0.1:${PC}/healthz" --timeout-secs 2 >/dev/null 2>&1; then
    COORD_UP=1
    break
  fi
  sleep 0.1
done
if [ "$COORD_UP" -ne 1 ]; then
  echo "ERROR: coordinator on port ${PC} failed /healthz within 20s" >&2
  cat "$WORK_DIR/coordinator.log" >&2 || true
  exit 1
fi
echo "==> Cluster LIVE: shards=[$P0,$P1,$P2], coordinator=$PC, compactor=active"

# Phase 1: Ingest 300 spans across 3 shards through Coordinator
ACKED=$(python3 - "$PC" "$WORK_DIR/accepted.json" << 'PY'
import json, sys, urllib.request, uuid
port = sys.argv[1]
accepted = []
for batch in range(15):
    spans = []
    for j in range(20):
        tid = uuid.uuid4().hex
        spans.append({
            "trace_id": tid,
            "span_id": uuid.uuid4().hex[:16],
            "name": f"soak_span_{batch}_{j}",
            "kind": "LLM",
            "model": "claude-4-sonnet" if j % 2 == 0 else "gpt-5",
            "project_id": "proj_soak",
            "input_tokens": 500 + j,
            "output_tokens": 120 + j,
            "cost_usd": 0.01 if j % 2 == 0 else 0.03,
        })
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/v1/spans/batch",
        data=json.dumps({"spans": spans}).encode(),
        headers={"Content-Type": "application/json", "Idempotency-Key": f"soak-batch-{batch}"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status in (200, 201), f"unexpected status {resp.status}"
        receipt = json.load(resp)
        assert receipt["ingested"] == len(spans) and receipt.get("rejected", 0) == 0, receipt
        accepted.extend(spans)
with open(sys.argv[2], "x") as ledger:
    json.dump(accepted, ledger)
print(len(accepted))
PY
)
echo "==> Phase 1: Acknowledged $ACKED spans across 3 shards (NO manual flush yet!)"

# Phase 2: CHAOS — hard SIGKILL shard-1 BEFORE flushing its WAL!
echo "==> Phase 2: Injecting CHAOS — SIGKILL on soak-shard-1 (pid=$PID1)!"
kill -KILL "$PID1"
status=0
wait "$PID1" 2>/dev/null || status=$?
if [[ "$status" != 137 ]]; then
  echo "ERROR: expected SIGKILL exit status 137 from soak-shard-1, got $status" >&2
  cat "$WORK_DIR/shard_1.log" >&2 || true
  exit 1
fi
# The reaped pid may be reused; keep cleanup from signalling an unrelated process.
unset 'PIDS[1]'

# Restart shard-1 and wait for WAL recovery and the local object-store mount.
start_shard 1 "$P1"
PID1=$SHARD_PID; PIDS+=("$PID1")
SHARD1_UP=0
for _ in $(seq 1 250); do
  if "$BIN" healthcheck --url "http://127.0.0.1:${P1}/readyz" --timeout-secs 2 >/dev/null 2>&1; then
    SHARD1_UP=1
    break
  fi
  sleep 0.1
done
if [ "$SHARD1_UP" -ne 1 ]; then
  echo "ERROR: soak-shard-1 failed /readyz within 25s after SIGKILL restart" >&2
  cat "$WORK_DIR/shard_1.log" >&2 || true
  exit 1
fi
echo "==> soak-shard-1 restarted cleanly from WAL + S3-primary manifest!"

# Phase 3: Flush cluster (retry briefly if coordinator health probe is still clearing shard-1 ejection),
# wait briefly for compactor, then verify ZERO data loss & exact distributed AVG+HAVING!
FLUSH_OK=0
for _ in $(seq 1 15); do
  if curl -fsS -X POST "http://127.0.0.1:${PC}/api/v1/admin/flush" -d '{}' >/dev/null 2>&1; then
    FLUSH_OK=1
    break
  fi
  sleep 0.5
done
if [ "$FLUSH_OK" -ne 1 ]; then
  curl -fsS -X POST "http://127.0.0.1:${PC}/api/v1/admin/flush" -d '{}' >/dev/null
fi
sleep 2

python3 - "$PC" "$ACKED" "$WORK_DIR/accepted.json" << 'PY'
import json, sys, urllib.request
from collections import Counter
port, expected = sys.argv[1], int(sys.argv[2])

def query(sql):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/v1/query",
        data=json.dumps({"query": sql}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())

# 1. Exact total span count == 100% of acknowledged spans (ZERO WAL loss across SIGKILL!)
tot = query("SELECT COUNT(*) AS total FROM observations")["rows"][0]["total"]
assert tot == expected, f"DATA LOSS DETECTED: expected {expected}, got {tot}"

# 2. Every acknowledged span identity and selected field comes back exactly once.
# Equal counts and averages can hide a lost span and a duplicated one.
fields = ("trace_id", "span_id", "name", "model", "input_tokens", "output_tokens")
def records(rows):
    return Counter(tuple(row[key] for key in fields) for row in rows)
with open(sys.argv[3]) as ledger:
    accepted = records(json.load(ledger))
recovered = records(query("SELECT " + ", ".join(fields) + " FROM spans")["rows"])
if accepted != recovered:
    missing = accepted - recovered
    unexpected = recovered - accepted
    raise RuntimeError(
        f"recovery mismatch: {sum(missing.values())} missing, "
        f"{sum(unexpected.values())} unexpected; "
        f"first missing={list(missing)[:3]}, first unexpected={list(unexpected)[:3]}"
    )

# 3. Exact distributed Dremel AVG + HAVING across all 3 shards!
res = query(
    "SELECT model, COUNT(*) AS cnt, AVG(cost_usd) AS avg_cost "
    "FROM observations WHERE project_id = 'proj_soak' "
    "GROUP BY model HAVING COUNT(*) >= 100 ORDER BY avg_cost DESC"
)
rows = {r["model"]: r for r in res["rows"]}
assert len(rows) == 2, f"unexpected grouped rows: {res}"
assert rows["gpt-5"]["cnt"] == 150 and abs(rows["gpt-5"]["avg_cost"] - 0.03) < 1e-6
assert rows["claude-4-sonnet"]["cnt"] == 150 and abs(rows["claude-4-sonnet"]["avg_cost"] - 0.01) < 1e-6
print(f"SIGKILL RECOVERY SMOKE TEST PASSED: {tot}/{expected} acknowledged span IDs and projected fields matched after one SIGKILL; exact distributed AVG verified!")
PY
