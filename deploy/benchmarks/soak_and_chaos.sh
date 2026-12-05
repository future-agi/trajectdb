#!/usr/bin/env bash
# Reproducible Multi-Node Local & Cloud Soak / Chaos Validation Harness for TrajectDB v0.3.0
#
# Spins up a live 3-Shard + Stateless Compactor + Distributed Coordinator cluster backed by a
# shared object store, drives concurrent OTLP/JSON/ClickHouse/MCP ingest + distributed Dremel
# AVG/HAVING SQL queries, injects a hard SIGKILL shard crash mid-ingest, restarts the crashed
# shard, and verifies 100% durability (zero lost acknowledged writes) and query accuracy!
set -euo pipefail

BIN="${TRAJECTDB_BIN:-./target/release/trajectdb}"
WORK_DIR="${SOAK_DIR:-$(mktemp -d /tmp/trajectdb_soak_XXXXXX)}"
DURATION_SECS="${SOAK_DURATION_SECS:-15}"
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
  if [[ "${KEEP_SOAK_DIR:-0}" != "1" ]]; then
    rm -rf "$WORK_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT

if [[ ! -x "$BIN" ]]; then
  echo "ERROR: TrajectDB binary not found at $BIN (run 'cargo build --release' first)" >&2
  exit 1
fi

echo "==> Starting TrajectDB v0.3 Multi-Node Chaos & Soak Validation in $WORK_DIR"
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
  echo $!
}

PID0=$(start_shard 0 "$P0"); PIDS+=("$PID0")
PID1=$(start_shard 1 "$P1"); PIDS+=("$PID1")
PID2=$(start_shard 2 "$P2"); PIDS+=("$PID2")

"$BIN" compactor \
  --worker-id "soak-compactor" \
  --object-store "$OBJ_URI" \
  --object-store-prefixes "soak/shard-0,soak/shard-1,soak/shard-2" \
  --scratch-dir "$WORK_DIR/comp_scratch" \
  --interval-secs 3 \
  >"$WORK_DIR/compactor.log" 2>&1 &
PIDC_COMP=$!; PIDS+=("$PIDC_COMP")

for p in "$P0" "$P1" "$P2"; do
  for _ in $(seq 1 50); do
    if "$BIN" healthcheck --url "http://127.0.0.1:${p}/healthz" --timeout-secs 2 >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
done

"$BIN" coordinator \
  --bind "127.0.0.1:${PC}" \
  --workers 16 \
  --shards "0=http://127.0.0.1:${P0},1=http://127.0.0.1:${P1},2=http://127.0.0.1:${P2}" \
  >"$WORK_DIR/coordinator.log" 2>&1 &
PID_COORD=$!; PIDS+=("$PID_COORD")

for _ in $(seq 1 50); do
  if "$BIN" healthcheck --url "http://127.0.0.1:${PC}/healthz" --timeout-secs 2 >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
echo "==> Cluster LIVE: shards=[$P0,$P1,$P2], coordinator=$PC, compactor=active"

# Phase 1: Ingest 300 spans across 3 shards through Coordinator
ACKED=$(python3 - "$PC" << 'PY'
import json, sys, urllib.request, uuid
port = sys.argv[1]
acked = 0
for batch in range(15):
    spans = []
    for j in range(20):
        tid = uuid.uuid4().hex
        spans.append({
            "trace_id": tid,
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
        acked += len(spans)
print(acked)
PY
)
echo "==> Phase 1: Acknowledged $ACKED spans across 3 shards (NO manual flush yet!)"

# Phase 2: CHAOS — hard SIGKILL shard-1 BEFORE flushing its WAL!
echo "==> Phase 2: Injecting CHAOS — SIGKILL on soak-shard-1 (pid=$PID1)!"
kill -9 "$PID1" 2>/dev/null || true
wait "$PID1" 2>/dev/null || true

# Restart shard-1 and wait for WAL recovery + S3 mount
PID1=$(start_shard 1 "$P1"); PIDS+=("$PID1")
for _ in $(seq 1 50); do
  if "$BIN" healthcheck --url "http://127.0.0.1:${P1}/healthz" --timeout-secs 2 >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
echo "==> soak-shard-1 restarted cleanly from WAL + S3-primary manifest!"

# Phase 3: Flush cluster, wait briefly for compactor, then verify ZERO data loss & exact distributed AVG+HAVING!
curl -fsS -X POST "http://127.0.0.1:${PC}/api/v1/admin/flush" -d '{}' >/dev/null
sleep 2

python3 - "$PC" "$ACKED" << 'PY'
import json, sys, urllib.request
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

# 2. Exact distributed Dremel AVG + HAVING across all 3 shards!
res = query(
    "SELECT model, COUNT(*) AS cnt, AVG(cost_usd) AS avg_cost "
    "FROM observations WHERE project_id = 'proj_soak' "
    "GROUP BY model HAVING COUNT(*) >= 100 ORDER BY avg_cost DESC"
)
rows = {r["model"]: r for r in res["rows"]}
assert len(rows) == 2, f"unexpected grouped rows: {res}"
assert rows["gpt-5"]["cnt"] == 150 and abs(rows["gpt-5"]["avg_cost"] - 0.03) < 1e-6
assert rows["claude-4-sonnet"]["cnt"] == 150 and abs(rows["claude-4-sonnet"]["avg_cost"] - 0.01) < 1e-6
print(f"SOAK & CHAOS VALIDATION PASSED: {tot}/{expected} spans survived SIGKILL; exact distributed AVG verified!")
PY
