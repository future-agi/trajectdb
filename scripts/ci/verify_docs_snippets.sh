#!/usr/bin/env bash
set -euo pipefail

# Verify documented quickstart & CLI-reference backup/verify-backup/restore examples
# with the server and CLI running from separate working directories.

BIN="${TRAJECTDB_BIN:-./target/debug/trajectdb}"
if [ ! -x "$BIN" ]; then
  cargo build --locked --bin trajectdb
  BIN="./target/debug/trajectdb"
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

TMP_ROOT="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

SRV_DIR="$TMP_ROOT/srv"
CLI_DIR="$TMP_ROOT/cli"
DATA_DIR="$TMP_ROOT/data"
RESTORE_DIR="$TMP_ROOT/restored"
KEYS_FILE="$TMP_ROOT/api-keys.json"
mkdir -p "$SRV_DIR" "$CLI_DIR" "$DATA_DIR" "$RESTORE_DIR"

API_KEY="tdb-docs-ci-admin-key"
cat > "$KEYS_FILE" <<EOF
admin:${API_KEY}
EOF

# Pick a free TCP port for HTTP.
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

(
  cd "$SRV_DIR"
  "$BIN" serve \
    --data "$DATA_DIR" \
    --bind "127.0.0.1:${PORT}" \
    --clickhouse-tcp-port 0 \
    --api-keys-file "$KEYS_FILE" \
    > "$TMP_ROOT/server.log" 2>&1
) &
SERVER_PID=$!

# Wait for /healthz and assert it matches docs/getting-started/quickstart.md
HEALTH=""
for _ in $(seq 1 60); do
  if HEALTH="$(curl -fsS "http://127.0.0.1:${PORT}/healthz" 2>/dev/null)"; then
    break
  fi
  sleep 0.25
done
if [ -z "$HEALTH" ]; then cat "$TMP_ROOT/server.log" >&2; exit 1; fi
echo "healthz: $HEALTH"
python3 - "$HEALTH" <<'PY'
import json, sys
body = json.loads(sys.argv[1])
assert body.get("status") == "ok", body
assert body.get("engine") == "trajectdb", body
PY

# Run online backup from a DIFFERENT working directory using a plain snapshot name.
BACKUP_OUT="$(
  cd "$CLI_DIR"
  "$BIN" backup \
    --url "http://127.0.0.1:${PORT}" \
    --api-key "$API_KEY" \
    --out "snap-ci-01"
)"
echo "$BACKUP_OUT"

BACKUP_DIR="$(python3 - "$BACKUP_OUT" <<'PY'
import json, re, sys
text = sys.argv[1]
m = re.search(r'\{.*\}', text, re.S)
assert m, f"Expected JSON in backup output: {text!r}"
obj = json.loads(m.group(0))
bdir = obj.get("backup_dir")
assert bdir and bdir.startswith("/"), f"Expected absolute backup_dir: {obj!r}"
print(bdir)
PY
)"

# Verify the returned absolute backup_dir from CLI_DIR.
(
  cd "$CLI_DIR"
  "$BIN" verify-backup --backup "$BACKUP_DIR"
)

# Restore into a fresh target directory from CLI_DIR.
(
  cd "$CLI_DIR"
  "$BIN" restore --backup "$BACKUP_DIR" --data-dir "$RESTORE_DIR"
)

# Static consistency checks on docs snippets.
grep -q 'clickhouse-driver\[lz4\]' docs/getting-started/quickstart.md
grep -q '"engine":"trajectdb"' docs/getting-started/quickstart.md
if grep -rn 'upcoming `v1\.13\.0`' README.md docs/; then
  echo "ERROR: Found stale upcoming v1.13.0 label in docs" >&2
  exit 1
fi

echo "DOCS_SNIPPETS_OK"
