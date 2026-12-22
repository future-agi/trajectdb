#!/usr/bin/env bash
set -euo pipefail

DRY_RUN=0
usage() {
  cat <<'EOF'
Usage: GCP_PROJECT=<gcp-project-id> [GCP_ZONE=europe-west3-a] [REPO_DIR=/path/to/trajectdb] \
  benchmarks/raw/agy/run_gcp_multinode.sh [--dry-run]

Provisions 3 ephemeral GCP ARM64 VMs, builds and runs the multi-node cluster benchmark,
and deletes the VMs on exit.

Options:
  --dry-run   Validate settings and print the planned steps without calling gcloud.
  -h, --help  Show this help message and exit.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
ZONE="${GCP_ZONE:-europe-west3-a}"
VMS=(tdb-mn-coord tdb-mn-s0 tdb-mn-s1)
REPO_DIR="${REPO_DIR:-$DEFAULT_REPO_DIR}"

if [[ "$DRY_RUN" -eq 1 ]]; then
  PROJECT="${GCP_PROJECT:-<set-GCP_PROJECT>}"
else
  : "${GCP_PROJECT:?set GCP_PROJECT}"
  PROJECT="$GCP_PROJECT"
  if [[ "$PROJECT" == *"<"* || "$PROJECT" == *">"* ]]; then
    echo "error: GCP_PROJECT must be a real GCP project ID, not a placeholder: $PROJECT" >&2
    exit 2
  fi
  if ! command -v gcloud >/dev/null 2>&1; then
    echo "error: gcloud CLI not found in PATH" >&2
    exit 127
  fi
fi

if [[ "$REPO_DIR" == *"<"* || "$REPO_DIR" == *">"* || ! -f "$REPO_DIR/Cargo.toml" ]]; then
  echo "error: REPO_DIR must point to a trajectdb checkout containing Cargo.toml (got: $REPO_DIR)" >&2
  exit 2
fi

SSH_FLAGS=(--project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --quiet)
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ServerAliveInterval=30)

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] project=$PROJECT zone=$ZONE repo_dir=$REPO_DIR vms=(${VMS[*]})"
  echo "[dry-run] would create 3 c4a-standard-8 VMs via gcloud compute instances create"
  echo "[dry-run] would upload $REPO_DIR to tdb-mn-coord, build release binaries, distribute to shards, run benchmark, and delete VMs on exit"
  exit 0
fi

TMP_BIN="$(mktemp /tmp/trajectdb_arm64_mn_bin.XXXXXX)"

cleanup() {
  echo "=== TEARDOWN: deleting all 3 VMs (${VMS[*]}) in $ZONE ==="
  rm -f "$TMP_BIN"
  gcloud compute instances delete "${VMS[@]}" --project="$PROJECT" --zone="$ZONE" --quiet || true
  echo "Remaining VMs: $(gcloud compute instances list --project="$PROJECT" --filter='name~tdb-mn-' --format='value(name)' || true)"
  echo "Remaining disks: $(gcloud compute disks list --project="$PROJECT" --filter='name~tdb-mn-' --format='value(name)' || true)"
}
trap cleanup EXIT

echo "=== 1. Provisioning 3 separate ARM64 c4a-standard-8 VMs in $ZONE ==="
gcloud compute instances create "${VMS[@]}" \
  --project="$PROJECT" \
  --zone="$ZONE" \
  --machine-type=c4a-standard-8 \
  --image-family=ubuntu-2404-lts-arm64 \
  --image-project=ubuntu-os-cloud \
  --boot-disk-size=100GB \
  --boot-disk-type=hyperdisk-balanced \
  --boot-disk-auto-delete \
  --maintenance-policy=TERMINATE

S0_IP="$(gcloud compute instances describe tdb-mn-s0 --project="$PROJECT" --zone="$ZONE" --format='value(networkInterfaces[0].networkIP)')"
S1_IP="$(gcloud compute instances describe tdb-mn-s1 --project="$PROJECT" --zone="$ZONE" --format='value(networkInterfaces[0].networkIP)')"
COORD_IP="$(gcloud compute instances describe tdb-mn-coord --project="$PROJECT" --zone="$ZONE" --format='value(networkInterfaces[0].networkIP)')"
echo "Internal VPC IPs: coord=$COORD_IP s0=$S0_IP s1=$S1_IP"

for vm in "${VMS[@]}"; do
  for i in $(seq 1 30); do
    if gcloud compute ssh "$vm" "${SSH_FLAGS[@]}" --command="echo SSH_OK_${vm}" -- "${SSH_OPTS[@]}" 2>/dev/null; then
      break
    fi
    sleep 4
  done
done

echo "=== 2. Uploading source to tdb-mn-coord & building release binaries (thin LTO for fast build) ==="
COPYFILE_DISABLE=1 tar -C "$REPO_DIR" --exclude='./target' --exclude='./.git' -czf - . \
  | gcloud compute ssh tdb-mn-coord "${SSH_FLAGS[@]}" --command="rm -rf ~/trajectdb && mkdir -p ~/trajectdb && sudo mkdir -p /data && sudo chown -R \$(whoami):\$(whoami) /data && tar -xzf - -C ~/trajectdb" -- "${SSH_OPTS[@]}"

gcloud compute ssh tdb-mn-coord "${SSH_FLAGS[@]}" -- "${SSH_OPTS[@]}" 'bash -s' <<'BUILD_EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential pkg-config libssl-dev curl >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null 2>&1
fi
source "$HOME/.cargo/env"
cd ~/trajectdb
CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C target-cpu=native" \
  cargo build --locked --release --bin trajectdb --example multinode_cluster_bench
ls -lh target/release/trajectdb target/release/examples/multinode_cluster_bench
BUILD_EOF

echo "=== 3. Distributing compiled ARM64 trajectdb binary to tdb-mn-s0 & tdb-mn-s1 ==="
gcloud compute ssh tdb-mn-coord "${SSH_FLAGS[@]}" --command="cat ~/trajectdb/target/release/trajectdb" -- "${SSH_OPTS[@]}" > "$TMP_BIN"
for shard_vm in tdb-mn-s0 tdb-mn-s1; do
  gcloud compute ssh "$shard_vm" "${SSH_FLAGS[@]}" --command="sudo mkdir -p /data && sudo chown -R \$(whoami):\$(whoami) /data && cat > /data/trajectdb && chmod +x /data/trajectdb" -- "${SSH_OPTS[@]}" < "$TMP_BIN"
done

echo "=== 4. Starting TrajectDB Shard Servers on tdb-mn-s0 ($S0_IP:4318) & tdb-mn-s1 ($S1_IP:4318) ==="
for shard_vm in tdb-mn-s0 tdb-mn-s1; do
  gcloud compute ssh "$shard_vm" "${SSH_FLAGS[@]}" --command="nohup /data/trajectdb serve --data /data/shard --bind 0.0.0.0:4318 --workers 8 --wal-fsync-every 1 --allow-insecure-bind >/data/shard.log 2>&1 </dev/null &" -- "${SSH_OPTS[@]}"
done
sleep 3

echo "=== 5. Starting Coordinator on tdb-mn-coord & running live 3-VM distributed benchmark ==="
gcloud compute ssh tdb-mn-coord "${SSH_FLAGS[@]}" -- "${SSH_OPTS[@]}" "bash -s $S0_IP $S1_IP" <<'RUN_EOF'
set -euo pipefail
S0_IP="$1"
S1_IP="$2"

# Verify cross-VM VPC TCP reachability to both remote shard VMs
curl -fsS "http://${S0_IP}:4318/health" && echo ""
curl -fsS "http://${S1_IP}:4318/health" && echo ""

nohup ~/trajectdb/target/release/trajectdb coordinator \
  --bind 127.0.0.1:4320 \
  --shards "0=http://${S0_IP}:4318,1=http://${S1_IP}:4318" \
  --workers 8 \
  --allow-insecure-bind >/data/coord.log 2>&1 </dev/null &
sleep 2
curl -fsS http://127.0.0.1:4320/healthz && echo ""
curl -fsS http://127.0.0.1:4320/api/v1/cluster/topology && echo ""

echo "=== BENCHMARK_JSON_START ==="
~/trajectdb/target/release/examples/multinode_cluster_bench \
  --coord 127.0.0.1:4320 \
  --traces 25000 \
  --clients 32 \
  --duration-secs 30
echo "=== BENCHMARK_JSON_END ==="
RUN_EOF

echo "=== 6. Live Cross-VM SIGKILL Chaos Test on tdb-mn-s0 + WAL Crash Recovery Verification ==="
gcloud compute ssh tdb-mn-s0 "${SSH_FLAGS[@]}" --command="pkill -9 -f '/data/trajectdb' || true; sleep 1; nohup /data/trajectdb serve --data /data/shard --bind 0.0.0.0:4318 --workers 8 --wal-fsync-every 1 --allow-insecure-bind >/data/shard_recovered.log 2>&1 </dev/null & sleep 2; curl -fsS http://127.0.0.1:4318/health && echo ''" -- "${SSH_OPTS[@]}"

echo "=== CHAOS_VERIFY_START ==="
gcloud compute ssh tdb-mn-coord "${SSH_FLAGS[@]}" --command="~/trajectdb/target/release/examples/multinode_cluster_bench --coord 127.0.0.1:4320 --verify-only --expected-spans 50000" -- "${SSH_OPTS[@]}"
echo "=== CHAOS_VERIFY_END ==="
echo "MULTINODE_3VM_PROOF_COMPLETE"
