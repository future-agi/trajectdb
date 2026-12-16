#!/usr/bin/env bash
set -euo pipefail

PROJECT="<project>"
ZONE="us-central1-a"
VM="<host>"
OUT_DIR="<local-output-dir>/v180_bench"
REMOTE_DIR="/tmp/trajectdb_v180_bench"

cleanup() {
    echo "=== [CLEANUP] Wiping remote temp dir & stopping VM ==="
    gcloud compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="rm -rf '$REMOTE_DIR' /tmp/trajectdb_bench_enc_* /tmp/trajectdb_* && ls -la /tmp | grep -i traject || echo VM_CLEAN_100_PERCENT" || true
    gcloud compute instances stop "$VM" --project="$PROJECT" --zone="$ZONE" || true
    gcloud compute instances describe "$VM" --project="$PROJECT" --zone="$ZONE" --format='value(status)' || true
}
trap cleanup EXIT

echo "=== [1/6] Wait for SSH & upload source archive ==="
for attempt in $(seq 1 15); do
    if gcloud compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="mkdir -p '$REMOTE_DIR/results'" 2>/dev/null; then
        break
    fi
    sleep 3
done

gcloud compute scp --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap \
    "$OUT_DIR/src.tar.gz" "$VM:$REMOTE_DIR/src.tar.gz"

echo "=== [2/6] Running Linux x86_64 Clippy, AVX2/io_uring/Crypto Tests & 32-vCPU Benchmarks ==="
gcloud compute ssh "$VM" --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap --command="
set -euo pipefail
export PATH=\"\$HOME/.cargo/bin:\$PATH\"
cd '$REMOTE_DIR'
rm -rf src_repo && mkdir -p src_repo
tar -xzf src.tar.gz -C src_repo
cd src_repo

{
  echo '=== HOST INFO ==='
  uname -a
  lscpu | grep -E 'Model name|CPU\(s\):|Thread|Core|Socket|Flags' | head -n 12
  rustc --version
  cargo --version
} | tee '$REMOTE_DIR/results/00_host_info.txt'

echo '=== LINUX CLIPPY (--all-targets -- -D warnings) ==='
cargo clippy --locked --all-targets -- -D warnings 2>&1 | tee '$REMOTE_DIR/results/00_linux_clippy.txt'

echo '=== LINUX AVX2 / io_uring / CRYPTO UNIT + E2E TESTS ==='
{
  cargo test --locked --lib -- io_uring_io kernel_io ivf_vector learned_index crypto::aead crypto::xchacha20
  cargo test --locked --test e2e_v180_multibit_rabitq --test e2e_v180_learned_index --test e2e_v180_encryption_columns_tde --test e2e_v180_encryption_whole_db --test e2e_v180_multi_cipher_vault_apple --test e2e_v180_crypto_redteam_1 --test e2e_v180_crypto_redteam_2_ctseg_sql --test e2e_v180_crypto_redteam_3_engine --test e2e_v180_redteam_storage
} 2>&1 | tee '$REMOTE_DIR/results/00_linux_tests.txt'

echo '=== BUILDING RELEASE BINARIES ==='
cargo build --locked --release --bin trajectdb --example bench_encryption_overhead --example bench_ann_1m --example bench_learned_index --example bench_edge_vs_sqlite

echo '=== BENCH 1: 5-CIPHER TAE3 + 1M-ROW .ctseg ENCRYPTION OVERHEAD ==='
./target/release/examples/bench_encryption_overhead --rows 1000000 2>&1 | tee '$REMOTE_DIR/results/01_encryption_1m.txt'

echo '=== BENCH 2: 1,000,000 x 384d MULTI-BIT RABITQ++ (B=1, B=2, B=4 zero-rerank & B=4+TV01) ==='
{
  echo '--- B=1 SQ8 (TIV1) ---'
  ./target/release/examples/bench_ann_1m --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 1 --no-rerank
  echo '--- B=2 zero-rerank (TIV2 AVX2) ---'
  ./target/release/examples/bench_ann_1m --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 2 --no-rerank
  echo '--- B=4 zero-rerank (TIV2 AVX2) ---'
  ./target/release/examples/bench_ann_1m --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 4 --no-rerank
  echo '--- B=4 + sparse TV01 rerank (TIV2 AVX2) ---'
  ./target/release/examples/bench_ann_1m --vectors 1000000 --dim 384 --nlist 1024 --queries 200 --rabitq-bits 4
} 2>&1 | tee '$REMOTE_DIR/results/02_ann_1m_rabitqpp.txt'

echo '=== BENCH 3: 10M-KEY PGM-INDEX VS BTREEMAP & BINARY SEARCH ==='
./target/release/examples/bench_learned_index --keys 10000000 --queries 1000000 --epsilon 32 2>&1 | tee '$REMOTE_DIR/results/03_pgm_10m.txt'

echo '=== BENCH 4: EDGE PROLLY-TREE + FWHT 4-BIT RABITQ + XCHACHA20 VS SQLITE ==='
./target/release/examples/bench_edge_vs_sqlite 2>&1 | tee '$REMOTE_DIR/results/04_edge_prolly_xchacha.txt'

echo '=== BENCH 5: TPC-H SF 1.0 & CLICKBENCH 1M VS DUCKDB ==='
if [ -f benchmarks/tpch/run_tpch.py ]; then
  python3 benchmarks/tpch/run_tpch.py --sf 1.0 --trajectdb-bin ./target/release/trajectdb --out-json '$REMOTE_DIR/results/05_tpch_sf1.json' 2>&1 | tee '$REMOTE_DIR/results/05_tpch_sf1.txt' || true
fi
if [ -f benchmarks/clickbench/run_clickbench.py ]; then
  python3 benchmarks/clickbench/run_clickbench.py --rows 1000000 --trajectdb-bin ./target/release/trajectdb --out-json '$REMOTE_DIR/results/06_clickbench_1m.json' 2>&1 | tee '$REMOTE_DIR/results/06_clickbench_1m.txt' || true
fi
"

echo "=== [3/6] Downloading all benchmark logs ==="
gcloud compute scp --recurse --project="$PROJECT" --zone="$ZONE" --tunnel-through-iap \
    "$VM:$REMOTE_DIR/results/*" "$OUT_DIR/"
ls -lh "$OUT_DIR"
