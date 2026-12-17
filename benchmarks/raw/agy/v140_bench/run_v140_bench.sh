#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:$PATH"

SRC="/tmp/trajectdb_v140_src"
BIN="$SRC/target/release/trajectdb"
RLVR_BIN="$SRC/target/release/examples/bench_rlvr_merkle_forest"
BENCH_PY="/opt/bench/trajectdb/benchmarks/prod_200x_suite/bench_200x_vs_clickhouse.py"
OUT_V3="/opt/bench/reports_200x_v140_v3"
OUT_V4="/opt/bench/reports_200x_v140_v4"
OUT_NVME="/opt/bench/reports_200x_v140_nvme"
TDB_V3="/opt/bench/tdb_200x_8shard_v3"
TDB_V140="/opt/bench/tdb_200x_8shard_v140"
COLD_V3="/opt/bench/tdb_200x_cold_empty_v140_v3"
COLD_V4="/opt/bench/tdb_200x_cold_empty_v140_v4"
COLD_NVME="/opt/bench/tdb_200x_cold_nvme_v140"
NVME_CACHE="/opt/bench/nvme_cache_v140"
GCS_V3="gs://<bucket>/scale-200x-8shard-v3"
GCS_V140="gs://<bucket>/tmp-v140-200x"
SHARDS_SPEC="0=http://127.0.0.1:4320,1=http://127.0.0.1:4321,2=http://127.0.0.1:4322,3=http://127.0.0.1:4323,4=http://127.0.0.1:4324,5=http://127.0.0.1:4325,6=http://127.0.0.1:4326,7=http://127.0.0.1:4327"

cleanup() {
  pkill -9 -f "[t]rajectdb serve" 2>/dev/null || true
  pkill -9 -f "[t]rajectdb coordinator" 2>/dev/null || true
}
trap cleanup EXIT
cleanup
sleep 1

mkdir -p "$OUT_V3" "$OUT_V4" "$OUT_NVME" /opt/bench/tdb_200x_logs
cp /opt/bench/reports_200x_v3/target_ch_hot.json /opt/bench/reports_200x_v3/target_ch_cold.json "$OUT_V3/"
cp /opt/bench/reports_200x_v3/target_ch_hot.json /opt/bench/reports_200x_v3/target_ch_cold.json "$OUT_V4/"
cp /opt/bench/reports_200x_v3/target_ch_hot.json /opt/bench/reports_200x_v3/target_ch_cold.json "$OUT_NVME/"

echo "=== [1/6] Live 100,000-Rollout RLVR MerkleRolloutForest vs Flat JSONL ETL Benchmark ==="
BENCH_ROLLOUTS=100000 "$RLVR_BIN" | tee "$OUT_V4/rlvr_forest_100k.txt"

wait_cluster() {
  for i in 0 1 2 3 4 5 6 7; do
    PORT=$((4320 + i))
    for _ in $(seq 1 120); do
      if curl -sf "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then break; fi
      sleep 1
    done
    curl -sf "http://127.0.0.1:$PORT/health" >/dev/null
  done
  for _ in $(seq 1 120); do
    if curl -sf http://127.0.0.1:8080/health >/dev/null 2>&1; then break; fi
    sleep 1
  done
  curl -sf http://127.0.0.1:8080/health >/dev/null
}

run_hot_and_cold() {
  local LABEL="$1"
  local LOCAL_DIR="$2"
  local GCS_URI="$3"
  local COLD_DIR="$4"
  local OUT_DIR="$5"

  local HOT_BYTES
  HOT_BYTES=$(du -sb "$LOCAL_DIR" | awk '{print $1}')
  local COLD_GCS_BYTES
  COLD_GCS_BYTES=$(gcloud storage du -s "$GCS_URI" | awk '{print $1}')
  echo "[$LABEL] HOT_BYTES=$HOT_BYTES COLD_GCS_BYTES=$COLD_GCS_BYTES"

  echo "=== [$LABEL] Hot SSD (8-Shard, 200x) ==="
  cleanup
  sleep 1
  for i in 0 1 2 3 4 5 6 7; do
    PORT=$((4320 + i))
    TRAJECTDB_MAX_CONCURRENT_QUERIES=16 TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES=4 MALLOC_ARENA_MAX=4 \
      "$BIN" serve --data "$LOCAL_DIR/shard_$i" --node-id "hot-${LABEL}-s$i" \
      --bind "127.0.0.1:$PORT" --object-store "$GCS_URI/shard_$i" --workers 16 \
      > "/opt/bench/tdb_200x_logs/hot_${LABEL}_s$i.log" 2>&1 &
  done
  MALLOC_ARENA_MAX=4 "$BIN" coordinator --bind 127.0.0.1:8080 --clickhouse-tcp-port 9000 \
    --shards "$SHARDS_SPEC" --workers 32 > "/opt/bench/tdb_200x_logs/hot_${LABEL}_coord.log" 2>&1 &
  wait_cluster

  echo "=== [$LABEL] Runtime Hardware Capabilities Check (Shard 0 EXPLAIN) ==="
  curl -sf -X POST "http://127.0.0.1:4320/" -d "EXPLAIN SELECT count() FROM spans" | tee "$OUT_DIR/explain_runtime.txt"
  echo ""

  sudo sh -c "sync && echo 3 > /proc/sys/vm/drop_caches" || true
  python3 "$BENCH_PY" \
    --targets traject_hot \
    --traject-hot-url http://127.0.0.1:8080 \
    --ground-truth /opt/bench/data_200x/ground_truth_200x.json \
    --out-dir "$OUT_DIR" \
    --traject-hot-bytes "$HOT_BYTES" \
    --traject-cold-gcs-bytes "$COLD_GCS_BYTES" \
    --ch-hot-bytes 46041781373 \
    --ch-cold-gcs-bytes 114063322457
  cleanup
  sleep 1

  echo "=== [$LABEL] Cold GCS Stateless --object-store-primary + Hedged Range-GETs (8-Shard, 200x) ==="
  rm -rf "$COLD_DIR"
  mkdir -p "$COLD_DIR"
  local B0 B1
  B0=$(date +%s%3N)
  for i in 0 1 2 3 4 5 6 7; do
    PORT=$((4320 + i))
    mkdir -p "$COLD_DIR/shard_$i"
    TRAJECTDB_MAX_CONCURRENT_QUERIES=16 TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES=4 MALLOC_ARENA_MAX=4 \
      "$BIN" serve --data "$COLD_DIR/shard_$i" --node-id "cold-${LABEL}-s$i" \
      --bind "127.0.0.1:$PORT" --object-store "$GCS_URI/shard_$i" --object-store-primary --workers 16 \
      > "/opt/bench/tdb_200x_logs/cold_${LABEL}_s$i.log" 2>&1 &
  done
  MALLOC_ARENA_MAX=4 "$BIN" coordinator --bind 127.0.0.1:8080 --clickhouse-tcp-port 9000 \
    --shards "$SHARDS_SPEC" --workers 32 > "/opt/bench/tdb_200x_logs/cold_${LABEL}_coord.log" 2>&1 &
  wait_cluster
  B1=$(date +%s%3N)
  echo "[$LABEL] Cold GCS booted in $((B1 - B0))ms"
  sudo sh -c "sync && echo 3 > /proc/sys/vm/drop_caches" || true
  python3 "$BENCH_PY" \
    --targets traject_cold \
    --traject-cold-url http://127.0.0.1:8080 \
    --ground-truth /opt/bench/data_200x/ground_truth_200x.json \
    --out-dir "$OUT_DIR" \
    --traject-hot-bytes "$HOT_BYTES" \
    --traject-cold-gcs-bytes "$COLD_GCS_BYTES" \
    --ch-hot-bytes 46041781373 \
    --ch-cold-gcs-bytes 114063322457
  local LOCAL_AFTER LOCAL_TSEG
  LOCAL_AFTER=$(du -sb "$COLD_DIR" | awk '{print $1}')
  LOCAL_TSEG=$(find "$COLD_DIR" -name "*.tseg" | wc -l)
  echo "[$LABEL] Cold GCS LOCAL_AFTER=$LOCAL_AFTER LOCAL_TSEG=$LOCAL_TSEG"
  cleanup
  rm -rf "$COLD_DIR"
  sleep 1

  python3 "$BENCH_PY" \
    --targets "" \
    --merge-target-jsons "$OUT_DIR/target_ch_hot.json,$OUT_DIR/target_ch_cold.json,$OUT_DIR/target_traject_hot.json,$OUT_DIR/target_traject_cold.json" \
    --ground-truth /opt/bench/data_200x/ground_truth_200x.json \
    --out-dir "$OUT_DIR" \
    --public-report "$OUT_DIR/public_benchmark_report.md" \
    --traject-hot-bytes "$HOT_BYTES" \
    --traject-cold-gcs-bytes "$COLD_GCS_BYTES" \
    --ch-hot-bytes 46041781373 \
    --ch-cold-gcs-bytes 114063322457
}

echo "=== [2/6] PASS 1: Zero-Reconversion on EXISTING tdb_200x_8shard_v3 ==="
run_hot_and_cold "v140_v3" "$TDB_V3" "$GCS_V3" "$COLD_V3" "$OUT_V3"

echo "=== [3/6] Preparing isolated copy tdb_200x_8shard_v140 (hardlinked chunks/) & Tenant-Partitioned Compaction ==="
rm -rf "$TDB_V140"
mkdir -p "$TDB_V140"
for i in 0 1 2 3 4 5 6 7; do
  mkdir -p "$TDB_V140/shard_$i"
  cp -al "$TDB_V3/shard_$i/chunks" "$TDB_V140/shard_$i/chunks"
  for sub in audit custom_tables dictionaries eval_lsm indexes mv_states segments wal wal_archive; do
    if [ -d "$TDB_V3/shard_$i/$sub" ]; then
      cp -a "$TDB_V3/shard_$i/$sub" "$TDB_V140/shard_$i/$sub"
    fi
  done
done
echo "[step3] Segments before compaction: $(find "$TDB_V140" -name '*.tseg' | wc -l)"
T_C0=$(date +%s)
MALLOC_ARENA_MAX=4 "$BIN" compact \
  --data-dir "$TDB_V140" \
  --tenant-partition \
  --target-rows 131072 \
  --workers 4
T_C1=$(date +%s)
echo "[step3] Tenant-partitioned compaction + 0xB4 SCOL upgrade finished in $((T_C1 - T_C0))s"
echo "[step3] Segments after compaction: $(find "$TDB_V140" -name '*.tseg' | wc -l)"

echo "=== [4/6] Publishing compacted v140 shards to temporary GCS prefix ==="
gcloud storage rm -r "$GCS_V140" 2>/dev/null || true
T_P0=$(date +%s)
MALLOC_ARENA_MAX=4 "$BIN" bulk-convert \
  --publish-only \
  --out-dir "$TDB_V140" \
  --shards 8 \
  --gcs-out "$GCS_V140" \
  --report-out "$OUT_V4/publish_v140.json"
T_P1=$(date +%s)
echo "[step4] Published v140 shards to GCS in $((T_P1 - T_P0))s"

echo "=== [5/6] PASS 2: Tenant-Compacted + 0xB4 SCOL + AVX2 + io_uring + Hedged GCS (v140_v4) ==="
run_hot_and_cold "v140_v4" "$TDB_V140" "$GCS_V140" "$COLD_V4" "$OUT_V4"

echo "=== [6/6] PASS 3: Stateless Cold GCS + Local NVMe Cache Ring (--nvme-cache-dir, warm 2nd run) ==="
HOT_BYTES=$(du -sb "$TDB_V140" | awk '{print $1}')
COLD_GCS_BYTES=$(gcloud storage du -s "$GCS_V140" | awk '{print $1}')
rm -rf "$COLD_NVME" "$NVME_CACHE"
mkdir -p "$COLD_NVME" "$NVME_CACHE"
for i in 0 1 2 3 4 5 6 7; do
  PORT=$((4320 + i))
  mkdir -p "$COLD_NVME/shard_$i" "$NVME_CACHE/shard_$i"
  TRAJECTDB_MAX_CONCURRENT_QUERIES=16 TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES=4 MALLOC_ARENA_MAX=4 \
    "$BIN" serve --data "$COLD_NVME/shard_$i" --node-id "nvme-v140-s$i" \
    --bind "127.0.0.1:$PORT" --object-store "$GCS_V140/shard_$i" --object-store-primary \
    --nvme-cache-dir "$NVME_CACHE/shard_$i" --nvme-cache-mb 2048 --workers 16 \
    > "/opt/bench/tdb_200x_logs/nvme_v140_s$i.log" 2>&1 &
done
MALLOC_ARENA_MAX=4 "$BIN" coordinator --bind 127.0.0.1:8080 --clickhouse-tcp-port 9000 \
  --shards "$SHARDS_SPEC" --workers 32 > "/opt/bench/tdb_200x_logs/nvme_v140_coord.log" 2>&1 &
wait_cluster
# Pass 3a: populate NVMe cache from GCS
python3 "$BENCH_PY" \
  --targets traject_cold \
  --traject-cold-url http://127.0.0.1:8080 \
  --ground-truth /opt/bench/data_200x/ground_truth_200x.json \
  --out-dir "$OUT_NVME/pass1_populate" \
  --traject-hot-bytes "$HOT_BYTES" \
  --traject-cold-gcs-bytes "$COLD_GCS_BYTES" \
  --ch-hot-bytes 46041781373 \
  --ch-cold-gcs-bytes 114063322457
# Restart pods fresh with ZERO RAM cache (only persistent NVMe disk cache survives!) + drop OS page cache!
cleanup
sleep 1
rm -rf "$COLD_NVME"
mkdir -p "$COLD_NVME"
for i in 0 1 2 3 4 5 6 7; do
  PORT=$((4320 + i))
  mkdir -p "$COLD_NVME/shard_$i"
  TRAJECTDB_MAX_CONCURRENT_QUERIES=16 TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES=4 MALLOC_ARENA_MAX=4 \
    "$BIN" serve --data "$COLD_NVME/shard_$i" --node-id "nvme-v140-s$i" \
    --bind "127.0.0.1:$PORT" --object-store "$GCS_V140/shard_$i" --object-store-primary \
    --nvme-cache-dir "$NVME_CACHE/shard_$i" --nvme-cache-mb 2048 --workers 16 \
    > "/opt/bench/tdb_200x_logs/nvme_v140_warm_s$i.log" 2>&1 &
done
MALLOC_ARENA_MAX=4 "$BIN" coordinator --bind 127.0.0.1:8080 --clickhouse-tcp-port 9000 \
  --shards "$SHARDS_SPEC" --workers 32 > "/opt/bench/tdb_200x_logs/nvme_v140_warm_coord.log" 2>&1 &
wait_cluster
sudo sh -c "sync && echo 3 > /proc/sys/vm/drop_caches" || true
NVME_BYTES=$(du -sb "$NVME_CACHE" | awk '{print $1}')
echo "[nvme_warm] Persistent NVMe cache size across pod restart: $NVME_BYTES bytes"
python3 "$BENCH_PY" \
  --targets traject_cold \
  --traject-cold-url http://127.0.0.1:8080 \
  --ground-truth /opt/bench/data_200x/ground_truth_200x.json \
  --out-dir "$OUT_NVME" \
  --traject-hot-bytes "$HOT_BYTES" \
  --traject-cold-gcs-bytes "$COLD_GCS_BYTES" \
  --ch-hot-bytes 46041781373 \
  --ch-cold-gcs-bytes 114063322457
cleanup
rm -rf "$COLD_NVME" "$NVME_CACHE"

echo "=== V1.4.0 FULL LIVE BENCHMARK GAUNTLET COMPLETE ==="
