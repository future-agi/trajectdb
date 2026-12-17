#!/usr/bin/env bash
# Fair TPC-H protocol driver: TrajectDB (tpch_bench) vs DuckDB on one Linux host.
# The protocol is described in docs/benchmarks/tpch.md, section "Fair protocol".
set -euo pipefail

# Empty arrays expand cleanly under `set -u` from bash 4.4 on.
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
  printf 'ERROR: bash 4.4 or newer is required\n' >&2
  exit 2
fi

usage() {
  cat <<'EOF'
Usage: bash benchmarks/tpch/run_fair_protocol.sh \
         --parquet-dir DIR --tdb-data-dir DIR --tdb-bin PATH --out PATH [options]

Runs the fair TPC-H protocol on a Linux host:
  1. records the environment (CPU, memory, kernel, disk and mount of both data
     directories, DuckDB and pyarrow versions, tpch_bench git sha and sha256);
  2. runs tpch_bench once over all 22 queries to get the exact SQL text and the
     result rows used for the parity check (the reference run);
  3. runs check_tpch_parity.py --fair-protocol: DuckDB load (Parquet order and,
     by default, a copy clustered on the tpch_bench sort keys), untimed parity,
     then per query N cold and N hot samples per engine in fresh processes,
     engine order alternated per sample, and a bootstrap verdict per query.

Required:
  --parquet-dir DIR           TPC-H Parquet tables (<dir>/<table>.parquet or
                              <dir>/<table>/*.parquet)
  --tdb-data-dir DIR          TrajectDB data directory loaded by
                              `tpch_bench --load-only` (or pass --load-tdb)
  --tdb-bin PATH              tpch_bench binary
                              (cargo build --locked --release --example tpch_bench)
  --out PATH                  Output JSON

Options:
  --cold-samples N            Cold samples per query and engine (default: 10;
                              0 skips cold; otherwise at least 10)
  --hot-samples N             Hot samples per query and engine (default: 10;
                              0 skips hot; otherwise at least 10)
  --allow-few-samples         Smoke tests only: accept 1 to 9 samples. Every
                              verdict is then INCONCLUSIVE and undefeated is
                              false (recorded as config.allow_few_samples)
  --hot-warmups N             Untimed runs before each hot sample, in the same
                              process (default: 1)
  --duckdb-dir DIR            Directory for the DuckDB database files (default:
                              duckdb_fair next to --tdb-data-dir). Keep it on the
                              same disk as --tdb-data-dir.
  --no-duckdb-clustered       Load only the DuckDB copy in Parquet (dbgen) order
  --duckdb-cluster-shards N   Group orders/lineitem by the tpch_bench order-key
                              range shard before the sort key in the clustered
                              copy, as tpch_bench does (default: 0 = global sort)
  --sf F                      Scale factor passed to tpch_bench (default: derived
                              by tpch_bench from the supplier row count)
  --reference-json PATH       Where to write the reference run (default:
                              <out without .json>.tdb_reference.json)
  --tdb-arg ARG               Extra argument for every tpch_bench call; repeat it
                              (e.g. --tdb-arg --block-cache-mb --tdb-arg 16384).
                              Flags the protocol sets itself (--data-dir,
                              --parquet-dir, --skip-load, --load-only, --queries,
                              --only-queries, --tries, --out-json, --no-rows,
                              --sf, --drop-os-caches, -h, --help) are rejected.
  --load-tdb                  First load --tdb-data-dir from --parquet-dir with
                              tpch_bench --load-only. Refused unless
                              --tdb-data-dir does not exist or is an empty
                              directory, and unless --parquet-dir, --out,
                              --reference-json and --duckdb-dir are outside it.
  --python PATH               Python interpreter with duckdb and pyarrow
                              (default: python3)
  --bootstrap-resamples N     Bootstrap resamples (default: 10000, minimum 10000)
  --bootstrap-seed N          Bootstrap seed (default: the checker's fixed seed)
  --keep-duckdb-files         Keep the DuckDB database files after the run
  -h, --help                  Show this help

Requirements: Linux; root or passwordless sudo for exactly
  sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'
when --cold-samples is above 0 (the only privileged step; the engines run as
the calling user); Python with duckdb and pyarrow.

Exit status: 0 done; 1 a DuckDB variant failed result parity; 2 setup error
(including a failed page-cache drop and any unexpected checker error); 3 a
sample process failed.
EOF
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 2
}

need_value() {
  # $1 = flag, $2 = value (may be absent)
  if [[ $# -lt 2 || -z "$2" ]]; then
    die "$1 requires a value"
  fi
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

path_inside() {
  # $1 = path, $2 = directory, both absolute (realpath -m output).
  # True when $1 is $2 or lies below it.
  [[ "$1" == "$2" || "$1" == "${2%/}/"* ]]
}

dir_is_empty() {
  # $1 = existing, readable directory. True when it has no entries (hidden ones included).
  local entries
  shopt -s nullglob dotglob
  entries=("$1"/*)
  shopt -u nullglob dotglob
  (( ${#entries[@]} == 0 ))
}

# Minimums the checker enforces too; checked here so a bad value fails before the reference run.
MIN_SAMPLES=10
MIN_BOOTSTRAP_RESAMPLES=10000
# Same set as FAIR_RESERVED_TDB_FLAGS in check_tpch_parity.py.
RESERVED_TDB_FLAGS=(
  --data-dir --parquet-dir --skip-load --load-only --queries --only-queries --tries
  --out-json --no-rows --sf --drop-os-caches -h --help
)

PARQUET_DIR=""
TDB_DATA_DIR=""
TDB_BIN=""
OUT=""
COLD_SAMPLES="10"
HOT_SAMPLES="10"
HOT_WARMUPS="1"
ALLOW_FEW_SAMPLES="0"
DUCKDB_DIR=""
DUCKDB_CLUSTERED="1"
DUCKDB_CLUSTER_SHARDS="0"
SF=""
REFERENCE_JSON=""
LOAD_TDB="0"
PYTHON_BIN="python3"
BOOTSTRAP_RESAMPLES="10000"
BOOTSTRAP_SEED=""
KEEP_DUCKDB_FILES="0"
TDB_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --parquet-dir) need_value "$@"; PARQUET_DIR="$2"; shift 2 ;;
    --tdb-data-dir) need_value "$@"; TDB_DATA_DIR="$2"; shift 2 ;;
    --tdb-bin) need_value "$@"; TDB_BIN="$2"; shift 2 ;;
    --out) need_value "$@"; OUT="$2"; shift 2 ;;
    --cold-samples) need_value "$@"; COLD_SAMPLES="$2"; shift 2 ;;
    --hot-samples) need_value "$@"; HOT_SAMPLES="$2"; shift 2 ;;
    --hot-warmups) need_value "$@"; HOT_WARMUPS="$2"; shift 2 ;;
    --allow-few-samples) ALLOW_FEW_SAMPLES="1"; shift ;;
    --duckdb-dir) need_value "$@"; DUCKDB_DIR="$2"; shift 2 ;;
    --no-duckdb-clustered) DUCKDB_CLUSTERED="0"; shift ;;
    --duckdb-cluster-shards) need_value "$@"; DUCKDB_CLUSTER_SHARDS="$2"; shift 2 ;;
    --sf) need_value "$@"; SF="$2"; shift 2 ;;
    --reference-json) need_value "$@"; REFERENCE_JSON="$2"; shift 2 ;;
    --tdb-arg) need_value "$@"; TDB_ARGS+=("$2"); shift 2 ;;
    --tdb-arg=*) TDB_ARGS+=("${1#--tdb-arg=}"); shift ;;
    --load-tdb) LOAD_TDB="1"; shift ;;
    --python) need_value "$@"; PYTHON_BIN="$2"; shift 2 ;;
    --bootstrap-resamples) need_value "$@"; BOOTSTRAP_RESAMPLES="$2"; shift 2 ;;
    --bootstrap-seed) need_value "$@"; BOOTSTRAP_SEED="$2"; shift 2 ;;
    --keep-duckdb-files) KEEP_DUCKDB_FILES="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument '$1' (see --help)" ;;
  esac
done

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
[[ -n "$PARQUET_DIR" ]] || die "--parquet-dir is required (see --help)"
[[ -n "$TDB_DATA_DIR" ]] || die "--tdb-data-dir is required (see --help)"
[[ -n "$TDB_BIN" ]] || die "--tdb-bin is required (see --help)"
[[ -n "$OUT" ]] || die "--out is required (see --help)"
is_uint "$COLD_SAMPLES" || die "--cold-samples must be a non-negative integer"
is_uint "$HOT_SAMPLES" || die "--hot-samples must be a non-negative integer"
is_uint "$HOT_WARMUPS" || die "--hot-warmups must be a non-negative integer"
is_uint "$DUCKDB_CLUSTER_SHARDS" || die "--duckdb-cluster-shards must be a non-negative integer"
is_uint "$BOOTSTRAP_RESAMPLES" || die "--bootstrap-resamples must be a non-negative integer"
if [[ -n "$BOOTSTRAP_SEED" ]]; then
  is_uint "$BOOTSTRAP_SEED" || die "--bootstrap-seed must be a non-negative integer"
fi
if [[ "$DUCKDB_CLUSTERED" == "0" && "$DUCKDB_CLUSTER_SHARDS" != "0" ]]; then
  die "--duckdb-cluster-shards needs the clustered DuckDB copy (drop --no-duckdb-clustered)"
fi
# The checks below repeat the checker's own, so a bad value stops the run before any
# tpch_bench call (load or reference run). 10# reads a leading zero as decimal, not octal.
if (( 10#$COLD_SAMPLES == 0 && 10#$HOT_SAMPLES == 0 )); then
  die "at least one of --cold-samples and --hot-samples must be above 0"
fi
if [[ "$ALLOW_FEW_SAMPLES" == "0" ]]; then
  if (( 10#$COLD_SAMPLES > 0 && 10#$COLD_SAMPLES < MIN_SAMPLES )); then
    die "--cold-samples must be 0 (skip) or at least $MIN_SAMPLES, got $COLD_SAMPLES (--allow-few-samples accepts fewer for a smoke test whose verdicts are all INCONCLUSIVE)"
  fi
  if (( 10#$HOT_SAMPLES > 0 && 10#$HOT_SAMPLES < MIN_SAMPLES )); then
    die "--hot-samples must be 0 (skip) or at least $MIN_SAMPLES, got $HOT_SAMPLES (--allow-few-samples accepts fewer for a smoke test whose verdicts are all INCONCLUSIVE)"
  fi
fi
if (( 10#$HOT_SAMPLES > 0 && 10#$HOT_WARMUPS < 1 )); then
  die "--hot-warmups must be at least 1 when --hot-samples is above 0 (a hot sample follows an untimed run)"
fi
if (( 10#$BOOTSTRAP_RESAMPLES < MIN_BOOTSTRAP_RESAMPLES )); then
  die "--bootstrap-resamples must be at least $MIN_BOOTSTRAP_RESAMPLES"
fi
for tdb_arg in "${TDB_ARGS[@]}"; do
  tdb_flag="${tdb_arg%%=*}"
  for reserved in "${RESERVED_TDB_FLAGS[@]}"; do
    if [[ "$tdb_flag" == "$reserved" ]]; then
      die "--tdb-arg $tdb_arg is set by the fair protocol itself"
    fi
  done
done

[[ "$(uname -s)" == "Linux" ]] || die "this driver runs on Linux only (the page-cache drop uses /proc/sys/vm/drop_caches)"
[[ -d "$PARQUET_DIR" ]] || die "--parquet-dir '$PARQUET_DIR' is not a directory"
[[ -f "$TDB_BIN" && -x "$TDB_BIN" ]] || die "--tdb-bin '$TDB_BIN' is not an executable file"
if [[ "$LOAD_TDB" == "0" && ! -d "$TDB_DATA_DIR" ]]; then
  die "--tdb-data-dir '$TDB_DATA_DIR' does not exist (load it with tpch_bench --load-only, or pass --load-tdb)"
fi
command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "Python interpreter '$PYTHON_BIN' not found (see --python)"
if ! "$PYTHON_BIN" -c 'import duckdb, pyarrow' >/dev/null 2>&1; then
  die "'$PYTHON_BIN' cannot import duckdb and pyarrow (pip install duckdb pyarrow)"
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CHECKER="$SCRIPT_DIR/check_tpch_parity.py"
[[ -f "$CHECKER" ]] || die "cannot find check_tpch_parity.py next to this script"

drop_page_cache() {
  if [[ "$(id -u)" == "0" ]]; then
    sync && echo 3 > /proc/sys/vm/drop_caches
  else
    sudo -n sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'
  fi
}

if [[ "$COLD_SAMPLES" != "0" ]]; then
  if ! drop_page_cache 2>/dev/null; then
    die "cannot drop the Linux page cache. Cold samples need root or passwordless sudo for: sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches'. Configure that, or pass --cold-samples 0 to run hot samples only."
  fi
fi

if [[ -z "$DUCKDB_DIR" ]]; then
  DUCKDB_DIR="$(dirname -- "$TDB_DATA_DIR")/duckdb_fair"
fi
if [[ -z "$REFERENCE_JSON" ]]; then
  REFERENCE_JSON="${OUT%.json}.tdb_reference.json"
fi

# tpch_bench --load-only deletes its --data-dir before loading. These checks run before the
# mkdir below and before any tpch_bench call, so nothing outside a new or empty directory
# can be deleted.
if [[ "$LOAD_TDB" == "1" ]]; then
  command -v realpath >/dev/null 2>&1 || die "--load-tdb needs realpath (GNU coreutils)"
  if [[ -L "$TDB_DATA_DIR" ]]; then
    die "--load-tdb: --tdb-data-dir '$TDB_DATA_DIR' is a symbolic link; pass a real directory path"
  fi
  if [[ -e "$TDB_DATA_DIR" ]]; then
    [[ -d "$TDB_DATA_DIR" ]] || die "--load-tdb: --tdb-data-dir '$TDB_DATA_DIR' exists and is not a directory"
    [[ -r "$TDB_DATA_DIR" && -x "$TDB_DATA_DIR" ]] || die "--load-tdb: cannot read --tdb-data-dir '$TDB_DATA_DIR'"
    if ! dir_is_empty "$TDB_DATA_DIR"; then
      die "--load-tdb refuses to replace the non-empty --tdb-data-dir '$TDB_DATA_DIR' (tpch_bench --load-only deletes it first); remove it yourself or pass a new directory"
    fi
  fi
  tdb_data_real="$(realpath -m -- "$TDB_DATA_DIR")" || die "cannot resolve --tdb-data-dir '$TDB_DATA_DIR'"
  for path_pair in \
      "--parquet-dir=$PARQUET_DIR" \
      "--out=$OUT" \
      "--reference-json=$REFERENCE_JSON" \
      "--duckdb-dir=$DUCKDB_DIR"; do
    path_flag="${path_pair%%=*}"
    path_value="${path_pair#*=}"
    path_real="$(realpath -m -- "$path_value")" || die "cannot resolve $path_flag '$path_value'"
    if path_inside "$path_real" "$tdb_data_real"; then
      die "--load-tdb: $path_flag '$path_value' lies inside --tdb-data-dir '$TDB_DATA_DIR', which tpch_bench --load-only deletes"
    fi
  done
fi

mkdir -p -- "$DUCKDB_DIR" "$(dirname -- "$OUT")" "$(dirname -- "$REFERENCE_JSON")"

SF_ARGS=()
if [[ -n "$SF" ]]; then
  SF_ARGS=(--sf "$SF")
fi

# ---------------------------------------------------------------------------
# Optional TrajectDB load
# ---------------------------------------------------------------------------
if [[ "$LOAD_TDB" == "1" ]]; then
  printf '[fair] loading TrajectDB into %s (tpch_bench --load-only)\n' "$TDB_DATA_DIR" >&2
  if ! "$TDB_BIN" --parquet-dir "$PARQUET_DIR" --data-dir "$TDB_DATA_DIR" --load-only \
      "${SF_ARGS[@]}" "${TDB_ARGS[@]}"; then
    die "tpch_bench --load-only failed"
  fi
fi

# ---------------------------------------------------------------------------
# Environment record (values are passed to the checker, which writes the JSON)
# ---------------------------------------------------------------------------
first_match() {
  # $1 = sed expression that prints the wanted value; reads stdin; prints the first match.
  sed -n "$1" | head -n 1
}

mount_of() {
  findmnt -no SOURCE,FSTYPE,OPTIONS --target "$1" 2>/dev/null || printf 'unknown'
}

disk_of() {
  local src parent info
  src="$(findmnt -no SOURCE --target "$1" 2>/dev/null || true)"
  if [[ -z "$src" || ! -b "$src" ]]; then
    printf 'unknown'
    return 0
  fi
  parent="$(lsblk -no PKNAME -- "$src" 2>/dev/null | head -n 1 || true)"
  if [[ -n "$parent" ]]; then
    info="$(lsblk -dno NAME,MODEL,ROTA,SIZE -- "/dev/$parent" 2>/dev/null || true)"
  else
    info="$(lsblk -dno NAME,MODEL,ROTA,SIZE -- "$src" 2>/dev/null || true)"
  fi
  printf '%s' "${info:-unknown}"
}

read_first_line() {
  if [[ -r "$1" ]]; then
    head -n 1 -- "$1"
  else
    printf 'unavailable'
  fi
}

# uname -a includes the host name; it is replaced so the output carries no host name.
host_name="$(uname -n)"
uname_all="$(uname -a)"
if [[ -n "$host_name" ]]; then
  uname_all="${uname_all//"$host_name"/<host>}"
fi
kernel="$(uname -r)"
lscpu_out="$(lscpu 2>/dev/null || true)"
# util-linux 2.37+ indents some lscpu fields under "Vendor ID:", so leading blanks are allowed.
cpu_model="$(printf '%s\n' "$lscpu_out" | first_match 's/^[[:space:]]*Model name:[[:space:]]*//p' || true)"
cpu_count="$(printf '%s\n' "$lscpu_out" | first_match 's/^[[:space:]]*CPU(s):[[:space:]]*//p' || true)"
threads_per_core="$(printf '%s\n' "$lscpu_out" | first_match 's/^[[:space:]]*Thread(s) per core:[[:space:]]*//p' || true)"
cores_per_socket="$(printf '%s\n' "$lscpu_out" | first_match 's/^[[:space:]]*Core(s) per socket:[[:space:]]*//p' || true)"
sockets="$(printf '%s\n' "$lscpu_out" | first_match 's/^[[:space:]]*Socket(s):[[:space:]]*//p' || true)"
nproc_out="$(nproc 2>/dev/null || true)"
mem_total_kb="$(first_match 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' < /proc/meminfo || true)"
thp="$(read_first_line /sys/kernel/mm/transparent_hugepage/enabled)"
governor="$(read_first_line /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor)"
tdb_mount="$(mount_of "$TDB_DATA_DIR")"
tdb_disk="$(disk_of "$TDB_DATA_DIR")"
duckdb_mount="$(mount_of "$DUCKDB_DIR")"
duckdb_disk="$(disk_of "$DUCKDB_DIR")"
duckdb_version="$("$PYTHON_BIN" -c 'import duckdb; print(duckdb.__version__)' 2>/dev/null || printf 'unknown')"
pyarrow_version="$("$PYTHON_BIN" -c 'import pyarrow; print(pyarrow.__version__)' 2>/dev/null || printf 'unknown')"
python_version="$("$PYTHON_BIN" -c 'import platform; print(platform.python_version())' 2>/dev/null || printf 'unknown')"
tdb_bin_sha256="$(sha256sum -- "$TDB_BIN" 2>/dev/null | cut -d ' ' -f 1 || true)"
tdb_git_sha="unknown"
tdb_git_dirty="unknown"
bin_dir="$(cd -- "$(dirname -- "$TDB_BIN")" && pwd)"
if git_sha="$(git -C "$bin_dir" rev-parse HEAD 2>/dev/null)"; then
  tdb_git_sha="$git_sha"
  if git -C "$bin_dir" diff --quiet HEAD -- 2>/dev/null; then
    tdb_git_dirty="false"
  else
    tdb_git_dirty="true"
  fi
fi

ENV_ITEMS=(
  "--env-item=uname_a=${uname_all}"
  "--env-item=kernel=${kernel}"
  "--env-item=cpu_model=${cpu_model:-unknown}"
  "--env-item=lscpu_cpus=${cpu_count:-unknown}"
  "--env-item=lscpu_threads_per_core=${threads_per_core:-unknown}"
  "--env-item=lscpu_cores_per_socket=${cores_per_socket:-unknown}"
  "--env-item=lscpu_sockets=${sockets:-unknown}"
  "--env-item=nproc=${nproc_out:-unknown}"
  "--env-item=mem_total_kib=${mem_total_kb:-unknown}"
  "--env-item=transparent_hugepage=${thp}"
  "--env-item=cpu0_scaling_governor=${governor}"
  "--env-item=trajectdb_data_mount=${tdb_mount}"
  "--env-item=trajectdb_data_disk=${tdb_disk}"
  "--env-item=duckdb_dir_mount=${duckdb_mount}"
  "--env-item=duckdb_dir_disk=${duckdb_disk}"
  "--env-item=duckdb_version=${duckdb_version}"
  "--env-item=pyarrow_version=${pyarrow_version}"
  "--env-item=python_version=${python_version}"
  "--env-item=tpch_bench_sha256=${tdb_bin_sha256:-unknown}"
  "--env-item=tpch_bench_git_sha=${tdb_git_sha}"
  "--env-item=tpch_bench_git_dirty=${tdb_git_dirty}"
  "--env-item=tpch_bench_git_note=HEAD of the checkout that holds the binary; tpch_bench_sha256 identifies the binary itself"
)

# ---------------------------------------------------------------------------
# Reference run: exact SQL text (Q11 FRACTION included) and rows for parity
# ---------------------------------------------------------------------------
printf '[fair] TrajectDB reference run (rows for the parity check)\n' >&2
if ! "$TDB_BIN" --data-dir "$TDB_DATA_DIR" --skip-load --tries 1 --out-json "$REFERENCE_JSON" \
    "${SF_ARGS[@]}" "${TDB_ARGS[@]}"; then
  die "tpch_bench reference run failed (see its output above)"
fi

# ---------------------------------------------------------------------------
# Fair protocol
# ---------------------------------------------------------------------------
CHECKER_ARGS=(
  "$CHECKER"
  --fair-protocol
  --tdb-json "$REFERENCE_JSON"
  --parquet-dir "$PARQUET_DIR"
  --out-json "$OUT"
  --tdb-bin "$TDB_BIN"
  --tdb-data-dir "$TDB_DATA_DIR"
  --duckdb-dir "$DUCKDB_DIR"
  --cold-samples "$COLD_SAMPLES"
  --hot-samples "$HOT_SAMPLES"
  --hot-warmups "$HOT_WARMUPS"
  --bootstrap-resamples "$BOOTSTRAP_RESAMPLES"
)
if [[ -n "$BOOTSTRAP_SEED" ]]; then
  CHECKER_ARGS+=(--bootstrap-seed "$BOOTSTRAP_SEED")
fi
if [[ "$DUCKDB_CLUSTERED" == "1" ]]; then
  CHECKER_ARGS+=(--duckdb-clustered --duckdb-cluster-shards "$DUCKDB_CLUSTER_SHARDS")
fi
if [[ "$KEEP_DUCKDB_FILES" == "1" ]]; then
  CHECKER_ARGS+=(--keep-duckdb-files)
fi
if [[ "$ALLOW_FEW_SAMPLES" == "1" ]]; then
  CHECKER_ARGS+=(--allow-few-samples)
fi
for tdb_arg in "${TDB_ARGS[@]}"; do
  CHECKER_ARGS+=("--tdb-arg=${tdb_arg}")
done
CHECKER_ARGS+=("${ENV_ITEMS[@]}")

printf '[fair] cold samples=%s hot samples=%s hot warm-ups=%s clustered DuckDB=%s\n' \
  "$COLD_SAMPLES" "$HOT_SAMPLES" "$HOT_WARMUPS" "$DUCKDB_CLUSTERED" >&2
exec "$PYTHON_BIN" "${CHECKER_ARGS[@]}"
