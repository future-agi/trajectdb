#!/usr/bin/env bash
# Cross-platform build & binary size measurement script for TrajectDB Edge.
# Compiles the zero-dependency `edge` profile (`opt-level="z"`, `lto="fat"`, `panic="abort"`, `strip=true`)
# across host native, WebAssembly (browser/workers), iOS, Android, and Raspberry Pi / Jetson targets.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:-host}"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
WASM_OUTPUT_DIR="$TARGET_DIR/wasm32-unknown-unknown/edge"
WASM_CANDIDATE="$WASM_OUTPUT_DIR/trajectdb.candidate.wasm"

# Strict WASM size budgets: <= 600 KiB raw AND <= 215 KiB gzip.
WASM_MAX_RAW_BYTES="${WASM_MAX_RAW_BYTES:-614400}"   # 600 KiB
WASM_MAX_GZIP_BYTES="${WASM_MAX_GZIP_BYTES:-220160}" # 215 KiB

print_size() {
  local label="$1"
  local file="$2"
  if [[ -f "$file" ]]; then
    local raw_bytes gz_bytes raw_kb gz_kb
    raw_bytes=$(wc -c < "$file" | tr -d ' ')
    gz_bytes=$(gzip -9 -c "$file" | wc -c | tr -d ' ')
    raw_kb=$(awk "BEGIN { printf \"%.1f\", $raw_bytes / 1024 }")
    gz_kb=$(awk "BEGIN { printf \"%.1f\", $gz_bytes / 1024 }")
    printf "  %-34s %9s B (%6s KiB) | gzip: %8s B (%6s KiB)\n" \
      "$label" "$raw_bytes" "$raw_kb" "$gz_bytes" "$gz_kb"
  fi
}

check_wasm_budget() {
  local file="$1"
  local label="$2"
  if [[ ! -f "$file" ]]; then
    echo "error: WASM artifact not found: $file" >&2
    exit 1
  fi
  local raw_bytes gz_bytes raw_budget_kb gz_budget_kb raw_report gz_report failed=0
  raw_bytes=$(wc -c < "$file" | tr -d ' ')
  gz_bytes=$(gzip -9 -c "$file" | wc -c | tr -d ' ')
  raw_budget_kb=$(awk "BEGIN { printf \"%.0f\", $WASM_MAX_RAW_BYTES / 1024 }")
  gz_budget_kb=$(awk "BEGIN { printf \"%.0f\", $WASM_MAX_GZIP_BYTES / 1024 }")
  # gzip output is never empty, even for an empty input. Zero bytes means the
  # compressor did not run, and the gzip limit would otherwise pass unchecked.
  if [[ ! "$raw_bytes" =~ ^[0-9]+$ || ! "$gz_bytes" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: ${label} size check produced no measurements (raw='${raw_bytes}', gzip='${gz_bytes}')" >&2
    exit 1
  fi
  # Measure both sizes before deciding, so a rejection reports raw and gzip together.
  raw_report="raw=${raw_bytes} B"
  if [[ "$raw_bytes" -eq 0 ]]; then
    raw_report+=" is empty"
    failed=1
  elif [[ "$raw_bytes" -gt "$WASM_MAX_RAW_BYTES" ]]; then
    raw_report+=" exceeds ${raw_budget_kb} KiB (${WASM_MAX_RAW_BYTES} B) budget"
    failed=1
  else
    raw_report+=" <= ${raw_budget_kb} KiB"
  fi
  gz_report="gzip=${gz_bytes} B"
  if [[ "$gz_bytes" -gt "$WASM_MAX_GZIP_BYTES" ]]; then
    gz_report+=" exceeds ${gz_budget_kb} KiB (${WASM_MAX_GZIP_BYTES} B) budget"
    failed=1
  else
    gz_report+=" <= ${gz_budget_kb} KiB"
  fi
  if [[ "$failed" -ne 0 ]]; then
    echo "error: ${label} ${raw_report}, ${gz_report}" >&2
    exit 1
  fi
  echo "  ${label}: ${raw_report}, ${gz_report}"
}

optimize_wasm_binary() {
  local wasm_src="$1"
  local wasm_dst="$2"
  local pre_raw pre_gz
  pre_raw=$(wc -c < "$wasm_src" | tr -d ' ')
  pre_gz=$(gzip -9 -c "$wasm_src" | wc -c | tr -d ' ')
  echo "  pre-opt:  raw=${pre_raw} B | gzip=${pre_gz} B"
  local best_file="$wasm_src"
  local best_raw="$pre_raw"
  local best_gz="$pre_gz"
  local best_label="pre-opt"
  if command -v wasm-opt >/dev/null 2>&1; then
    local flags="--enable-bulk-memory --enable-nontrapping-float-to-int --enable-sign-ext --enable-mutable-globals --strip-debug --strip-producers"
    # Each candidate is one pass list; the smallest gzip within the raw budget wins. The last one
    # runs whole-program flow analysis (--gufa) and dead-argument elimination before -O1, which
    # -O1 alone does not, and repeats -O1 until the size stops shrinking. Older wasm-opt releases
    # (for example the Ubuntu 24.04 binaryen package) reject `--gufa`; a candidate the installed
    # wasm-opt rejects is skipped, and the size budget is still checked on whichever file wins.
    # Without --gufa the remaining candidates have measured over the gzip budget, so that check can
    # fail; docs/playground.md tells the reader to install a wasm-opt that accepts --gufa.
    local candidate=0 opt_level
    for opt_level in "-O1" "-Oz" "--gufa --dae-optimizing -O1 --converge"; do
      candidate=$((candidate + 1))
      echo "==> Optimizing trajectdb.wasm with Binaryen wasm-opt ${opt_level}..."
      local tmp_opt="${wasm_dst}.opt${candidate}.tmp"
      # shellcheck disable=SC2086
      if ! wasm-opt $flags $opt_level "$wasm_src" -o "$tmp_opt"; then
        echo "  [skip] installed wasm-opt rejected ${opt_level}"
        rm -f "$tmp_opt"
        continue
      fi
      local cand_raw cand_gz
      cand_raw=$(wc -c < "$tmp_opt" | tr -d ' ')
      cand_gz=$(gzip -9 -c "$tmp_opt" | wc -c | tr -d ' ')
      echo "  post-opt (${opt_level}): raw=${cand_raw} B | gzip=${cand_gz} B"
      if [[ "$cand_raw" -le "$WASM_MAX_RAW_BYTES" ]] && { [[ "$best_raw" -gt "$WASM_MAX_RAW_BYTES" ]] || [[ "$cand_gz" -lt "$best_gz" ]]; }; then
        if [[ "$best_file" != "$wasm_src" ]]; then
          rm -f "$best_file"
        fi
        best_file="$tmp_opt"
        best_raw="$cand_raw"
        best_gz="$cand_gz"
        best_label="wasm-opt ${opt_level}"
      else
        rm -f "$tmp_opt"
      fi
    done
    echo "  [selected] ${best_label}: raw=${best_raw} B | gzip=${best_gz} B"
    if [[ "$best_file" == "$wasm_src" ]]; then
      cp "$wasm_src" "$wasm_dst"
    else
      mv "$best_file" "$wasm_dst"
    fi
  else
    echo "  [note] optional wasm-opt (Binaryen) not installed; shipping rustc --profile edge (opt-level=\"z\") WASM directly"
    cp "$wasm_src" "$wasm_dst"
  fi
  chmod 644 "$wasm_dst"
}

has_target() {
  rustup target list --installed | grep -qx "$1"
}

build_host() {
  echo "==> Building host native edge library + trajectdb-edge CLI (--profile edge)..."
  cargo build --locked --no-default-features --features edge --profile edge --lib --bin trajectdb-edge
  if [[ "$(uname -s)" == "Darwin" ]] && command -v strip >/dev/null 2>&1; then
    strip "$TARGET_DIR/edge/trajectdb-edge" 2>/dev/null || true
    strip -x "$TARGET_DIR/edge/libtrajectdb.dylib" 2>/dev/null || true
  fi
  print_size "host trajectdb-edge (CLI)" "$TARGET_DIR/edge/trajectdb-edge"
  print_size "host libtrajectdb.dylib" "$TARGET_DIR/edge/libtrajectdb.dylib"
  print_size "host libtrajectdb.so" "$TARGET_DIR/edge/libtrajectdb.so"
  print_size "host libtrajectdb.a" "$TARGET_DIR/edge/libtrajectdb.a"
}

sync_playground_assets() {
  local wasm_src="$1"
  local playground_dir="docs/playground"
  check_wasm_budget "$wasm_src" "playground trajectdb.wasm"
  mkdir -p "$playground_dir" "sdk/wasm"

  cp "$wasm_src" "sdk/wasm/trajectdb.wasm"
  cp "$wasm_src" "$playground_dir/trajectdb.wasm"
  cp sdk/wasm/trajectdb_wasm.mjs "$playground_dir/trajectdb_wasm.mjs"
  chmod 644 "sdk/wasm/trajectdb.wasm" "$playground_dir/trajectdb.wasm" "$playground_dir/trajectdb_wasm.mjs"

  echo "  synced: sdk/wasm/trajectdb.wasm + $playground_dir/trajectdb.wasm + $playground_dir/trajectdb_wasm.mjs"
}

build_wasm() {
  local target="wasm32-unknown-unknown"
  if ! has_target "$target"; then
    if [[ "$MODE" == "wasm" || "$MODE" == "--npm-stage" ]]; then
      echo "error: $target not installed (install via: rustup target add $target)" >&2
      exit 1
    fi
    echo "  [skip] $target not installed (install via: rustup target add $target)"
    return 0
  fi
  echo "==> Building WebAssembly edge cdylib ($target, --profile edge)..."
  cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
  local wasm_file="$WASM_OUTPUT_DIR/trajectdb.wasm"
  print_size "wasm32 trajectdb.wasm" "$wasm_file"
  optimize_wasm_binary "$wasm_file" "$WASM_CANDIDATE"
  if [[ "$MODE" != "--npm-stage" ]]; then
    sync_playground_assets "$WASM_CANDIDATE"
  fi
}

build_ios() {
  local target="aarch64-apple-ios"
  if ! has_target "$target"; then
    echo "  [skip] $target not installed (install via: rustup target add $target)"
    return 0
  fi
  echo "==> Building iOS staticlib ($target, --profile edge)..."
  cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
  print_size "iOS arm64 libtrajectdb.a" "$TARGET_DIR/$target/edge/libtrajectdb.a"
}

build_android() {
  for pair in \
    "aarch64-linux-android:arm64-v8a" \
    "armv7-linux-androideabi:armeabi-v7a" \
    "x86_64-linux-android:x86_64"; do
    local target="${pair%%:*}"
    local abi="${pair##*:}"
    if ! has_target "$target"; then
      echo "  [skip] $target ($abi) not installed (install via: rustup target add $target)"
      continue
    fi
    echo "==> Building Android $abi cdylib ($target, --profile edge)..."
    cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
    print_size "Android $abi libtrajectdb.so" "$TARGET_DIR/$target/edge/libtrajectdb.so"
  done
}

build_xcframework() {
  if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcodebuild >/dev/null 2>&1; then
    echo "error: --xcframework requires macOS with xcodebuild installed" >&2
    exit 1
  fi
  local hdr_dir="$TARGET_DIR/xcframework-headers"
  local out_xc="sdk/swift/TrajectEdgeFFI.xcframework"
  local stage_xc="$TARGET_DIR/TrajectEdgeFFI.xcframework.staging"
  local backup_xc="$TARGET_DIR/TrajectEdgeFFI.xcframework.backup"
  rm -rf "$hdr_dir" "$stage_xc" "$backup_xc"
  mkdir -p "$hdr_dir"
  cp sdk/c/trajectdb_edge.h "$hdr_dir/trajectdb_edge.h"
  cat > "$hdr_dir/module.modulemap" <<'EOF'
module TrajectEdgeFFI {
    header "trajectdb_edge.h"
    export *
}
EOF

  local required_targets="${TRAJECTDB_XCFRAMEWORK_REQUIRED_TARGETS:-}"
  if [[ "${TRAJECTDB_XCFRAMEWORK_STRICT:-0}" == "1" && -z "$required_targets" ]]; then
    required_targets="aarch64-apple-ios aarch64-apple-ios-sim aarch64-apple-darwin"
  fi
  local missing_required=()
  if [[ -n "$required_targets" ]]; then
    local req
    for req in $required_targets; do
      if ! has_target "$req"; then
        if [[ "$req" == *visionos* ]] && [[ "${TRAJECTDB_VISIONOS_BUILD_STD:-0}" == "1" ]]; then
          continue
        fi
        missing_required+=("$req")
      fi
    done
    if [[ ${#missing_required[@]} -gt 0 ]]; then
      echo "error: missing required Apple Rust targets for --xcframework: ${missing_required[*]}" >&2
      exit 1
    fi
  fi

  local args=()
  local built_count=0
  for target in \
    "aarch64-apple-ios" \
    "aarch64-apple-ios-sim" \
    "aarch64-apple-darwin" \
    "aarch64-apple-visionos" \
    "aarch64-apple-visionos-sim"; do
    if has_target "$target"; then
      echo "==> Building Apple staticlib ($target, --profile edge)..."
      cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
    elif [[ "$target" == *visionos* ]] && [[ "${TRAJECTDB_VISIONOS_BUILD_STD:-0}" == "1" ]]; then
      echo "==> Building Apple visionOS staticlib ($target, --profile edge, -Z build-std)..."
      cargo +nightly build --locked -Z build-std=std,panic_abort --target "$target" \
        --no-default-features --features edge --profile edge --lib
    else
      if [[ "$target" == *visionos* ]]; then
        echo "  [skip] $target not installed (install via: rustup target add $target, or set TRAJECTDB_VISIONOS_BUILD_STD=1 with nightly + rust-src)"
      else
        echo "  [skip] $target not installed (install via: rustup target add $target)"
      fi
      continue
    fi
    local lib="$TARGET_DIR/$target/edge/libtrajectdb.a"
    print_size "$target libtrajectdb.a" "$lib"
    args+=(-library "$lib" -headers "$hdr_dir")
    built_count=$((built_count + 1))
  done

  if [[ "$built_count" -eq 0 ]]; then
    echo "error: no Apple Rust targets installed for --xcframework" >&2
    exit 1
  fi

  echo "==> Packaging staged XCFramework ($built_count slice(s))..."
  xcodebuild -create-xcframework "${args[@]}" -output "$stage_xc"
  if [[ ! -f "$stage_xc/Info.plist" ]]; then
    rm -rf "$stage_xc"
    echo "error: staged XCFramework missing Info.plist; previous $out_xc left untouched" >&2
    exit 1
  fi
  local plist_slices
  plist_slices=$(grep -c "<key>LibraryIdentifier</key>" "$stage_xc/Info.plist" || true)
  if [[ "$plist_slices" -lt "$built_count" ]]; then
    rm -rf "$stage_xc"
    echo "error: staged XCFramework Info.plist lists $plist_slices slice(s) < expected $built_count; previous $out_xc left untouched" >&2
    exit 1
  fi

  # Atomically swap staged XCFramework into place so failures never delete a prior good bundle.
  if [[ -e "$out_xc" ]]; then
    mv "$out_xc" "$backup_xc"
  fi
  if ! mv "$stage_xc" "$out_xc"; then
    if [[ -e "$backup_xc" ]]; then
      mv "$backup_xc" "$out_xc" || true
    fi
    rm -rf "$stage_xc"
    echo "error: failed to move staged XCFramework into $out_xc" >&2
    exit 1
  fi
  rm -rf "$backup_xc"
  echo "  staged: $out_xc ($built_count slice(s) verified)"
}

stage_npm_package() {
  build_wasm
  if [[ ! -f "$WASM_CANDIDATE" ]]; then
    echo "error: $WASM_CANDIDATE was not produced (install wasm32-unknown-unknown target)" >&2
    exit 1
  fi
  local stage_dir="$TARGET_DIR/npm-stage"
  rm -rf "$stage_dir"
  mkdir -p "$stage_dir"
  cp "$WASM_CANDIDATE" "$stage_dir/trajectdb.wasm"
  chmod 644 "$stage_dir/trajectdb.wasm"
  check_wasm_budget "$stage_dir/trajectdb.wasm" "npm-stage trajectdb.wasm"
  cp sdk/wasm/trajectdb_wasm.mjs "$stage_dir/trajectdb_wasm.mjs"
  cp sdk/wasm/trajectdb_wasm.d.ts "$stage_dir/trajectdb_wasm.d.ts"
  cp sdk/wasm/package.json "$stage_dir/package.json"
  cp sdk/wasm/README.md "$stage_dir/README.md"
  cp LICENSE "$stage_dir/LICENSE"
  local raw_bytes gz_bytes raw_budget_kb gz_budget_kb
  raw_bytes=$(wc -c < "$stage_dir/trajectdb.wasm" | tr -d ' ')
  gz_bytes=$(gzip -9 -c "$stage_dir/trajectdb.wasm" | wc -c | tr -d ' ')
  raw_budget_kb=$(awk "BEGIN { printf \"%.0f\", $WASM_MAX_RAW_BYTES / 1024 }")
  gz_budget_kb=$(awk "BEGIN { printf \"%.0f\", $WASM_MAX_GZIP_BYTES / 1024 }")
  echo "==> Staged npm package @future-agi/trajectdb-edge in $stage_dir (WASM raw: ${raw_bytes} B <= ${raw_budget_kb} KiB, gzip: ${gz_bytes} B <= ${gz_budget_kb} KiB)"
  ls -lh "$stage_dir"
}

build_pi() {
  for target in "aarch64-unknown-linux-gnu" "armv7-unknown-linux-gnueabihf"; do
    if ! has_target "$target"; then
      echo "  [skip] $target not installed (install via: rustup target add $target)"
      continue
    fi
    echo "==> Building Raspberry Pi / Jetson ($target, --profile edge)..."
    cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib --bin trajectdb-edge
    print_size "$target trajectdb-edge" "target/$target/edge/trajectdb-edge"
    print_size "$target libtrajectdb.so" "target/$target/edge/libtrajectdb.so"
    print_size "$target libtrajectdb.a" "target/$target/edge/libtrajectdb.a"
  done
}

case "$MODE" in
  host)          build_host ;;
  wasm)          build_wasm ;;
  ios)           build_ios ;;
  android)       build_android ;;
  pi)            build_pi ;;
  --xcframework) build_xcframework ;;
  --npm-stage)   stage_npm_package ;;
  --check-wasm)  check_wasm_budget "${2:-sdk/wasm/trajectdb.wasm}" "shipped trajectdb.wasm" ;;
  all)
    build_host
    build_wasm
    build_ios
    build_android
    build_pi
    ;;
  *)
    echo "Usage: $0 [host|wasm|ios|android|pi|--xcframework|--npm-stage|--check-wasm [PATH]|all]" >&2
    exit 1
    ;;
esac
