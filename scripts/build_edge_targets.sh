#!/usr/bin/env bash
# Cross-platform build & binary size measurement script for TrajectDB Edge.
# Compiles the zero-dependency `edge` profile (`opt-level="z"`, `lto="fat"`, `panic="abort"`, `strip=true`)
# across host native, WebAssembly (browser/workers), iOS, Android, and Raspberry Pi / Jetson targets.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${1:-host}"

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

has_target() {
  rustup target list --installed | grep -qx "$1"
}

build_host() {
  echo "==> Building host native edge library + trajectdb-edge CLI (--profile edge)..."
  cargo build --locked --no-default-features --features edge --profile edge --lib --bin trajectdb-edge
  if [[ "$(uname -s)" == "Darwin" ]] && command -v strip >/dev/null 2>&1; then
    strip target/edge/trajectdb-edge 2>/dev/null || true
    strip -x target/edge/libtrajectdb.dylib 2>/dev/null || true
  fi
  print_size "host trajectdb-edge (CLI)" "target/edge/trajectdb-edge"
  print_size "host libtrajectdb.dylib" "target/edge/libtrajectdb.dylib"
  print_size "host libtrajectdb.so" "target/edge/libtrajectdb.so"
  print_size "host libtrajectdb.a" "target/edge/libtrajectdb.a"
}

sync_playground_assets() {
  local wasm_src="$1"
  local playground_dir="docs/playground"
  mkdir -p "$playground_dir"

  if command -v wasm-opt >/dev/null 2>&1; then
    echo "==> Optimizing trajectdb.wasm with wasm-opt -Oz..."
    wasm-opt -Oz "$wasm_src" -o "$playground_dir/trajectdb.wasm"
  else
    cp "$wasm_src" "$playground_dir/trajectdb.wasm"
  fi
  chmod 644 "$playground_dir/trajectdb.wasm"
  cp sdk/wasm/trajectdb_wasm.mjs "$playground_dir/trajectdb_wasm.mjs"

  local raw_bytes gz_bytes
  raw_bytes=$(wc -c < "$playground_dir/trajectdb.wasm" | tr -d ' ')
  gz_bytes=$(gzip -9 -c "$playground_dir/trajectdb.wasm" | wc -c | tr -d ' ')
  if [[ "$raw_bytes" -gt 573440 ]]; then
    echo "error: playground trajectdb.wasm raw size ${raw_bytes} B exceeds 560 KiB (573440 B) budget!" >&2
    exit 1
  fi
  if [[ "$gz_bytes" -gt 184320 ]]; then
    echo "error: playground trajectdb.wasm gzip size ${gz_bytes} B exceeds 180 KiB (184320 B) budget!" >&2
    exit 1
  fi
  print_size "playground trajectdb.wasm" "$playground_dir/trajectdb.wasm"
  echo "  synced: $playground_dir/trajectdb.wasm + $playground_dir/trajectdb_wasm.mjs"
}

build_wasm() {
  local target="wasm32-unknown-unknown"
  if ! has_target "$target"; then
    echo "  [skip] $target not installed (install via: rustup target add $target)"
    return 0
  fi
  echo "==> Building WebAssembly edge cdylib ($target, --profile edge)..."
  cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
  local wasm_file="target/$target/edge/trajectdb.wasm"
  print_size "wasm32 trajectdb.wasm" "$wasm_file"
  sync_playground_assets "$wasm_file"
}

build_ios() {
  local target="aarch64-apple-ios"
  if ! has_target "$target"; then
    echo "  [skip] $target not installed (install via: rustup target add $target)"
    return 0
  fi
  echo "==> Building iOS staticlib ($target, --profile edge)..."
  cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
  print_size "iOS arm64 libtrajectdb.a" "target/$target/edge/libtrajectdb.a"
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
    print_size "Android $abi libtrajectdb.so" "target/$target/edge/libtrajectdb.so"
  done
}

build_xcframework() {
  if [[ "$(uname -s)" != "Darwin" ]] || ! command -v xcodebuild >/dev/null 2>&1; then
    echo "error: --xcframework requires macOS with xcodebuild installed" >&2
    exit 1
  fi
  local hdr_dir="target/xcframework-headers"
  local out_xc="sdk/swift/TrajectEdgeFFI.xcframework"
  rm -rf "$hdr_dir" "$out_xc"
  mkdir -p "$hdr_dir"
  cp sdk/c/trajectdb_edge.h "$hdr_dir/trajectdb_edge.h"
  cat > "$hdr_dir/module.modulemap" <<'EOF'
module TrajectEdgeFFI {
    header "trajectdb_edge.h"
    export *
}
EOF

  local args=()
  for target in "aarch64-apple-ios" "aarch64-apple-ios-sim" "aarch64-apple-darwin"; do
    if ! has_target "$target"; then
      echo "  [skip] $target not installed (install via: rustup target add $target)"
      continue
    fi
    echo "==> Building Apple staticlib ($target, --profile edge)..."
    cargo build --locked --target "$target" --no-default-features --features edge --profile edge --lib
    local lib="target/$target/edge/libtrajectdb.a"
    print_size "$target libtrajectdb.a" "$lib"
    args+=(-library "$lib" -headers "$hdr_dir")
  done

  if [[ ${#args[@]} -eq 0 ]]; then
    echo "error: no Apple Rust targets installed for --xcframework" >&2
    exit 1
  fi

  echo "==> Packaging $out_xc..."
  xcodebuild -create-xcframework "${args[@]}" -output "$out_xc"
  echo "  staged: $out_xc"
}

stage_npm_package() {
  build_wasm
  local wasm_file="target/wasm32-unknown-unknown/edge/trajectdb.wasm"
  if [[ ! -f "$wasm_file" ]]; then
    echo "error: $wasm_file was not produced (install wasm32-unknown-unknown target)" >&2
    exit 1
  fi
  local gz_bytes
  gz_bytes=$(gzip -9 -c "$wasm_file" | wc -c | tr -d ' ')
  if [[ "$gz_bytes" -gt 184320 ]]; then
    echo "error: trajectdb.wasm gzip size ${gz_bytes} B exceeds 180 KiB (184320 B) budget!" >&2
    exit 1
  fi
  local stage_dir="target/npm-stage"
  rm -rf "$stage_dir"
  mkdir -p "$stage_dir"
  cp "$wasm_file" "$stage_dir/trajectdb.wasm"
  cp sdk/wasm/trajectdb_wasm.mjs "$stage_dir/trajectdb_wasm.mjs"
  cp sdk/wasm/trajectdb_wasm.d.ts "$stage_dir/trajectdb_wasm.d.ts"
  cp sdk/wasm/package.json "$stage_dir/package.json"
  echo "==> Staged npm package @future-agi/trajectdb-edge in $stage_dir (WASM gzip: ${gz_bytes} B <= 180 KiB)"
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
  all)
    build_host
    build_wasm
    build_ios
    build_android
    build_pi
    ;;
  *)
    echo "Usage: $0 [host|wasm|ios|android|pi|--xcframework|--npm-stage|all]" >&2
    exit 1
    ;;
esac
