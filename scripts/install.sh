#!/usr/bin/env bash
# Universal TrajectDB Installer (Linux amd64/arm64, macOS arm64)
# Verifies SHA-256 checksums on release downloads, builds locally if requested, and optionally
# installs the standalone pgAdmin-style TrajectDB Studio (`--with-studio`). Outside a direct
# invocation from a TrajectDB checkout, the binary archive and both Studio files are verified
# before either is installed; piped runs never execute local files from the working directory.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.14.4/scripts/install.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.14.4/scripts/install.sh | bash -s -- --with-studio
#   TRAJECTDB_BUILD_LOCAL=1 ./scripts/install.sh --with-studio
set -eu

VERSION="${TRAJECTDB_VERSION:-v1.14.4}"
REPO="${TRAJECTDB_REPO:-future-agi/trajectdb}"
WITH_STUDIO=0

usage() {
  _default_dir="${INSTALL_DIR:-${HOME:-~}/.local/bin}"
  echo "TrajectDB Universal Installer"
  echo "  ./install.sh                  Install trajectdb binary to ${_default_dir}"
  echo "  ./install.sh --with-studio    Also install standalone TrajectDB Studio browser IDE"
}

for arg in "$@"; do
  case "$arg" in
    --with-studio) WITH_STUDIO=1 ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: ${arg}" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -n "${INSTALL_DIR:-}" ]; then
  INSTALL_DIR="$INSTALL_DIR"
elif [ -n "${HOME:-}" ]; then
  INSTALL_DIR="$HOME/.local/bin"
else
  echo "ERROR: HOME is not set; set INSTALL_DIR explicitly." >&2
  exit 1
fi

if [ -d "${INSTALL_DIR}/trajectdb" ]; then
  echo "ERROR: ${INSTALL_DIR}/trajectdb is a directory; refusing to install." >&2
  exit 1
fi

if [ "$WITH_STUDIO" -eq 1 ] && ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 (>= 3.9) is required to run TrajectDB Studio (--with-studio); nothing was installed." >&2
  exit 1
fi

# Resolve the checkout root only from this script's own path when invoked as a file under
# <checkout>/scripts/install.sh (never when piped over stdin).
SCRIPT_CHECKOUT_ROOT=""
if [ -n "${0:-}" ] && [ -f "$0" ]; then
  _script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
  _script_name="$(basename -- "$0")"
  if [ "$_script_name" = "install.sh" ] && [ "$(basename -- "$_script_dir")" = "scripts" ]; then
    _cand_root="$(dirname -- "$_script_dir")"
    if [ -f "${_cand_root}/Cargo.toml" ] && grep -q 'name = "trajectdb"' "${_cand_root}/Cargo.toml"; then
      SCRIPT_CHECKOUT_ROOT="$_cand_root"
    fi
  fi
fi

# Copy Studio from the checkout only when this script itself resides in that TrajectDB checkout
# and is invoked from that checkout root (or with TRAJECTDB_BUILD_LOCAL=1). Piped runs and
# arbitrary working directories always download and checksum-verify Studio from the release tag.
STUDIO_FROM_CHECKOUT=0
if [ "$WITH_STUDIO" -eq 1 ] && [ -n "$SCRIPT_CHECKOUT_ROOT" ] && [ -f "${SCRIPT_CHECKOUT_ROOT}/studio/install.sh" ]; then
  _cwd_phys="$(pwd -P)"
  if [ "$_cwd_phys" = "$SCRIPT_CHECKOUT_ROOT" ] || [ "${TRAJECTDB_BUILD_LOCAL:-0}" = "1" ]; then
    STUDIO_FROM_CHECKOUT=1
  fi
fi

STUDIO_SHARE_DIR=""
if [ "$WITH_STUDIO" -eq 1 ]; then
  if [ -n "${TRAJECTDB_STUDIO_SHARE_DIR:-}" ]; then
    STUDIO_SHARE_DIR="$TRAJECTDB_STUDIO_SHARE_DIR"
  elif [ -n "${HOME:-}" ]; then
    STUDIO_SHARE_DIR="$HOME/.local/share/trajectdb-studio"
  else
    echo "ERROR: HOME is not set; set TRAJECTDB_STUDIO_SHARE_DIR explicitly when using --with-studio." >&2
    exit 1
  fi
fi

BUILD_LOCAL=0
if [ "${TRAJECTDB_BUILD_LOCAL:-0}" = "1" ]; then
  BUILD_LOCAL=1
fi

NEED_RELEASE_ASSETS=1
if [ "$BUILD_LOCAL" -eq 1 ] && { [ "$WITH_STUDIO" -ne 1 ] || [ "$STUDIO_FROM_CHECKOUT" -eq 1 ]; }; then
  NEED_RELEASE_ASSETS=0
fi

if [ "$NEED_RELEASE_ASSETS" -eq 1 ]; then
  if [ "$VERSION" = "latest" ]; then
    LATEST_ENDPOINT="https://github.com/${REPO}/releases/latest"
    LATEST_PREFIX="https://github.com/${REPO}/releases/tag/"
    if ! LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$LATEST_ENDPOINT")"; then
      echo "ERROR: Failed to resolve latest release tag from ${LATEST_ENDPOINT}. Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
      exit 1
    fi
    case "$LATEST_URL" in
      "${LATEST_PREFIX}"*)
        VERSION="${LATEST_URL#"$LATEST_PREFIX"}"
        ;;
      *)
        echo "ERROR: Unexpected redirect URL '${LATEST_URL}' while resolving latest release tag (expected prefix '${LATEST_PREFIX}'). Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
        exit 1
        ;;
    esac
    if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ] || [ "$VERSION" = "releases" ]; then
      echo "ERROR: Could not resolve latest release tag for ${REPO} (got '${VERSION}'). Set TRAJECTDB_VERSION=vX.Y.Z explicitly." >&2
      exit 1
    fi
  fi

  case "$VERSION" in
    ""|*[!A-Za-z0-9._+-]*)
      echo "ERROR: Invalid TRAJECTDB_VERSION tag: '${VERSION}'" >&2
      exit 1
      ;;
  esac
fi

BASE_URL="${TRAJECTDB_DOWNLOAD_BASE_URL:-https://github.com/${REPO}/releases/download/${VERSION}}"
STUDIO_RAW_BASE="${TRAJECTDB_STUDIO_RAW_URL:-https://raw.githubusercontent.com/${REPO}/${VERSION}/studio}"

TMP_DIR="$(mktemp -d)"
STAGED_BIN=""
cleanup() {
  rm -rf "$TMP_DIR"
  if [ -n "$STAGED_BIN" ]; then
    rm -f "$STAGED_BIN"
  fi
}
on_signal() {
  _sig="$1"
  cleanup
  trap - "$_sig" EXIT
  kill -s "$_sig" "$$"
}
trap cleanup EXIT
trap 'on_signal HUP' HUP
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
STUDIO_STAGE_DIR="${TMP_DIR}/studio-stage"

# Stage the candidate binary under INSTALL_DIR before executing --version so hosts whose
# temporary directory is mounted noexec can still verify the binary, and atomically rename
# it into place only after --version succeeds.
install_verified_binary() {
  _src_bin="$1"
  _err_hint="$2"
  STAGED_BIN="$(mktemp "${INSTALL_DIR}/.trajectdb.tmp.XXXXXX")"
  cp "$_src_bin" "$STAGED_BIN"
  chmod 0755 "$STAGED_BIN"
  if ! INSTALLED_VER="$("$STAGED_BIN" --version 2>&1)"; then
    echo "ERROR: trajectdb binary failed to execute (--version): ${INSTALLED_VER}" >&2
    if [ -n "$_err_hint" ]; then
      echo "$_err_hint" >&2
    fi
    exit 1
  fi
  if [ -d "${INSTALL_DIR}/trajectdb" ]; then
    echo "ERROR: ${INSTALL_DIR}/trajectdb is a directory; refusing to install." >&2
    exit 1
  fi
  mv -f "$STAGED_BIN" "${INSTALL_DIR}/trajectdb"
  STAGED_BIN=""
}

verify_sha256_entry() {
  _file="$1"
  _entry_name="$2"
  _sums_file="$3"
  _expected="$(awk -v target="$_entry_name" '$2 == target || $2 == ("studio/" target) { print $1; exit }' "$_sums_file")"
  if [ -z "$_expected" ]; then
    echo "ERROR: ${_entry_name} not found in SHA256SUMS.txt" >&2
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    _actual="$(sha256sum "$_file" | awk '{print $1}')"
  else
    _actual="$(shasum -a 256 "$_file" | awk '{print $1}')"
  fi
  if [ "$_expected" != "$_actual" ]; then
    echo "ERROR: Checksum mismatch for ${_entry_name}! expected=${_expected} actual=${_actual}" >&2
    return 1
  fi
}

# Download both Studio files into the temporary directory and verify them. This runs before the
# trajectdb binary is installed, so a checksum failure leaves neither Studio nor a new binary.
stage_studio_if_requested() {
  if [ "$WITH_STUDIO" -ne 1 ] || [ "$STUDIO_FROM_CHECKOUT" -eq 1 ]; then
    return 0
  fi
  echo "==> Downloading and verifying TrajectDB Studio (${VERSION})..."
  mkdir -p "$STUDIO_STAGE_DIR"
  curl -fsSL "${STUDIO_RAW_BASE}/server.py" -o "${STUDIO_STAGE_DIR}/server.py"
  curl -fsSL "${STUDIO_RAW_BASE}/index.html" -o "${STUDIO_STAGE_DIR}/index.html"
  curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${STUDIO_STAGE_DIR}/SHA256SUMS.txt"
  if ! verify_sha256_entry "${STUDIO_STAGE_DIR}/server.py" "server.py" "${STUDIO_STAGE_DIR}/SHA256SUMS.txt" || \
     ! verify_sha256_entry "${STUDIO_STAGE_DIR}/index.html" "index.html" "${STUDIO_STAGE_DIR}/SHA256SUMS.txt"; then
    echo "ERROR: Studio verification failed; nothing was installed." >&2
    exit 1
  fi
}

install_studio_if_requested() {
  if [ "$WITH_STUDIO" -ne 1 ]; then
    return 0
  fi
  echo "==> Installing standalone TrajectDB Studio (${VERSION})..."
  if [ "$STUDIO_FROM_CHECKOUT" -eq 1 ]; then
    TRAJECTDB_STUDIO_BIN_DIR="$INSTALL_DIR" TRAJECTDB_STUDIO_SHARE_DIR="$STUDIO_SHARE_DIR" TRAJECTDB_VERSION="$VERSION" bash "${SCRIPT_CHECKOUT_ROOT}/studio/install.sh"
  else
    mkdir -p "$STUDIO_SHARE_DIR" "$INSTALL_DIR"
    install -m 0755 "${STUDIO_STAGE_DIR}/server.py" "${STUDIO_SHARE_DIR}/server.py"
    install -m 0644 "${STUDIO_STAGE_DIR}/index.html" "${STUDIO_SHARE_DIR}/index.html"
    cat > "${INSTALL_DIR}/trajectdb-studio" <<EOF
#!/usr/bin/env bash
exec python3 "${STUDIO_SHARE_DIR}/server.py" "\$@"
EOF
    chmod +x "${INSTALL_DIR}/trajectdb-studio"
  fi
}

# Local source build when requested (handled before the prebuilt platform check so Intel macOS
# and other non-prebuilt hosts can build from source).
if [ "$BUILD_LOCAL" -eq 1 ]; then
  LOCAL_CHECKOUT_ROOT=""
  if [ -f "./Cargo.toml" ] && grep -q 'name = "trajectdb"' ./Cargo.toml; then
    LOCAL_CHECKOUT_ROOT="$(pwd -P)"
  elif [ -n "$SCRIPT_CHECKOUT_ROOT" ]; then
    LOCAL_CHECKOUT_ROOT="$SCRIPT_CHECKOUT_ROOT"
  fi
  if [ -z "$LOCAL_CHECKOUT_ROOT" ]; then
    echo "ERROR: TRAJECTDB_BUILD_LOCAL=1 requires a TrajectDB source checkout (Cargo.toml with name = \"trajectdb\" not found)." >&2
    exit 1
  fi
  mkdir -p "$INSTALL_DIR"
  stage_studio_if_requested
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    case "$CARGO_TARGET_DIR" in
      /*) _target_dir="$CARGO_TARGET_DIR" ;;
      *)  _target_dir="${LOCAL_CHECKOUT_ROOT}/${CARGO_TARGET_DIR}" ;;
    esac
  else
    _target_dir="${LOCAL_CHECKOUT_ROOT}/target"
  fi
  echo "==> Building TrajectDB from local source (--locked --release)..."
  (cd "$LOCAL_CHECKOUT_ROOT" && cargo build --locked --release --target-dir "$_target_dir" --bin trajectdb)
  _built_bin="${_target_dir}/release/trajectdb"
  install_verified_binary "$_built_bin" ""
  echo "==> Installed $INSTALL_DIR/trajectdb (${INSTALLED_VER})"
  install_studio_if_requested
  exit 0
fi

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)                PLATFORM="linux-amd64" ;;
  Linux-aarch64|Linux-arm64)   PLATFORM="linux-arm64" ;;
  Darwin-arm64)                PLATFORM="darwin-arm64" ;;
  *)
    echo "Prebuilt binaries support linux-amd64, linux-arm64, and darwin-arm64 (got ${OS}-${ARCH})." >&2
    echo "Build locally with: cargo build --locked --release" >&2
    exit 1
    ;;
esac

mkdir -p "$INSTALL_DIR"

ARCHIVE="trajectdb-${VERSION}-${PLATFORM}.tar.gz"

echo "==> Downloading TrajectDB ${VERSION} for ${PLATFORM}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "==> Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' || true)"
if [ -z "$EXPECTED" ]; then
  echo "ERROR: ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi
if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "ERROR: Checksum mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi
stage_studio_if_requested

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
if [ ! -f "${TMP_DIR}/trajectdb" ]; then
  echo "ERROR: Archive ${ARCHIVE} did not contain trajectdb; nothing was installed." >&2
  exit 1
fi
install_verified_binary "${TMP_DIR}/trajectdb" \
  "Linux prebuilt binaries link glibc dynamically (no musl build; older glibc versions may fail to load). Build from source instead: cargo build --locked --release --bin trajectdb"
install_studio_if_requested

echo ""
echo "TrajectDB ${VERSION} installed to ${INSTALL_DIR}/trajectdb"
case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "NOTE: ${INSTALL_DIR} is not on your PATH. Add it to your shell profile:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Quick start (instant pre-seeded demo + Observatory UI):"
echo "  ${INSTALL_DIR}/trajectdb quickstart"
echo ""
echo "Or start a full multi-protocol server:"
echo "  ${INSTALL_DIR}/trajectdb serve --data ./tdb_data --bind 127.0.0.1:4318 --pg-bind 127.0.0.1:5432 --clickhouse-tcp-port 9000"
if [ "$WITH_STUDIO" -eq 1 ]; then
  echo "  ${INSTALL_DIR}/trajectdb-studio --target http://127.0.0.1:4318 --open"
fi
