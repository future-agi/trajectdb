#!/usr/bin/env bash
# Universal TrajectDB v0.3.0 Installer (macOS / Linux, arm64 / x86_64)
# Verifies SHA-256 checksums on release downloads, or builds cleanly from a local checkout.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/trajectdb/trajectdb/main/scripts/install.sh | sh
#   TRAJECTDB_VERSION=v0.3.0 INSTALL_DIR=/usr/local/bin ./scripts/install.sh
set -euo pipefail

VERSION="${TRAJECTDB_VERSION:-v0.3.0}"
REPO="${TRAJECTDB_REPO:-future-agi/trajectdb}"
INSTALL_DIR="${INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Linux-x86_64)   PLATFORM="linux-amd64" ;;
  Linux-aarch64)  PLATFORM="linux-arm64" ;;
  Darwin-arm64)   PLATFORM="darwin-arm64" ;;
  *)
    echo "Prebuilt binaries support linux-amd64, linux-arm64, and darwin-arm64 (got ${OS}-${ARCH})." >&2
    echo "Build locally with: cargo build --locked --release" >&2
    exit 1
    ;;
esac

mkdir -p "$INSTALL_DIR"

# If running inside a local TrajectDB source tree with cargo available, build locally if requested or offline.
if [[ -f "./Cargo.toml" ]] && grep -q 'name = "trajectdb"' ./Cargo.toml && [[ "${TRAJECTDB_BUILD_LOCAL:-0}" == "1" ]]; then
  echo "==> Building TrajectDB from local source (--locked --release)..."
  cargo build --locked --release --bin trajectdb
  cp ./target/release/trajectdb "$INSTALL_DIR/trajectdb"
  chmod +x "$INSTALL_DIR/trajectdb"
  echo "==> Installed $INSTALL_DIR/trajectdb ($("$INSTALL_DIR/trajectdb" --version))"
  exit 0
fi

ARCHIVE="trajectdb-${VERSION}-${PLATFORM}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Downloading TrajectDB ${VERSION} for ${PLATFORM}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

echo "==> Verifying SHA-256 checksum..."
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}')"
if [[ -z "$EXPECTED" ]]; then
  echo "ERROR: ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi
if [[ "$EXPECTED" != "$ACTUAL" ]]; then
  echo "ERROR: Checksum mismatch! expected=${EXPECTED} actual=${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
install -m 0755 "${TMP_DIR}/trajectdb" "${INSTALL_DIR}/trajectdb"

echo ""
echo "TrajectDB installed to ${INSTALL_DIR}/trajectdb"
echo "Try it immediately in 1 second:"
echo "  ${INSTALL_DIR}/trajectdb quickstart"
