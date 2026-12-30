# Release artifacts and SDKs

Each version tag (`v*.*.*`) runs the
[release workflow](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/release.yml).
It attaches files to a [GitHub release](https://github.com/future-agi/trajectdb/releases)
and pushes one container image. The attached files include the Python SDK wheel
and sdist. The workflow does not build the TypeScript or Go SDK packages.
Install those from a checkout or, for Go, with `go get`, as described below.
Database API keys are separate from any GitHub or registry credential. Never
use a registry token as a TrajectDB API key.

## Release assets

The release workflow attaches these files. `<tag>` is the release tag, for example `v1.12.0`.

| Asset | Contents |
| --- | --- |
| `trajectdb-<tag>-<platform>.tar.gz` | Full `trajectdb` binary for `linux-amd64`, `linux-arm64` or `darwin-arm64` |
| `trajectdb-<tag>-windows-amd64.zip` | Full `trajectdb.exe` binary for `windows-amd64` (x86_64, MSVC) |
| `trajectdb-edge-<tag>-<platform>.tar.gz` | Compact `trajectdb-edge` CLI for the same three platforms |
| `trajectdb-edge-<tag>-windows-amd64.zip` | Compact `trajectdb-edge.exe` CLI for `windows-amd64` |
| `trajectdb-wasm-<tag>.tar.gz` and `trajectdb.wasm` | WebAssembly package and the bare module. See the [browser playground](../playground.md) |
| `server.py` and `index.html` | Studio files for that tag |
| `trajectdb-<version>-py3-none-any.whl` and `trajectdb-<version>.tar.gz` | Python SDK wheel and sdist built from `sdk/python`. `<version>` comes from `sdk/python/pyproject.toml`, for example `1.12.0` |
| `*.sha256` and `SHA256SUMS.txt` | One checksum file per asset and a combined list |

The workflow attests build provenance for the archives, the WebAssembly files,
the Python wheel and sdist, and the container image. Releases built before
Windows support have no `windows-amd64` archives, and older releases may have
no Python wheel or sdist; check the asset list of the tag you install.

From a trusted checkout, `./scripts/install.sh` downloads the archive for your
platform and `SHA256SUMS.txt` from
`https://github.com/future-agi/trajectdb/releases/download/<tag>/` with plain
`curl`, checks the archive and installs `trajectdb` to `$HOME/.local/bin`.
Set `TRAJECTDB_VERSION` to choose the tag.

<!-- illustrative -->
```bash
git clone https://github.com/future-agi/trajectdb.git
cd trajectdb
CHECKOUT="$PWD"
export TRAJECTDB_VERSION=v1.12.0
./scripts/install.sh
export PATH="$HOME/.local/bin:$PATH"
```

On Windows, `scripts/install.ps1` downloads `trajectdb-<tag>-windows-amd64.zip`
and its `.sha256` file from the same location, checks the archive with
`Get-FileHash` and installs `trajectdb.exe` to
`%LOCALAPPDATA%\Programs\trajectdb`. It reads the same `TRAJECTDB_VERSION`,
`TRAJECTDB_REPO` and `TRAJECTDB_DOWNLOAD_BASE_URL` variables and prints the
command that adds the install directory to `PATH`. See
[Windows (PowerShell)](installation.md#windows-powershell).

For an offline host or a mirror, first copy the release files into one
directory: the `trajectdb-<tag>-<platform>.tar.gz` archive for your platform
and `SHA256SUMS.txt`, plus `server.py` and `index.html` if you install Studio.
Then set `TRAJECTDB_DOWNLOAD_BASE_URL` to that directory as a `file://`
URL. The installer still checks the archive against the downloaded
`SHA256SUMS.txt`. For `install.ps1`, copy
`trajectdb-<tag>-windows-amd64.zip` and
`trajectdb-<tag>-windows-amd64.zip.sha256` instead; it checks the archive
against that `.sha256` file.

<!-- illustrative -->
```bash
RELEASE_DIR="$HOME/trajectdb-release-$TRAJECTDB_VERSION"
export TRAJECTDB_DOWNLOAD_BASE_URL="file://$RELEASE_DIR"
"$CHECKOUT/scripts/install.sh"
```

## Studio

Before installing Studio, choose a release whose assets include `server.py` and
`index.html`, with entries for both in `SHA256SUMS.txt`. Set
`TRAJECTDB_VERSION` to that release tag. Older releases may lack Studio assets.
There is no fallback to a branch tip.

Where `--with-studio` gets Studio depends on how you invoke the script:

* When invoked directly as `./scripts/install.sh` from that TrajectDB checkout
  root (or with `TRAJECTDB_BUILD_LOCAL=1`), it runs `<checkout>/studio/install.sh`,
  which copies `server.py` and `index.html` from that checkout with no checksum.
  The binary still comes from the release unless `TRAJECTDB_BUILD_LOCAL=1` is set.
* When piped over stdin or run from any other directory, it downloads both
  Studio files for the release tag and ignores any local `./studio/install.sh`.
  It checks them and the binary archive against `SHA256SUMS.txt` before
  installing either. For an offline download directory, set
  `TRAJECTDB_STUDIO_RAW_URL` to that directory as well.

<!-- illustrative -->
```bash
cd "$RELEASE_DIR"
TRAJECTDB_STUDIO_RAW_URL="file://$RELEASE_DIR" "$CHECKOUT/scripts/install.sh" --with-studio
```

For Studio alone, run `./studio/install.sh` from the reviewed checkout. It
copies that checkout's files. For a local build, including when a release is
unavailable, run `TRAJECTDB_BUILD_LOCAL=1 ./scripts/install.sh --with-studio`
from the checkout instead.
This requires [build tools](installation.md#build-from-source) and Python.

Both `scripts/install.sh` and `studio/install.sh` exit non-zero before
installing anything when given an unknown option. `scripts/install.sh` also
stops before downloading or installing when `--with-studio` is passed without
`python3` on `PATH`, and both `scripts/install.sh` and `scripts/install.ps1`
stop with an error when `TRAJECTDB_BUILD_LOCAL=1` is run outside a TrajectDB
source checkout instead of falling back to a release download.

## Homebrew

The [formula](https://github.com/future-agi/trajectdb/blob/main/Formula/trajectdb.rb)
builds the repository's `main` branch. There is no stable binary tap here.
Run `brew install --HEAD ./Formula/trajectdb.rb` from the checkout. Use the
release installer for a specific published tag.

## Container image

The release workflow pushes a multi-arch (`linux/amd64`, `linux/arm64`) image
tagged with the release tag and `latest`.

<!-- illustrative -->
```bash
docker pull ghcr.io/future-agi/trajectdb:v1.12.0
```

See [Docker with TLS and API keys](installation.md#docker-with-tls-and-api-keys)
before starting the image. If you pull through a registry or mirror that
requires login, run `docker login` for that registry first. Kubernetes then
needs a pull Secret in the deployment namespace.

## Python

Install from your checkout in a virtual environment. The package has no
required dependencies.

<!-- illustrative -->
```bash
python3 -m pip install ./sdk/python
```

You can also install the wheel attached to a release. The pattern below
downloads the wheel and its `.sha256` file; check the wheel before installing:

<!-- illustrative -->
```bash
gh release download "${TRAJECTDB_VERSION:?set a release tag}" \
  --repo future-agi/trajectdb -p 'trajectdb-*.whl*'
sha256sum -c trajectdb-*.whl.sha256
python3 -m pip install ./trajectdb-*.whl
```

The HTTP client works without a native library. For `trajectdb.open()` see
[embedded mode](embedded.md#python). The SDK page has a separate install check
for [HTTP](../sdk/python.md#check-the-http-install) and for
[embedded use](../sdk/python.md#check-the-embedded-install).

## TypeScript and Node.js

Install the package from your checkout. Run this from your project directory.
The checkout includes compiled JavaScript in `sdk/typescript/dist/`. When
`dist/trajectdb.js` is older than `trajectdb.ts`, the package's
[`prepare` script](https://github.com/future-agi/trajectdb/blob/main/sdk/typescript/scripts/prepare.mjs)
rebuilds it with `tsc` or, on Node.js 22.6 or newer, by stripping types.
Without either, it keeps the existing file.

<!-- illustrative -->
```bash
npm install "${TRAJECTDB_CHECKOUT:?set the path to your trajectdb checkout}/sdk/typescript"
```

Then import from `@future-agi/trajectdb`.

## Go

Use [Go 1.22 or later](https://github.com/future-agi/trajectdb/blob/main/sdk/go/go.mod)
and add the module to your application's Go module. Replace `<ref>` with a
commit hash, `main` or a module version. Go reads versions of a module in a
subdirectory from tags prefixed with `sdk/go/`, so a repository tag such as
`v1.12.0` alone does not name a version of this module. A commit hash or a
branch resolves to a pseudo-version.

<!-- illustrative -->
```bash
go get github.com/future-agi/trajectdb/sdk/go@<ref>
```

To use the SDK from a checkout instead, follow the `go mod edit -replace` steps
in [SDKs and ingestion](sdks-and-ingestion.md#go-sdk).

## Download errors

A wrong tag, an asset name that does not match your platform or a release
without Studio assets can each appear as HTTP 404. Check the asset list for the
exact release tag.
