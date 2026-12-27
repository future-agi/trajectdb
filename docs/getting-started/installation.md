# Installation & System Tuning

TrajectDB compiles to a **single binary** with no external database daemon or JVM runtime (no ZooKeeper, Keeper, Kafka, or ClickHouse Server). On Linux, the default `full` build compiles C dependencies (`zstd-sys` / `libzstd` and `ring`) and links `glibc` dynamically. On Windows, `trajectdb.exe` links the Microsoft Visual C++ runtime dynamically (`VCRUNTIME140.dll`), so the machine needs the Visual C++ Redistributable (x64). Deploy it on macOS (`arm64`), Linux (`x86_64` / `aarch64`), Windows (`x86_64`), Docker, or Kubernetes.

For the files each release publishes, the container image and SDK installs, see [Release artifacts and SDKs](access.md).

---

## System Requirements

| Component | Development / Local | Production Single-Node | Production Distributed Cluster |
| :--- | :--- | :--- | :--- |
| **OS** | macOS 13+ (Apple Silicon; Intel via source build), Linux (kernel `5.10+`), Windows `x86_64` (see [Windows](../operations/windows.md) for what the Windows CI job runs and where Windows behaves differently) | Linux `6.1+` (`x86_64` or `aarch64`) | Linux `6.1+` (Kubernetes `1.28+` or bare-metal) |
| **CPU** | 2+ cores | 8–32 cores (AVX2 or NEON SIMD accelerated) | 4–16 cores per shard; 2–8 cores per coordinator |
| **RAM** | 2 GiB | 16–64 GiB (bounded block cache + 4,096 mmap cap) | 16–32 GiB per shard; 2–4 GiB per coordinator |
| **Storage** | Local SSD / NVMe (`10 GiB+`) | Local NVMe (`200 GiB+`) + S3/GCS/MinIO | NVMe per shard OR `--stateless-s3` (local scratch only) + S3/GCS |
| **Toolchain (source build)** | Rust `1.88+` (Edition 2024) + C toolchain | Rust `1.88+` (`--locked --release`) + C toolchain | Multi-stage Docker / OCI image |

---

## Method 1: Build from Source (`cargo`) {#build-from-source}

TrajectDB uses Rust Edition 2024 with a strictly locked dependency graph (`Cargo.lock`). Use stable Rust supporting the [package's minimum version](https://github.com/future-agi/trajectdb/blob/main/Cargo.toml) (`1.88+`) and a C toolchain (`build-essential` on Ubuntu/Debian, Xcode Command Line Tools on macOS, or the Visual Studio C++ build tools (MSVC) on Windows). The default `full` build compiles native C/assembly code for `ring` and `zstd-sys` (`libzstd`), and Linux release targets link dynamically against `glibc`. Intel macOS users need a source build. No `cmake`, `protoc`, or OpenSSL system headers are required.

<!-- illustrative -->
```bash
# 1. Install Rust 1.88+ if not already present
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. "$HOME/.cargo/env"   # put cargo/rustup on PATH in this shell
rustup update stable

# 2. Clone the repository and build the optimized release binary
git clone https://github.com/future-agi/trajectdb.git
cd trajectdb
cargo build --locked --release --bin trajectdb

# 3. Install onto your PATH
mkdir -p "$HOME/.local/bin"
install -m 0755 "${CARGO_TARGET_DIR:-target}/release/trajectdb" "$HOME/.local/bin/trajectdb"
export PATH="$HOME/.local/bin:$PATH"
```

Add the `export PATH=...` line to your shell profile for new terminals (or use `sudo install -m 0755 ... /usr/local/bin/trajectdb`). On Windows, run the same `cargo build` command in PowerShell; the binary is `target\release\trajectdb.exe`. Check subcommand-specific flags on `serve --help` and `reader --help`, since top-level `--help` shows only a summary.

Verify the installation:

<!-- test -->
```bash
trajectdb --version
trajectdb serve --help | grep -F -- '--grpc-bind'
trajectdb reader --help | grep -F -- '--object-store-prefixes'
```

!!! tip "Target-Native SIMD Optimization"
    On dedicated Linux servers or bare-metal GPU hosts, compile with `RUSTFLAGS="-C target-cpu=native" cargo build --locked --release --bin trajectdb` to enable AVX2 (x86_64) or NEON (ARM64) acceleration for columnar scans, CRC32C, and vector distance kernels. The resulting binary requires a CPU with the same features as the build host.

---

## Method 2: Prebuilt Release Binary {#download-a-prebuilt-release}

Download the checksum-verified binary for your architecture from GitHub Releases. The [release workflow](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/release.yml) builds four platforms: `linux-amd64` (glibc), `linux-arm64` (glibc), `darwin-arm64`, and `windows-amd64` (MSVC, packaged as `.zip`). The Linux prebuilt binaries are compiled on Ubuntu (`glibc` `2.39` ABI). There is no Linux `musl`, Intel macOS or Windows `arm64` prebuilt binary, and hosts with an older `glibc` require building from source. `scripts/install.sh` stages the extracted binary under `INSTALL_DIR`, executes `--version` there, and renames it into place only on success so an incompatible binary does not replace a working one. For Windows, see [Windows (PowerShell)](#windows-powershell).

From a trusted checkout, `./scripts/install.sh` downloads release assets by default (even inside a clone) unless you set `TRAJECTDB_BUILD_LOCAL=1`. It installs to `$HOME/.local/bin` (add it to `PATH`). See [Release artifacts and SDKs](access.md) for the asset list and offline installs, or run this manual Bash download from the release (keeping the original archive filename so `SHA256SUMS.txt` verification matches exactly):

<!-- illustrative -->
```bash
(
  set -euo pipefail
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform=linux-amd64 ;;
    Linux-aarch64|Linux-arm64) platform=linux-arm64 ;;
    Darwin-arm64) platform=darwin-arm64 ;;
    *) echo 'Build locally for this platform' >&2; exit 1 ;;
  esac
  version="${TRAJECTDB_VERSION:-v1.12.0}"
  archive="trajectdb-${version}-${platform}.tar.gz"
  base="https://github.com/future-agi/trajectdb/releases/download/${version}"
  stage="$(mktemp -d)"
  cd "$stage"
  curl -fsSL "$base/$archive" -o "$archive"
  curl -fsSL "$base/SHA256SUMS.txt" -o SHA256SUMS.txt
  # Verify cryptographic checksum before extracting
  awk -v name="$archive" 'NF==2 && $2==name {print; n++} END {exit n!=1}' SHA256SUMS.txt > selected.sha256
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c selected.sha256
  else
    shasum -a 256 -c selected.sha256
  fi
  tar -xzf "$archive" trajectdb
  mkdir -p "$HOME/.local/bin"
  install -m 0755 trajectdb "$HOME/.local/bin/trajectdb"
)
export PATH="$HOME/.local/bin:$PATH"
```

### Windows (PowerShell) {#windows-powershell}

[`scripts/install.ps1`](https://github.com/future-agi/trajectdb/blob/main/scripts/install.ps1) is the Windows counterpart of `install.sh`. It downloads `trajectdb-<tag>-windows-amd64.zip` and its `.sha256` file, checks the archive with `Get-FileHash` before extracting it, runs the extracted `trajectdb.exe --version`, and only then copies `trajectdb.exe` to `%LOCALAPPDATA%\Programs\trajectdb` (set `INSTALL_DIR` to change this). It does not change `PATH`; it prints the command that adds the install directory. Like `install.sh`, it reads `TRAJECTDB_VERSION`, `TRAJECTDB_REPO`, `TRAJECTDB_DOWNLOAD_BASE_URL` (`https://` or `file://`) and `TRAJECTDB_BUILD_LOCAL`. It does not install Studio. Any download, checksum, extraction or `--version` error stops it before anything is installed, so an existing `trajectdb.exe` in the install directory is left as it was.

`trajectdb.exe` needs the Microsoft Visual C++ Redistributable (x64), which provides `VCRUNTIME140.dll`. Without it, `--version` exits with code `-1073741515` (`0xC0000135`, a DLL was not found) and the script stops and names the Redistributable.

Replace `<tag>` with a release tag whose assets include the `trajectdb-<tag>-windows-amd64.zip` archive (releases built before Windows support have no Windows archive and no `install.ps1`), then run this in PowerShell 5.1 or later:

<!-- illustrative -->
```powershell
$env:TRAJECTDB_VERSION = '<tag>'
irm "https://raw.githubusercontent.com/future-agi/trajectdb/$env:TRAJECTDB_VERSION/scripts/install.ps1" | iex
```

To read the script before running it, download it first:

<!-- illustrative -->
```powershell
$env:TRAJECTDB_VERSION = '<tag>'
$script = Join-Path $env:TEMP 'trajectdb-install.ps1'
irm "https://raw.githubusercontent.com/future-agi/trajectdb/$env:TRAJECTDB_VERSION/scripts/install.ps1" -OutFile $script
Get-Content $script
```

Then run it and delete the copy:

<!-- illustrative -->
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File $script
Remove-Item $script
```

From a checkout, run `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1`; set `$env:TRAJECTDB_BUILD_LOCAL = '1'` first to build with `cargo` instead of downloading.

Add the install directory to `PATH` with the command the script prints, open a new terminal and run `trajectdb --version`. See [Windows](../operations/windows.md) for running TrajectDB on Windows.

---

## Method 3: Docker & Docker Compose {#docker}

TrajectDB's official multi-stage [`Dockerfile`](https://github.com/future-agi/trajectdb/blob/main/Dockerfile) runs as an unprivileged non-root user (`uid=10001`, `gid=10001`) on `debian:bookworm-slim` with built-in healthchecks. The [prebuilt image](https://github.com/future-agi/trajectdb/blob/main/deploy/Dockerfile.prebuilt) uses `ubuntu:24.04` with the same user, ports, healthcheck and entrypoint. Both have a default `CMD` binding `0.0.0.0:4318`. Running `docker run` with no extra arguments exits at the non-loopback security guard because non-loopback binds require both TLS (`--tls-cert` + `--tls-key`) and API keys (`--api-keys-file` or `TRAJECTDB_API_KEYS`), or `--allow-insecure-bind` for isolated local demos.

### Single Container (Local Development)

**Warning:** Without authentication configured, any caller reaching these ports has administrator access and PGwire skips authentication. Publish ports on `127.0.0.1` only on an isolated development host with disposable data.

<!-- illustrative -->
```bash
# Build locally (or pull ghcr.io/future-agi/trajectdb:latest)
docker build -t trajectdb:local .

# Start with HTTP (:4318), OTLP/Flight gRPC (:4317), PGwire (:5432),
# ClickHouse Native TCP (:9000), and health/metrics (:8081)
docker run --rm -d \
  --name trajectdb \
  -p 127.0.0.1:4317:4317 \
  -p 127.0.0.1:4318:4318 \
  -p 127.0.0.1:5432:5432 \
  -p 127.0.0.1:8081:8081 \
  -p 127.0.0.1:9000:9000 \
  -v trajectdb_data:/data \
  trajectdb:local serve \
  --data /data \
  --bind 0.0.0.0:4318 \
  --grpc-bind 0.0.0.0:4317 \
  --pg-bind 0.0.0.0:5432 \
  --health-bind 0.0.0.0:8081 \
  --clickhouse-tcp-port 9000 \
  --workers 16 \
  --allow-insecure-bind
```

!!! warning "Production Security Guardrail"
    TrajectDB refuses to bind to any non-loopback address (`0.0.0.0` or external NIC) unless **both** TLS (`--tls-cert` + `--tls-key`) and authentication (`--api-keys-file` or `TRAJECTDB_API_KEYS`) are configured. Never pass `--allow-insecure-bind` outside isolated local development containers.

### Docker with TLS and API keys

Run [`scripts/generate_compose_secrets.sh`](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_compose_secrets.sh) once from the repository root to generate a local CA, server/client certificates with SANs (`localhost`, `127.0.0.1`, and Compose hostnames), API keys, and a KMS key in `./deploy/local-secrets/`. Never use these generated demo credentials in production.

<!-- illustrative -->
```bash
./scripts/generate_compose_secrets.sh
docker run --rm -d --name trajectdb-keyed \
  -p 127.0.0.1:4318:4318 -v trajectdb_secure:/data \
  -v "$PWD/deploy/local-secrets:/run/secrets:ro" \
  ghcr.io/future-agi/trajectdb:v1.12.0 serve \
  --data /data --bind 0.0.0.0:4318 \
  --tls-cert /run/secrets/server.crt \
  --tls-key /run/secrets/server.key \
  --api-keys-file /run/secrets/api-keys
until curl --cacert deploy/local-secrets/ca.crt -fsS https://127.0.0.1:4318/readyz >/dev/null; do sleep 0.5; done
docker stop trajectdb-keyed
```

### Full Local Cluster (`docker-compose.yml`)

!!! warning "The MinIO images must be pullable"
    The Docker host must be able to pull the two MinIO images that `docker-compose.yml` names: `minio/minio:RELEASE.2025-02-07T23-21-09Z` (server) and `minio/mc:RELEASE.2025-02-04T04-57-56Z` (bucket setup). On a clean Ubuntu 24.04 host in December 2026, Docker Hub refused anonymous pulls of both (`pull access denied`), so the stack did not start; the full Compose stack has not been verified end to end since. The `pull` line in the block below checks this before anything starts. If it is refused, export `MINIO_IMAGE` and `MINIO_MC_IMAGE` with references that your registry serves, preferably pinned by digest, and run the block again. The server image must also contain `mc`, because the health check runs `mc ready local` inside it; the setup image needs `/bin/sh` and `mc`.

Launch a complete multi-node topology locally — **MinIO S3 + 3 mTLS Shards + Stateless Compactor + mTLS Distributed Coordinator**. Stop any standalone server holding port `4318`. The [Compose file](https://github.com/future-agi/trajectdb/blob/main/docker-compose.yml) requires `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD`, from the environment or from the `compose.env` file that the secrets script writes:

<!-- illustrative -->
```bash
# Populate TLS certs & secrets under ./deploy/local-secrets/ (see docker-compose.yml header)
[ -f deploy/local-secrets/compose.env ] || ./scripts/generate_compose_secrets.sh   # skip if you already generated the secrets above
docker compose --env-file deploy/local-secrets/compose.env pull minio minio-init   # fails fast if a MinIO image cannot be pulled
docker compose --env-file deploy/local-secrets/compose.env up --build -d

# Check coordinator health
until curl --cacert deploy/local-secrets/ca.crt -fsS https://127.0.0.1:4318/readyz >/dev/null; do sleep 0.5; done
```

---

## Method 4: Kubernetes (Helm Chart) {#kubernetes-with-helm}

The official Helm chart (`deploy/helm/trajectdb`) provisions:

- **Storage Shards (`StatefulSet`)** with NVMe PVCs, `PodDisruptionBudget`, and optional **Multi-Raft** (`multiRaft.enabled=true`) or **Stateless S3** (`statelessS3.enabled=true`; spans in object storage, other records in local scratch)
- **Stateless Coordinators (`Deployment` + `HPA`)** serving HTTPS (`:4318`), plus PGwire (`:5432`, `pgwire.enabled=true`) and ClickHouse Native TCP (`:9000`, `clickhouseTcp.enabled=true`) when enabled
- **3-Node mTLS Raft Control Plane (`StatefulSet`)** with isolated per-pod leaf certificates
- **Stateless Compactors (`Deployment`) + S3 Orphan GC (`CronJob`)**
- **Prometheus `ServiceMonitor`** and **NetworkPolicies**

The [chart values](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) default `tls.enabled=true`, `auth.enabled=true`, `kms.enabled=true`, `objectStore.primary=true`, and `image.tag` to `v1.12.0` (`v<Chart.appVersion>`). The chart mounts pre-existing Kubernetes Secrets and does not configure OTLP/gRPC (`--grpc-bind`). It sets no image pull secret. For a registry or mirror that requires login, the example below attaches one to the service account.

The shard and Raft volume claims request the storage class `fast-nvme` by default (`shards.storageClassName` and `raft.storageClassName` in `values.yaml`). On a cluster without a StorageClass of that name, such as a stock or kind cluster, the claims stay `Pending` and `helm --wait` times out. Run `kubectl get storageclass` and export `TDB_STORAGE_CLASS` with an existing class name. The command below passes it for both claims. A values file can instead set both keys to `""`, which omits `storageClassName` so the cluster's default class applies.

Prepare a restricted directory outside the repository (`export TDB_SECRETS=/abs/path/to/secrets`) with:

* `public/tls.crt`, `public/tls.key` for `trajectdb.trajectdb.svc.cluster.local` (and ingress DNS).
* `mesh/ca.crt` and per-pod leaf pairs (`<pod>.crt`, `<pod>.key`) for `trajectdb-shard-0.trajectdb-shards.trajectdb.svc.cluster.local`, `trajectdb-shard-1...`, `trajectdb-shard-2...` (never share CA private keys inside pod Secrets).
* `raft/ca.crt` and per-pod leaf pairs for `trajectdb-raft-0.trajectdb-raft.trajectdb.svc.cluster.local` and peers (only required when `multiRaft.enabled=true` or external Raft is enabled).
* `coordinator-mesh/` (`ca.crt`, `tls.crt`, `tls.key`) with SAN `trajectdb-coordinator.trajectdb.svc.cluster.local`.
* `raft-client/` (`ca.crt`, `tls.crt`, `tls.key`) signed by the Raft CA with SAN `trajectdb-coordinator.trajectdb.svc.cluster.local`.
* `api-keys` (`role:key` lines including an admin key), `kms-keys` (`openssl rand -hex 32` or KeyRing JSON), `s3.env` (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), and, only for a registry or mirror that requires login, `ghcr.json` (Docker config with pull credentials). Without it, skip the `trajectdb-ghcr` Secret and the `patch serviceaccount` command.

<!-- illustrative -->
```bash
d="${TDB_SECRETS:?provide an absolute secrets directory}"
kubectl create namespace trajectdb
kubectl -n trajectdb create secret tls trajectdb-public-tls \
  --cert="$d/public/tls.crt" --key="$d/public/tls.key"
kubectl -n trajectdb create secret generic trajectdb-mesh-tls --from-file="$d/mesh/"
kubectl -n trajectdb create secret generic trajectdb-coordinator-mesh-tls --from-file="$d/coordinator-mesh/"
kubectl -n trajectdb create secret generic trajectdb-raft-tls --from-file="$d/raft/"
kubectl -n trajectdb create secret generic trajectdb-raft-client-tls --from-file="$d/raft-client/"
kubectl -n trajectdb create secret generic trajectdb-auth --from-file=api-keys="$d/api-keys"
kubectl -n trajectdb create secret generic trajectdb-kms --from-file=kms-keys="$d/kms-keys"
kubectl -n trajectdb create secret generic trajectdb-s3-creds --from-env-file="$d/s3.env"
kubectl -n trajectdb create secret generic trajectdb-ghcr --type=kubernetes.io/dockerconfigjson \
  --from-file=.dockerconfigjson="$d/ghcr.json"
kubectl -n trajectdb create serviceaccount trajectdb-sa
kubectl -n trajectdb patch serviceaccount trajectdb-sa \
  -p '{"imagePullSecrets":[{"name":"trajectdb-ghcr"}]}'
helm upgrade --install trajectdb ./deploy/helm/trajectdb -n trajectdb \
  --set serviceAccount.create=false --set serviceAccount.name=trajectdb-sa \
  --set image.tag=v1.12.0 --set-string objectStore.uri="s3://${TDB_BUCKET:?set bucket name}" \
  --set-string objectStore.region="${AWS_REGION:?set region}" \
  --set-string shards.storageClassName="${TDB_STORAGE_CLASS:?set an existing StorageClass}" \
  --set-string raft.storageClassName="${TDB_STORAGE_CLASS}" --wait
```

The two variants below expect the same Secrets in their target namespace. On a cluster without a `fast-nvme` StorageClass, add the same two `storageClassName` options to them.

### Stateful S3-Primary + Multi-Raft Deployment

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  --namespace trajectdb --create-namespace \
  --set shards.replicas=3 \
  --set multiRaft.enabled=true \
  --set multiRaft.replicasPerShard=3 \
  --set clickhouseTcp.enabled=true \
  --set clickhouseTcp.port=9000 \
  --set coordinator.replicas=2 \
  --set objectStore.primary=true \
  --set-string objectStore.uri="s3://${TDB_BUCKET:?set bucket name}" \
  --set objectStore.region=us-east-1 \
  --set objectStore.useIrsa=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3-role \
  --set serviceMonitor.enabled=true
```

### Stateless S3 Deployment

Spans go to object storage and no span `.wal` or `.tseg` files are written to `--data`. The shard count is fixed at Helm render time (`shards.replicas`; only coordinators and cold readers autoscale via HPA). By default, each shard keeps its `/data` PersistentVolumeClaim so existing releases upgrade cleanly and each shard's audit ledger (`/data/audit/siem_audit.jsonl`) and CDC sequence watermark (`/data/.cdc_seq_hwm`) survive pod replacement; fresh installs can opt into an ephemeral `emptyDir` with `--set statelessS3.ephemeralData=true` if you explicitly accept losing those local files on pod replacement. The WAL and evaluation store use a per-process scratch directory, so memories, sensor frames, plans and voice turns are lost on restart (see [record durability](../architecture/durability.md#records)):

<!-- illustrative -->
```bash
helm upgrade --install trajectdb-stateless ./deploy/helm/trajectdb \
  --namespace trajectdb-stateless --create-namespace \
  --set statelessS3.enabled=true \
  --set statelessS3.durability=sync \
  --set statelessS3.snapshotEvery=64 \
  --set clickhouseTcp.enabled=true \
  --set objectStore.primary=true \
  --set-string objectStore.uri="s3://${TDB_STATELESS_BUCKET:?set bucket name}" \
  --set objectStore.useIrsa=true
```

See [Production Deployment & Operations](../operations/production-deployment.md) and [Kubernetes prerequisites](../operations/kubernetes.md) for EKS IRSA, GKE Workload Identity, AKS, and TLS secret rotation.

---

## Network Ports Reference

| Port | Flag | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| **`4318`** | `--bind` | HTTP/1.1 & HTTPS (TLS 1.3) | Native REST API, ClickHouse HTTP (`/`), OTLP/HTTP (`/v1/traces`), Arrow IPC (`/api/v1/flight/query`), MCP (`/mcp`), Web UI (`/ui`) |
| **`9000`** | `--clickhouse-tcp-port` | ClickHouse Native TCP (TLS 1.3 + LZ4) | `clickhouse-driver`, `clickhouse-client`, Coordinator distributed Native TCP |
| **`4317`** | `--grpc-bind` | HTTP/2 gRPC (TLS 1.3) | OTLP/gRPC (`TraceService/Export`), Apache Arrow Flight SQL, `grpc.health.v1.Health` |
| **`5432`** | `--pg-bind` | PostgreSQL Wire v3.0 (TLS 1.3) | `psql`, `psycopg`, `pgx`, Grafana, Apache Superset, DBeaver, DataGrip |
| **`8081`** | `--health-bind` | HTTP (internal) | Unauthenticated liveness/readiness probes (`/healthz`, `/readyz`) & Prometheus `/metrics` |
| **`7000` / `7001`** | `raft --bind` / `raft --topology-bind` (embedded: `coordinator --raft-bind`) | mTLS Binary / HTTP | Cluster control-plane Raft consensus & `/topology` discovery |
| **`7200`** | `--multi-raft-bind` | HTTP over mTLS (`mtls`), over TLS with the shared peer token (`tls_token`), or over plaintext with the shared peer token on loopback / `--allow-insecure-bind` (`token`; no per-node binding in token modes) | Per-shard Multi-Raft replication & Streaming Snapshots v2. See [Multi-Raft peer authentication](../operations/enterprise-security.md#multi-raft-peer-authentication). |

---

## Linux & macOS OS Tuning (Production)

High-throughput ingestion and parallel segment scanning benefit significantly from proper OS descriptor, `mmap`, and TCP tuning.

### 1. File Descriptors & `vm.max_map_count` (Linux)

TrajectDB caps active memory-mapped `.tseg` segments (`max_mmap_segments = 4096` by default) to guarantee bounded virtual address space, while custom tables (`.ctseg`), WALs, deletion vectors (`.tdv`), and client connections consume file descriptors.

<!-- illustrative -->
```bash
# /etc/sysctl.d/99-trajectdb.conf
cat <<'EOF' | sudo tee /etc/sysctl.d/99-trajectdb.conf
# Allow ample mmap regions for columnar segments and block cache
vm.max_map_count = 262144

# Reduce swap aggressiveness for low P99 query tail latency
vm.swappiness = 1

# Improve high-concurrency HTTP / ClickHouse TCP / PGwire connection handling
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 32768
net.core.netdev_max_backlog = 32768
net.ipv4.ip_local_port_range = 10240 65535
net.ipv4.tcp_tw_reuse = 1

# Dirty page writeback tuning for NVMe WAL + segment flushes
vm.dirty_background_ratio = 5
vm.dirty_ratio = 15
EOF
sudo sysctl --system
```

Set open-file limits (`nofile`) to at least `65536` (recommended `262144` on heavy multi-tenant shards):

<!-- illustrative -->
```ini
# /etc/security/limits.d/99-trajectdb.conf
traject soft nofile 262144
traject hard nofile 262144
traject soft nproc  65536
traject hard nproc  65536
```

`traject` is the container image's user. Replace it with the account that runs the server, for example `trajectdb` when following [Bare metal (systemd)](../operations/systemd.md). These PAM limits apply to login sessions, not to systemd units.

For `systemd` services, add `LimitNOFILE=262144` and `LimitMEMLOCK=infinity` inside `[Service]`.

### 2. Filesystem & NVMe Mount Options (Linux)

- Use **XFS** or **ext4** with `noatime,nodiratime` on local NVMe data disks to eliminate metadata write amplification on immutable `.tseg` / `.ctseg` reads.
- Keep write barriers enabled (`barrier=1`, the ext4 default; current XFS always uses them) so `--wal-fsync-every 1` provides true power-loss durability.
- Set NVMe I/O scheduler to `none`:

<!-- illustrative -->
```bash
echo none | sudo tee /sys/block/nvme0n1/queue/scheduler
```

### 3. macOS Local Development Limits

macOS defaults to a low per-process open-file limit (`256`). The `serve`, `reader`, `coordinator` and `quickstart` commands raise their own soft limit to 65,536 or the hard limit at startup. Test programs and applications that embed the library keep the limit they start with, so raise it before running stress tests or multi-shard local clusters:

<!-- illustrative -->
```bash
ulimit -n 65536
```

---

## Post-Install Verification

Run the built-in `doctor` diagnostic and health probe to verify your installation end-to-end. Run this on an isolated machine with port `4318` free. It starts a temporary loopback-only node, waits for `/readyz`, checks liveness, runs `doctor`, and queries `system.tables`.

<!-- test -->
```bash
work="$(mktemp -d)"
trajectdb serve --data "$work/data" --bind 127.0.0.1:4318 >"$work/server.log" 2>&1 &
pid=$!
until curl -fsS http://127.0.0.1:4318/readyz >/dev/null; do sleep 0.5; done
kill -0 "$pid"
curl -fsS http://127.0.0.1:4318/healthz
trajectdb doctor --url http://127.0.0.1:4318
trajectdb query --url http://127.0.0.1:4318 "SELECT name FROM system.tables ORDER BY name LIMIT 5"
kill "$pid"
wait "$pid" || true
unset pid
```

---

## Next Steps

- Walk through your first traces, queries, and backup verification in the [Quickstart](quickstart.md).
- Learn the data model, table kinds, duplicate handling, and sharding in [Core Concepts](concepts.md).
- Review every CLI flag and environment variable in the [CLI Reference](../interfaces/cli-reference.md).
