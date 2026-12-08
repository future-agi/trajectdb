# Installation & System Tuning

TrajectDB compiles to a **single static pure-Rust binary** with **zero external runtime dependencies** (no JVM, ZooKeeper, Keeper, Kafka, ClickHouse Server, or C/C++ shared libraries). Deploy it on macOS, Linux (`x86_64` / `aarch64`), Docker, or Kubernetes in under two minutes.

---

## System Requirements

| Component | Development / Local | Production Single-Node | Production Distributed Cluster |
| :--- | :--- | :--- | :--- |
| **OS** | macOS 13+ (Apple Silicon / Intel), Linux (kernel `5.10+`) | Linux `6.1+` (`x86_64` or `aarch64`) | Linux `6.1+` (Kubernetes `1.28+` or bare-metal) |
| **CPU** | 2+ cores | 8–32 cores (AVX2 or NEON SIMD accelerated) | 4–16 cores per shard; 2–8 cores per coordinator |
| **RAM** | 2 GiB | 16–64 GiB (bounded block cache + 4,096 mmap cap) | 16–32 GiB per shard; 2–4 GiB per coordinator |
| **Storage** | Local SSD / NVMe (`10 GiB+`) | Local NVMe (`200 GiB+`) + S3/GCS/MinIO | NVMe per shard OR zero-disk `--stateless-s3` + S3/GCS |
| **Toolchain (source build)** | Rust `1.88+` (Edition 2024) | Rust `1.88+` (`--locked --release`) | Multi-stage Docker / OCI image |

---

## Method 1: Build from Source (`cargo`)

TrajectDB uses Rust Edition 2024 with a strictly locked dependency graph (`Cargo.lock`). No C/C++ compiler, `cmake`, `protoc`, or OpenSSL system headers are required.

```bash
# 1. Install Rust 1.88+ if not already present
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update stable

# 2. Clone the repository and build the optimized release binary
git clone https://github.com/future-agi/trajectdb.git
cd trajectdb
cargo build --locked --release --bin trajectdb

# 3. Install onto your PATH
install -m 0755 ./target/release/trajectdb /usr/local/bin/trajectdb

# 4. Verify installation
trajectdb --help
```

!!! tip "Target-Native SIMD Optimization"
    On dedicated Linux servers or bare-metal GPU hosts, compile with `RUSTFLAGS="-C target-cpu=native" cargo build --locked --release --bin trajectdb` to enable AVX2/AVX-512 (x86_64) or NEON/SVE (ARM64) acceleration for columnar scans, CRC32C, BLAKE3, and vector distance kernels.

---

## Method 2: Prebuilt Release Binary

Download the checksum-verified static binary for your architecture from GitHub Releases:

```bash
# Linux x86_64 (glibc / musl) or macOS arm64
ARCH="$(uname -m)"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
VERSION="1.11.0"

curl -fsSL "https://github.com/future-agi/trajectdb/releases/download/v${VERSION}/trajectdb-${OS}-${ARCH}.tar.gz" -o trajectdb.tar.gz
curl -fsSL "https://github.com/future-agi/trajectdb/releases/download/v${VERSION}/SHA256SUMS" -o SHA256SUMS

# Verify cryptographic checksum before extracting
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf trajectdb.tar.gz
sudo install -m 0755 trajectdb /usr/local/bin/trajectdb
```

---

## Method 3: Docker & Docker Compose

### Single Container (Local Development)

TrajectDB's official multi-stage `Dockerfile` runs as an unprivileged non-root user (`uid=10001`, `gid=10001`) on `debian:bookworm-slim` with built-in healthchecks.

```bash
# Build locally (or pull ghcr.io/future-agi/trajectdb:latest)
docker build -t trajectdb:local .

# Start with HTTP (:4318), OTLP/Flight gRPC (:4317), PGwire (:5432),
# ClickHouse Native TCP (:9000), and health/metrics (:8081)
docker run --rm -d \
  --name trajectdb \
  -p 4317:4317 \
  -p 4318:4318 \
  -p 5432:5432 \
  -p 8081:8081 \
  -p 9000:9000 \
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

### Full Local Cluster (`docker-compose.yml`)

Launch a complete multi-node topology locally — **MinIO S3 + 3 mTLS Shards + Stateless Compactor + mTLS Distributed Coordinator**:

```bash
# Populate TLS certs & secrets under ./deploy/local-secrets/ (see docker-compose.yml header)
MINIO_ROOT_USER=trajectadmin MINIO_ROOT_PASSWORD=trajectsecret \
  docker compose up --build -d

# Check coordinator health
curl -sk https://127.0.0.1:4318/healthz
```

---

## Method 4: Kubernetes (Helm Chart)

The official Helm chart (`deploy/helm/trajectdb`) provisions:

- **Storage Shards (`StatefulSet`)** with NVMe PVCs, `PodDisruptionBudget`, and optional **Multi-Raft** (`multiRaft.enabled=true`) or **zero-disk Stateless S3** (`statelessS3.enabled=true`)
- **Stateless Coordinators (`Deployment` + `HPA`)** serving HTTPS (`:4318`), OTLP/Flight gRPC (`:4317`), PGwire (`:5432`), and ClickHouse Native TCP (`:9000`)
- **3-Node mTLS Raft Control Plane (`StatefulSet`)** with isolated per-pod leaf certificates
- **Stateless Compactors (`Deployment`) + S3 Orphan GC (`CronJob`)**
- **Prometheus `ServiceMonitor`** and **NetworkPolicies**

### Stateful S3-Primary + Multi-Raft Deployment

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
  --set objectStore.uri=s3://trajectdb-prod-lake \
  --set objectStore.region=us-east-1 \
  --set objectStore.useIrsa=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3-role \
  --set serviceMonitor.enabled=true
```

### Zero-Disk Stateless S3 Deployment

For instant horizontal pod autoscaling with zero local `.wal` or `.tseg` files on container disks:

```bash
helm upgrade --install trajectdb-stateless ./deploy/helm/trajectdb \
  --namespace trajectdb-stateless --create-namespace \
  --set statelessS3.enabled=true \
  --set statelessS3.durability=sync \
  --set statelessS3.snapshotEvery=64 \
  --set clickhouseTcp.enabled=true \
  --set objectStore.primary=true \
  --set objectStore.uri=s3://trajectdb-stateless-prod \
  --set objectStore.useIrsa=true
```

See [Production Deployment & Operations](../operations/production-deployment.md) and [Deploy Any Cloud](../DEPLOY_ANY_CLOUD.md) for EKS IRSA, GKE Workload Identity, AKS, and TLS secret rotation.

---

## Network Ports Reference

| Port | Flag | Protocol | Purpose |
| :--- | :--- | :--- | :--- |
| **`4318`** | `--bind` | HTTP/1.1 & HTTPS (TLS 1.3) | Native REST API, ClickHouse HTTP (`/`), OTLP/HTTP (`/v1/traces`), Arrow IPC (`/api/v1/flight/query`), MCP (`/mcp`), Web UI (`/ui`) |
| **`9000`** | `--clickhouse-tcp-port` | ClickHouse Native TCP (TLS 1.3 + LZ4) | `clickhouse-driver`, `clickhouse-client`, Coordinator distributed Native TCP |
| **`4317`** | `--grpc-bind` | HTTP/2 gRPC (TLS 1.3) | OTLP/gRPC (`TraceService/Export`), Apache Arrow Flight SQL, `grpc.health.v1.Health` |
| **`5432`** | `--pg-bind` | PostgreSQL Wire v3.0 (TLS 1.3) | `psql`, `psycopg`, `pgx`, Grafana, Apache Superset, DBeaver, DataGrip |
| **`8081`** | `--health-bind` | HTTP (internal) | Unauthenticated liveness/readiness probes (`/healthz`, `/readyz`) & Prometheus `/metrics` |
| **`7000` / `7001`** | `--raft-bind` | mTLS Binary / HTTP | Cluster control-plane Raft consensus & `/topology` discovery |
| **`7200`** | `--multi-raft-bind` | mTLS Binary | Per-shard Multi-Raft replication & Streaming Snapshots v2 |

---

## Linux & macOS OS Tuning (Production)

High-throughput ingestion and parallel segment scanning benefit significantly from proper OS descriptor, `mmap`, and TCP tuning.

### 1. File Descriptors & `vm.max_map_count` (Linux)

TrajectDB caps active memory-mapped `.tseg` segments (`max_mmap_segments = 4096` by default) to guarantee bounded virtual address space, while custom tables (`.ctseg`), WALs, deletion vectors (`.tdv`), and client connections consume file descriptors.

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

```ini
# /etc/security/limits.d/99-trajectdb.conf
traject soft nofile 262144
traject hard nofile 262144
traject soft nproc  65536
traject hard nproc  65536
```

For `systemd` services, add `LimitNOFILE=262144` and `LimitMEMLOCK=infinity` inside `[Service]`.

### 2. Filesystem & NVMe Mount Options (Linux)

- Use **XFS** or **ext4** with `noatime,nodiratime` on local NVMe data disks to eliminate metadata write amplification on immutable `.tseg` / `.ctseg` reads.
- Keep `barrier=1` (default) enabled on ext4/XFS so `--wal-fsync-every 1` provides true power-loss durability.
- Set NVMe I/O scheduler to `none`:

```bash
echo none | sudo tee /sys/block/nvme0n1/queue/scheduler
```

### 3. macOS Local Development Limits

macOS defaults to a low per-process open-file limit (`256`). Raise it before running stress tests or multi-shard local clusters:

```bash
ulimit -n 65536
```

---

## Post-Install Verification

Run the built-in `doctor` diagnostic and health probe to verify your installation end-to-end:

```bash
# 1. Start a local node
trajectdb serve --data ./tdb_verify --bind 127.0.0.1:4318 --clickhouse-tcp-port 9000 &
TDB_PID=$!

# 2. Check liveness & readiness
curl -fsS http://127.0.0.1:4318/healthz
curl -fsS http://127.0.0.1:4318/readyz

# 3. Run built-in diagnostics & verify system tables
trajectdb doctor --url http://127.0.0.1:4318
trajectdb query --url http://127.0.0.1:4318 "SELECT database, name, engine FROM system.tables ORDER BY name"

# 4. Clean up
kill $TDB_PID
```

---

## Next Steps

- Walk through your first trajectories, custom tables, migrations, and backups in the [5-Minute Quickstart](quickstart.md).
- Learn how `.tseg`, `.ctseg`, Merkle-DAG, LWW, MVs, and Stateless S3 work in [Core Concepts](concepts.md).
- Review every CLI flag and environment variable in the [CLI Reference](../interfaces/cli-reference.md).
