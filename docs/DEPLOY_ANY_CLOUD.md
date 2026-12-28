# Deploy TrajectDB Anywhere — Local, Embedded, Docker, Any Cloud

TrajectDB ships as a **single Rust binary** (`trajectdb`) with zero mandatory external services (no ZooKeeper, no Kafka, no Redis, no JVM). The default `full` build has 13 direct dependencies, compiles C code through the `ring` crate (a direct dependency used for TLS and PBKDF2) and the transitive `zstd-sys` crate, and on Linux links `glibc` dynamically (see [installation](getting-started/installation.md)). You can run it embedded inside a Rust process, try it on a laptop, or run S3-primary Kubernetes clusters across AWS, GCP, Azure, or bare-metal GPU fleets. See [Limits](ARCHITECTURE.md#limits) for the tested scale.

Before the first production write, read the [production deployment guide](operations/production-deployment.md) for server and container configuration, [Helm installation](operations/kubernetes.md) for cloud settings and [key management](operations/key-management.md).

---

## 1. Try Locally

<!-- illustrative -->
```bash
# Option A: Build from source
cargo build --locked --release --bin trajectdb

# Launch a demo with sample agent traces, MCP calls, wide attributes, eval scores, a memory and the web UI.
./target/release/trajectdb quickstart
```

Option B is the universal installer (Linux amd64/arm64 & macOS arm64, SHA-256 verified). It is a Bash script, so download it, review it, then run it with `bash`. The checksum covers the release archive. The bootstrap script itself is separate.

<!-- illustrative -->
```bash
# Option B: Universal installer (Linux amd64/arm64 & macOS arm64) — download, inspect, then run
(
  set -euo pipefail
  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' EXIT
  curl -fsSL https://raw.githubusercontent.com/future-agi/trajectdb/v1.14.1/scripts/install.sh -o "$stage/install.sh"
  less "$stage/install.sh" || cat "$stage/install.sh"
  bash "$stage/install.sh"
)

# Launch a demo with sample agent traces, MCP calls, wide attributes, eval scores, a memory and the web UI.
"$HOME/.local/bin/trajectdb" quickstart
```

See the [installation guide](getting-started/installation.md) for the other install paths.

Open **`http://127.0.0.1:4318/ui`** for the built-in interactive SQL/ATQL console with live autocomplete, or connect directly from any tool:

| Protocol / Tool | Copy-Paste Connection |
| :--- | :--- |
| **Web SQL Console + Autocomplete** | `http://127.0.0.1:4318/ui` |
| **PostgreSQL (`psql` / DBeaver / DataGrip / Metabase / Grafana)** | `psql "host=127.0.0.1 port=5432 dbname=trajectdb user=admin"` |
| **OpenTelemetry (OTLP/HTTP JSON & Protobuf)** | `export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318` |
| **ClickHouse HTTP (`clickhouse-connect` / curl)** | `curl "http://127.0.0.1:4318/?query=SELECT+model,COUNT(*)+FROM+observations+GROUP+BY+model"` |
| **REST SQL / Autocomplete** | `curl "http://127.0.0.1:4318/api/v1/autocomplete?prefix=pro"` |
| **Claude Code / Cursor / Windsurf MCP** | `POST http://127.0.0.1:4318/mcp` (JSON-RPC 2.0 over HTTP POST) |
| **Python (Zero Deps)** | `from trajectdb import TrajectClient; db = TrajectClient("http://127.0.0.1:4318")` |
| **TypeScript / Node.js 20+ (Zero Deps)** | `import { TrajectClient } from "./sdk/typescript/dist/trajectdb.js"` (Node.js 22.6+ with `--experimental-strip-types` to import `./sdk/typescript/trajectdb.ts` directly) |
| **Go (Zero Deps)** | `client, _ := trajectdb.NewClient(trajectdb.ClientConfig{BaseURL: "http://127.0.0.1:4318"})` |

`quickstart` binds to loopback only. For any network listener use `trajectdb serve` with TLS and API keys.

---

## 2. How to Bundle TrajectDB

| Bundling Model | Artifact / Target | Best For |
| :--- | :--- | :--- |
| **Embedded Rust Library** | `trajectdb = { path = "." }` (`TrajectDb::open(cfg)`) | In-process agent runtimes, desktop apps, edge robotics, unit tests |
| **Single Binary** | `target/release/trajectdb` | Sidecars, systemd services, air-gapped GPU nodes, local dev |
| **Multi-Stage Docker Image** | `Dockerfile` (`debian:bookworm-slim`, non-root `uid 10001`) | ECS, Cloud Run, Fly.io, Railway, Nomad, Kubernetes |
| **Docker Compose Cluster** | `docker-compose.yml` (MinIO S3 + 3 Shards + Compactor + Coordinator) | Local staging / full S3-primary cluster testing |
| **Production Helm Chart** | `deploy/helm/trajectdb/` + 5 cloud value overlays | EKS, GKE, AKS, bare-metal K8s, OpenShift |
| **Language SDKs** | `sdk/python` (PEP 621), `sdk/typescript` (ESM, Node.js 20+; 22.6+ for the .ts source), `sdk/go` (`go.mod`) | Application instrumentation & CI eval pipelines |

For the [local Compose cluster](operations/production-deployment.md#local-compose), create development TLS, API-key and KMS material first with [scripts/generate_compose_secrets.sh](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_compose_secrets.sh).

---

## 3. Deploy on Any Cloud (1-Command Helm Overlays)

The production cloud overlays run with an **isolated PKI** (`trajectdb-public-tls`, `trajectdb-mesh-tls` with per-pod exact SANs plus separate coordinator, reader and backup mesh identities, `trajectdb-raft-tls` with per-pod exact SANs, `trajectdb-raft-client-tls`), security contexts compatible with **Pod Security `restricted`**, **Guaranteed-QoS resource shapes** (equal requests and limits) for shard, compactor and Raft containers (default reader and coordinator resources are Burstable; pod QoS depends on every container), **S3-primary stateless compute**, an **atomic CAS Compactor + GC CronJob**, and **hourly background CRC32C+BLAKE3 bit-rot scrubbing**. Helm does not create these Secrets: provision every entry in the [Secret inventory](operations/kubernetes.md#secret-inventory) before installing, and label the namespace for Pod Security Admission yourself.

### AWS EKS (S3-Primary + Native IRSA STS Refresh)

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-aws-eks.yaml \
  --set objectStore.uri=s3://YOUR-BUCKET \
  --set objectStore.endpoint=https://s3.us-east-1.amazonaws.com \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3
```

The endpoint region must match `objectStore.region` (the overlay sets `us-east-1`). For a regional AWS endpoint you can also leave `objectStore.endpoint` empty.

### Google Cloud GKE (Native GCS `gs://` + Workload Identity + `premium-rwo`)

<!-- illustrative -->
```bash
# Bind the Kubernetes ServiceAccount to a Google service account that has roles/storage.objectAdmin
# on the bucket (Workload Identity Federation). No static S3 HMAC keys or credential Secret are needed.
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-gcp-gke.yaml \
  --set objectStore.uri=gs://YOUR-GCS-BUCKET \
  --set serviceAccount.annotations."iam\.gke\.io/gcp-service-account"=trajectdb@YOUR-GCP-PROJECT.iam.gserviceaccount.com
```

See the [GKE binding steps](operations/kubernetes.md#cloud-overlays) for the cluster, node pool and IAM settings.

### Microsoft Azure AKS (S3-Compatible Gateway / R2 + `managed-csi-premium`)

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-azure-aks.yaml \
  --set objectStore.uri=s3://YOUR-BUCKET \
  --set objectStore.endpoint=https://YOUR-S3-GATEWAY
```

### On-Premises / Bare-Metal / Air-Gapped GPU Clusters (MinIO / Ceph RGW + Local NVMe)

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-baremetal-minio.yaml
```

### Local Kubernetes (Kind / Minikube / OrbStack / Docker Desktop)

<!-- illustrative -->
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb-dev --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-local-dev.yaml
kubectl -n trajectdb-dev port-forward svc/trajectdb 4318:4318
```

*`values-local-dev.yaml` is for an isolated development cluster only: it disables TLS, authentication, KMS, object storage and Raft, and sets the dev-only `allowInsecureBind: true`, so the chart passes `--allow-insecure-bind` to the shard and coordinator pods and they bind `0.0.0.0` in plaintext. The chart then also sets `TRAJECTDB_ALLOWED_HOSTS` to the in-cluster names, because a server without authentication rejects other `Host` headers. No extra patch is needed. Keep the Service internal, do not publish ports, and never combine it with a staging or production overlay. See [local Kubernetes](operations/kubernetes.md#local-kubernetes).*

### Single-Container PaaS (Fly.io / Railway / Render / ECS Fargate)

!!! danger "Never publish a plaintext container"
    The image's default `CMD` binds `0.0.0.0:4318`, so a bare `docker run` exits at the non-loopback guard unless TLS and API keys are configured. Do not bypass the guard with `--allow-insecure-bind` or `TRAJECTDB_ALLOW_INSECURE_BIND=true` for a platform deployment or a production bucket. That setting is only for an isolated local container that publishes no ports.

Place the TLS certificate and key, the API-key file and the KMS key ring in one directory as `server.crt`, `server.key`, `api-keys` and `kms-keys`, readable by container UID 10001, and set `TDB_MOUNTS` to its absolute path. Set `TDB_S3_URI` to a dedicated `s3://bucket/prefix`. Provide `AWS_REGION` and the S3 credentials through the platform's secret manager. Docker forwards the variables by name. This example publishes only to host loopback. Route platform traffic through a private endpoint with a matching certificate. [Docker and single-container platforms](operations/production-deployment.md#docker-and-single-container-platforms) covers the health check and the prebuilt image.

<!-- illustrative -->
```bash
docker build -t trajectdb:1.12.0 .
docker run --rm -p 127.0.0.1:4318:4318 \
  -v trajectdb_data:/data -v "${TDB_MOUNTS:?}:/run/tdb:ro" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN -e AWS_REGION \
  trajectdb:1.12.0 serve --data /data --node-id shard-0 \
  --bind 0.0.0.0:4318 --tls-cert /run/tdb/server.crt --tls-key /run/tdb/server.key \
  --api-keys-file /run/tdb/api-keys --kms-key-file /run/tdb/kms-keys \
  --object-store "${TDB_S3_URI:?}" --object-store-primary
```

The command passes no `--health-bind`, and it does not need one. Both images (`Dockerfile` and `deploy/Dockerfile.prebuilt`) set `TRAJECTDB_HEALTH_BIND=0.0.0.0:8081`, so any `serve` command without its own `--health-bind` opens the plaintext probe port 8081 inside the container. The image `HEALTHCHECK` runs `trajectdb healthcheck`, which requests `http://127.0.0.1:8081/healthz` unless `TRAJECTDB_HEALTH_URL` names another URL. If you pass a different `--health-bind` port, set `TRAJECTDB_HEALTH_URL` to match. The example does not publish 8081 to the host.

The example passes a fixed `--node-id`. With `TRAJECTDB_OBJECT_STORE_PRIMARY=true` and no `TRAJECTDB_NODE_ID`, the first start saves the derived node ID (`POD_NAME`, `HOSTNAME`, then `node-0`) to `object_store_node_id` under `/data`, and that ID is the shard's storage identity on its object-store prefix, so keep the `trajectdb_data` volume across redeploys or pass a fixed `TRAJECTDB_NODE_ID` (see [data directory markers](reference/data-directory.md#markers)).
