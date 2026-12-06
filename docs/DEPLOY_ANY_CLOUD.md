# Deploy TrajectDB Anywhere — Local, Embedded, Docker, Any Cloud

TrajectDB ships as a **single ~13 MB static-style Rust binary** (`trajectdb`) with zero mandatory external services (no ZooKeeper, no Kafka, no Redis, no JVM). You can run it embedded inside a Rust process, try it on a laptop in 1 second, or scale to petabyte S3-primary Kubernetes clusters across AWS, GCP, Azure, or bare-metal GPU fleets.

---

## 1. Try Locally in 1 Second (Zero Setup)

```bash
# Option A: Build from source
cargo build --locked --release

# Option B: Universal installer (macOS/Linux arm64 & x86_64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/trajectdb/trajectdb/main/scripts/install.sh | sh

# Launch instant demo with sample AI traces, voice calls, wide attributes, evals & Web UI!
./target/release/trajectdb quickstart
```

Open **`http://127.0.0.1:4318/ui`** for the built-in interactive SQL/ATQL console with live autocomplete, or connect directly from any tool:

| Protocol / Tool | Copy-Paste Connection |
| :--- | :--- |
| **Web SQL Console + Autocomplete** | `http://127.0.0.1:4318/ui` |
| **PostgreSQL (`psql` / DBeaver / DataGrip / Metabase / Grafana)** | `psql "host=127.0.0.1 port=5432 dbname=trajectdb user=admin"` |
| **OpenTelemetry (OTLP/HTTP JSON & Protobuf)** | `export OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318` |
| **ClickHouse HTTP (`clickhouse-connect` / curl)** | `curl "http://127.0.0.1:4318/?query=SELECT+model,COUNT(*)+FROM+observations+GROUP+BY+model"` |
| **REST SQL / Autocomplete** | `curl "http://127.0.0.1:4318/api/v1/autocomplete?prefix=pro"` |
| **Claude Code / Cursor / Windsurf MCP** | `POST http://127.0.0.1:4318/mcp` (JSON-RPC 2.0 Streamable HTTP) |
| **Python (Zero Deps)** | `from trajectdb import TrajectClient; db = TrajectClient("http://127.0.0.1:4318")` |
| **TypeScript / Node 22+ (Zero Deps)** | `import { TrajectClient } from "./sdk/typescript/trajectdb.ts"` |
| **Go (Zero Deps)** | `client, _ := trajectdb.NewClient(trajectdb.ClientConfig{BaseURL: "http://127.0.0.1:4318"})` |

---

## 2. How to Bundle TrajectDB

| Bundling Model | Artifact / Target | Best For |
| :--- | :--- | :--- |
| **Embedded Rust Library** | `trajectdb = { path = "." }` (`TrajectDb::open(cfg)`) | In-process agent runtimes, desktop apps, edge robotics (BotX), unit tests |
| **Single Binary** | `target/release/trajectdb` (~13 MB) | Sidecars, systemd services, air-gapped GPU nodes, local dev |
| **Multi-Stage Docker Image** | `Dockerfile` (`debian:bookworm-slim`, non-root `uid 10001`) | ECS, Cloud Run, Fly.io, Railway, Nomad, Kubernetes |
| **Docker Compose Cluster** | `docker-compose.yml` (MinIO S3 + 3 Shards + Compactor + Coordinator) | Local staging / full S3-primary cluster testing |
| **Production Helm Chart** | `deploy/helm/trajectdb/` + 5 cloud value overlays | EKS, GKE, AKS, bare-metal K8s, OpenShift |
| **Language SDKs** | `sdk/python` (PEP 621), `sdk/typescript` (ESM/Node 22+), `sdk/go` (`go.mod`) | Application instrumentation & CI eval pipelines |

---

## 3. Deploy on Any Cloud (1-Command Helm Overlays)

All cloud overlays enforce **Zero-Trust 4-Secret Isolated PKI** (`trajectdb-public-tls`, `trajectdb-mesh-tls`, `trajectdb-raft-tls` with per-pod exact SANs, `trajectdb-raft-client-tls`), **Pod Security `restricted`**, **Guaranteed QoS**, **S3-primary stateless compute**, **atomic CAS Compactor + GC CronJob**, and **hourly background CRC32C+BLAKE3 bit-rot scrubbing**.

### AWS EKS (S3-Primary + Native IRSA STS Refresh)
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-aws-eks.yaml \
  --set objectStore.uri=s3://YOUR-BUCKET \
  --set objectStore.endpoint=https://s3.us-east-1.amazonaws.com \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/trajectdb-s3
```

### Google Cloud GKE (GCS S3-Interop + `premium-rwo`)
```bash
# Provision GCS HMAC keys into Secret `trajectdb-gcs-hmac` (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY)
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-gcp-gke.yaml \
  --set objectStore.uri=s3://YOUR-GCS-BUCKET
```

### Microsoft Azure AKS (S3-Compatible Gateway / R2 + `managed-csi-premium`)
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-azure-aks.yaml \
  --set objectStore.uri=s3://YOUR-BUCKET \
  --set objectStore.endpoint=https://YOUR-S3-GATEWAY
```

### On-Premises / Bare-Metal / Air-Gapped GPU Clusters (MinIO / Ceph RGW + Local NVMe)
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-baremetal-minio.yaml
```

### Local Kubernetes (Kind / Minikube / OrbStack / Docker Desktop)
```bash
helm upgrade --install trajectdb ./deploy/helm/trajectdb \
  -n trajectdb-dev --create-namespace \
  -f ./deploy/helm/trajectdb/values/values-local-dev.yaml
kubectl -n trajectdb-dev port-forward svc/trajectdb 4318:4318
```

### Single-Container PaaS (Fly.io / Railway / Render / ECS Fargate)
```bash
docker build -t trajectdb:0.3.0 .
docker run -p 4318:4318 -p 5432:5432 -v trajectdb_data:/data \
  -e TRAJECTDB_OBJECT_STORE=s3://your-bucket \
  -e TRAJECTDB_OBJECT_STORE_PRIMARY=true \
  -e TRAJECTDB_S3_ENDPOINT=https://s3.us-east-1.amazonaws.com \
  -e TRAJECTDB_ALLOW_INSECURE_BIND=true \
  trajectdb:0.3.0 serve --data /data --bind 0.0.0.0:4318 --pg-bind 0.0.0.0:5432
```
*(In production behind TLS termination or direct public exposure, always configure `--tls-cert`, `--tls-key`, `--api-keys-file`, and `--kms-key-file` instead of `--allow-insecure-bind`.)*
