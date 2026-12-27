# TrajectDB Isolated Kubernetes Staging Sandbox (`trajectdb-sandbox`)

This bundle provisions a **100% isolated, production-mirrored Kubernetes staging sandbox** in the dedicated namespace `trajectdb-sandbox` so engineering and platform teams can replay an anonymized or snapshot copy of ClickHouse data, validate every schema migration and query, run continuous ClickHouse ↔ TrajectDB `--shadow-diff` parity checks, and execute soak/failover drills **without ever touching production data or production namespaces**.

## Isolation & Least-Privilege Guarantees

1. **Dedicated Namespace (`trajectdb-sandbox`)**: All resources, secrets, PVCs, and Helm releases live strictly inside `trajectdb-sandbox`.
2. **Default-Deny Cross-Namespace NetworkPolicy (`sandbox-isolate-egress-block-prod`)**: Blocks pod-to-pod egress to every other namespace (including `production`, `trajectdb`, `clickhouse`, `default`) and blocks RFC1918 cluster-internal production CIDRs, permitting only:
   - Intra-namespace traffic inside `trajectdb-sandbox`
   - Cluster DNS (`kube-system:53`)
   - Prometheus Pushgateway metrics egress to `monitoring:9091` (plus Prometheus scrape ingress from `monitoring` on `:8081`, `:9108`, and `:9091`)
   - External HTTPS (`:443`) for the dedicated sandbox S3 bucket and container registries
3. **Namespace ResourceQuota**: Caps total sandbox CPU/memory/PVCs/pods so replay or soak jobs cannot starve a shared staging cluster.
4. **Zero Kubernetes API Permissions on Jobs**: Both `trajectdb-sandbox-shadow-diff` and `trajectdb-sandbox-soak` set `automountServiceAccountToken: false` and require zero `Role`/`ClusterRole` bindings.
5. **Hardened ClickHouse Sandbox Credentials**:
   - The `sandbox` user (used by `shadow-diff-cronjob.yaml`) uses `<readonly>2</readonly>` with `<constraints>` capping `max_memory_usage`, `max_bytes_to_read`, and `max_execution_time` and `<access_management>0</access_management>`.
   - A separate `sandbox_loader` user (`<access_management>0</access_management>`) is used strictly for importing anonymized snapshot data.
   - Both users are restricted to cluster-local private/loopback CIDRs (never `::/0`) and read passwords exclusively from Kubernetes Secret `clickhouse-sandbox-creds` via environment variables (never hardcoded or passed on CLI argv).

## Files in This Bundle

| File | Purpose |
|---|---|
| `namespace.yaml` | `trajectdb-sandbox` Namespace, egress-blocking `NetworkPolicy`, and `ResourceQuota` |
| `clickhouse-sandbox.yaml` | Ephemeral ClickHouse `StatefulSet` + `Service` (`:8123` HTTP, `:9000` Native TCP) with read-only `sandbox` profile, private CIDR restriction, and Secret-backed credentials |
| `trajectdb-values-sandbox.yaml` | Helm values overlay for `deploy/helm/trajectdb`: 3-replica Multi-Raft, TLS 1.3 mTLS, ClickHouse Native TCP `:9000`, KMS encryption, Prometheus `ServiceMonitor`, staging resource limits |
| `shadow-diff-cronjob.yaml` | Scheduled `CronJob` (`python:3.12-slim`) running `deploy/migration/clickhouse_to_trajectdb.py --shadow-diff` using env-injected Secret credentials and emitting Prometheus pass/mismatch metrics |
| `sandbox-soak-job.yaml` | Kubernetes `Job` (`python:3.12-slim` + `ghcr.io/future-agi/trajectdb:v1.12.0` initContainer staging the binary) running `deploy/sandbox/run_full_sandbox_validation.py` in `embedded` or `cluster` soak mode with zero K8s RBAC (defaults `SOAK_SKIP_NATIVE_TCP="true"` to pass `--skip-native-tcp` on `python:3.12-slim`; set `"false"` when using an image with `clickhouse-driver[lz4]`) |
| `kustomization.yaml` | Kustomize assembly for `namespace.yaml`, `clickhouse-sandbox.yaml`, `shadow-diff-cronjob.yaml`, and `sandbox-soak-job.yaml` |

---

## Quick Start (Copy-Paste)

### 0. Validate Manifests Locally (Zero Cluster Required)

```bash
# Validate TrajectDB Helm chart rendering with sandbox values
helm template trajectdb-sandbox deploy/helm/trajectdb \
  -n trajectdb-sandbox \
  -f deploy/k8s-sandbox/trajectdb-values-sandbox.yaml > /dev/null

# Validate Kustomize overlay rendering
kubectl kustomize deploy/k8s-sandbox > /dev/null
```

### 1. Create a Local `kind` Cluster (or Select Your EKS / GKE Staging Context)

```bash
# Option A: Local kind cluster (recommended for fast isolated trials)
kind create cluster --name trajectdb-sandbox
kubectl config use-context kind-trajectdb-sandbox

# Option B: AWS EKS staging cluster (check that the context is not production)
aws eks update-kubeconfig --region us-east-1 --name staging-eks-cluster
kubectl config current-context

# Option C: GCP GKE staging cluster (check that the context is not production)
gcloud container clusters get-credentials staging-gke-cluster --region us-central1
kubectl config current-context
```

### 2. Provision Sandbox Namespace & Secret Credentials First

Never copy production secrets into `trajectdb-sandbox`. Generate strong ephemeral sandbox-only credentials before applying the ClickHouse/TrajectDB workloads:

```bash
kubectl apply -f deploy/k8s-sandbox/namespace.yaml

# Random sandbox API key, KMS key, and ClickHouse RO/loader passwords
SANDBOX_ADMIN_KEY="tdb_sandbox_$(openssl rand -hex 16)"
SANDBOX_KMS_KEY="$(openssl rand -hex 32)"
CH_RO_PASS="$(openssl rand -hex 24)"
CH_LOADER_PASS="$(openssl rand -hex 24)"

kubectl -n trajectdb-sandbox create secret generic trajectdb-sandbox-auth \
  --from-literal=api-keys="admin:${SANDBOX_ADMIN_KEY}" \
  --from-literal=admin-api-key="${SANDBOX_ADMIN_KEY}" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n trajectdb-sandbox create secret generic trajectdb-sandbox-kms \
  --from-literal=kms-keys="${SANDBOX_KMS_KEY}" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n trajectdb-sandbox create secret generic trajectdb-sandbox-s3-creds \
  --from-literal=AWS_ACCESS_KEY_ID="sandbox-access-key" \
  --from-literal=AWS_SECRET_ACCESS_KEY="sandbox-secret-key" \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n trajectdb-sandbox create secret generic clickhouse-sandbox-creds \
  --from-literal=ro-password="${CH_RO_PASS}" \
  --from-literal=loader-password="${CH_LOADER_PASS}" \
  --dry-run=client -o yaml | kubectl apply -f -
```

For TLS secrets (`trajectdb-sandbox-public-tls`, `trajectdb-sandbox-coordinator-mesh-tls`, `trajectdb-sandbox-readers-mesh-tls`, `trajectdb-sandbox-backup-mesh-tls`, `trajectdb-sandbox-raft-tls`, `trajectdb-sandbox-raft-client-tls`) and the `trajectdb-sandbox-mesh-ca` `cert-manager` Issuer (used by `cert-manager-csi-driver` for per-pod shard mTLS keys), issue exact non-wildcard per-pod FQDN SANs (for example `trajectdb-sandbox-shard-{0,1,2}.trajectdb-sandbox-shards.trajectdb-sandbox.svc.cluster.local`, `trajectdb-sandbox-coordinator.trajectdb-sandbox.svc.cluster.local`, and `trajectdb-sandbox-raft-{0,1,2}.trajectdb-sandbox-raft.trajectdb-sandbox.svc.cluster.local`). Wildcard SANs (`*.trajectdb-sandbox-shards...`, `*.trajectdb-sandbox-raft...`) are rejected by Multi-Raft and Raft peer identity verification. On local `kind` without TLS/S3/KMS, you can also override `--set tls.enabled=false --set allowInsecureBind=true --set kms.enabled=false --set objectStore.primary=false --set readers.enabled=false --set compactor.enabled=false --set raft.enabled=false --set serviceMonitor.enabled=false` (isolated local development clusters only; never enable `allowInsecureBind` outside local dev).

### 3. Mount Script ConfigMaps & Apply the Kustomize Sandbox Overlay

```bash
# Mount migration/shadow-diff script and full validation harness as read-only ConfigMaps
kubectl -n trajectdb-sandbox create configmap trajectdb-migration-scripts \
  --from-file=clickhouse_to_trajectdb.py=deploy/migration/clickhouse_to_trajectdb.py \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n trajectdb-sandbox create configmap trajectdb-sandbox-harness \
  --from-file=run_full_sandbox_validation.py=deploy/sandbox/run_full_sandbox_validation.py \
  --dry-run=client -o yaml | kubectl apply -f -

# Apply ClickHouse sandbox, shadow-diff CronJob, and validation soak Job
kubectl apply -k deploy/k8s-sandbox
```

### 4. Deploy TrajectDB Multi-Raft Cluster into `trajectdb-sandbox`

```bash
# Production-mirrored staging deployment (TLS 1.3 + Multi-Raft + ClickHouse TCP :9000 + KMS + ServiceMonitor)
helm upgrade --install trajectdb-sandbox deploy/helm/trajectdb \
  -n trajectdb-sandbox \
  -f deploy/k8s-sandbox/trajectdb-values-sandbox.yaml

# Wait for ClickHouse sandbox and TrajectDB Multi-Raft pods to become Ready
kubectl -n trajectdb-sandbox rollout status statefulset/clickhouse-sandbox --timeout=180s
kubectl -n trajectdb-sandbox rollout status statefulset/trajectdb-sandbox-shard --timeout=240s
kubectl -n trajectdb-sandbox rollout status deployment/trajectdb-sandbox-coordinator --timeout=180s
```

### 5. Replay an Anonymized ClickHouse Snapshot & Run Migrations

```bash
# 1. Apply schema migrations to TrajectDB sandbox (port-forward or inside a job pod)
kubectl -n trajectdb-sandbox port-forward svc/trajectdb-sandbox 14318:4318 &
trajectdb migrate plan --dir /path/to/clickhouse/migrations --url https://127.0.0.1:14318
trajectdb migrate up   --dir /path/to/clickhouse/migrations --url https://127.0.0.1:14318
trajectdb migrate validate --dir /path/to/clickhouse/migrations --url https://127.0.0.1:14318

# 2. Load an anonymized snapshot into clickhouse-sandbox using the `sandbox_loader` credential
kubectl -n trajectdb-sandbox port-forward svc/clickhouse-sandbox 18123:8123 &
curl -sS "http://127.0.0.1:18123/?database=sandbox&query=INSERT+INTO+spans+FORMAT+JSONEachRow" \
  -H "X-ClickHouse-User: sandbox_loader" \
  -H "X-ClickHouse-Key: ${CH_LOADER_PASS}" \
  --data-binary @./anonymized-spans-snapshot.jsonl

# 3. Backfill from clickhouse-sandbox (read-only `sandbox` user via env) -> trajectdb-sandbox
CLICKHOUSE_USER="sandbox" \
CLICKHOUSE_PASSWORD="${CH_RO_PASS}" \
TRAJECTDB_API_KEY="${SANDBOX_ADMIN_KEY}" \
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:18123 \
  --ch-database sandbox \
  --tdb-url https://127.0.0.1:14318 \
  --checkpoint-db /tmp/sandbox-replay.sqlite \
  --tables spans,scores,annotations \
  --resume
```

### 6. Trigger Shadow-Diff & Full Sandbox Soak Validation

```bash
# Trigger an immediate shadow-diff parity check from the CronJob template
kubectl -n trajectdb-sandbox create job --from=cronjob/trajectdb-sandbox-shadow-diff shadow-diff-manual-1
kubectl -n trajectdb-sandbox logs -f job/shadow-diff-manual-1

# Watch the sandbox validation & soak job (`python:3.12-slim` + staged `trajectdb:v1.12.0` binary)
kubectl -n trajectdb-sandbox logs -f job/trajectdb-sandbox-soak
```

### 7. Clean Teardown

```bash
helm uninstall trajectdb-sandbox -n trajectdb-sandbox || true
kubectl delete namespace trajectdb-sandbox
```
