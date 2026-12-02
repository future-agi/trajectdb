# Deploying TrajectDB v0.3 on Kubernetes (Petabyte S3-Primary + mTLS + Raft)

This directory contains hardened, production-grade Kubernetes manifests enforcing:
- **Pod Security `restricted`**, non-root `uid/gid/fsGroup 10001`, `readOnlyRootFilesystem: true`, dropped `ALL` capabilities, `RuntimeDefault` seccomp.
- **Zero-Trust 4-Secret Isolated PKI** (`trajectdb-public-tls` for external Coordinator ingress, `trajectdb-mesh-tls` for Coordinator↔Shard mTLS, `trajectdb-raft-tls` with exact non-wildcard per-pod SANs + `--verify-peer-identity` for Raft peer RPCs on `:7000`, and `trajectdb-raft-client-tls` for Coordinator read-only mTLS `/topology` on `:7001`), BLAKE3 + SCRAM-SHA-256 auth (`trajectdb-auth`), and multi-key KMS envelope encryption (`trajectdb-kms`).
- **Dedicated plaintext `--health-bind :8081`** for kubelet probes and Prometheus `ServiceMonitor` scraping, isolated by `NetworkPolicy`.
- **Compute/Storage Separation** (`--object-store-primary` on S3/GCS/MinIO) with a dedicated 3-node mTLS Raft control plane, HPA-autoscaled Edge Coordinators (2–20 replicas), Stateless Compactor Deployment, and hourly GC CronJob.

## Rollout Order

```bash
# 1. Namespace (restricted Pod Security) & IRSA / Workload Identity ServiceAccount
kubectl apply -f namespace.yaml
kubectl apply -f serviceaccount.yaml

# 2. Provision Secrets (use cert-manager + Vault/ExternalSecrets in production; see secrets-example.yaml)
kubectl apply -f secrets-example.yaml   # Replace placeholders first!
kubectl apply -f configmap.yaml

# 3. 3-Node mTLS Raft Control Plane
kubectl apply -f raft-statefulset.yaml
kubectl -n trajectdb rollout status statefulset/trajectdb-raft

# 4. S3-Primary Storage Shards (Guaranteed QoS, required anti-affinity, zone spread, exec flush preStop)
kubectl apply -f shards-statefulset.yaml
kubectl -n trajectdb rollout status statefulset/trajectdb-shard

# 5. Stateless S3 Compactors + Hourly Deferred-GC CronJob
kubectl apply -f compactor-deployment.yaml

# 6. Autoscaled mTLS Distributed Coordinators + NetworkPolicies + Prometheus Monitoring
kubectl apply -f coordinator-deployment.yaml
kubectl apply -f networkpolicy.yaml
kubectl apply -f servicemonitor.yaml
```

## Release Image Hardening Checklist
- Pin all `image:` references to immutable `@sha256:<digest>` digests published by CI.
- Verify container signatures with `cosign verify` and attach CycloneDX SBOM attestations before deploying to production clusters.
