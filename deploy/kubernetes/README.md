# Raw Kubernetes workload examples

Prefer the [Helm installation guide](../../docs/operations/kubernetes.md) for new clusters. These examples use fixed names and a separate configuration. Review the namespace, service account, storage classes, NetworkPolicy, ConfigMap endpoints, bucket and per-pod prefixes before use.

## Prerequisites

- The manifests pin the image by tag only, `ghcr.io/future-agi/trajectdb:v<version>`, where `<version>` is the `version` in [Cargo.toml](../../Cargo.toml). A unit test that CI runs (`deploy/helm/test_tra173_manifests_and_overlays.py`) fails when a manifest names another tag. Nothing in this directory resolves, adds or checks an image digest, and nothing verifies signatures. For production, look up the multi-architecture digest of that tag in your own release verification process and replace each tag with `v<version>@sha256:<digest>` before applying.
- Provision Secrets through your secret manager. [secrets-example.yaml](secrets-example.yaml) is a schema example. Replace **every** placeholder. For a new KeyRing generate a fresh value with `openssl rand -hex 32` and securely store the output. Never regenerate keys for existing data.
- The raw shard StatefulSet does not mount a mesh Secret. Each shard pod gets its own `ca.crt`, `tls.crt` and `tls.key` from a `csi.cert-manager.io` volume issued by the cert-manager `Issuer` `trajectdb-mesh-ca` in the `trajectdb` namespace. Install `cert-manager-csi-driver` and create that Issuer first; this directory creates neither, and without them shard pods stay in `ContainerCreating`. Only the raw coordinator mounts `trajectdb-mesh-tls`: `ca.crt` is the CA behind `trajectdb-mesh-ca`, and `tls.crt` and `tls.key` are a coordinator client leaf signed by that CA. The Helm default (`meshTls.perPodCerts=true`, `meshTls.csi.enabled=false`) puts every shard's certificate and private key in one `trajectdb-mesh-tls` Secret that each shard pod mounts, so it does not isolate private keys; set `meshTls.csi.enabled=true` with `cert-manager-csi-driver` when each pod must hold only its own key. Raft peers require their individual pod certificates. Keep the public, mesh and Raft CAs separate.
- Install the Prometheus Operator CRDs before using `servicemonitor.yaml`. Keep plaintext health traffic internal.
- `coordinator-deployment.yaml` omits `spec.replicas` because the paired `HorizontalPodAutoscaler` manages replica count. When upgrading an existing cluster that previously applied `spec.replicas: 2` with client-side `kubectl apply`, remove `spec.replicas` from `kubectl.kubernetes.io/last-applied-configuration` first (`kubectl -n trajectdb apply edit-last-applied deployment/trajectdb-coordinator`) and then run a normal `kubectl apply` so the first upgrade does not temporarily reset the Deployment to 1 pod before the HPA scales back up.

## Render and review

From the repository root, list the tag-only image references and replace each with your verified multi-architecture digest before applying (or prefer the Helm chart in `deploy/helm/trajectdb`):

<!-- illustrative -->
```bash
grep -n 'image: ghcr.io/future-agi/trajectdb' deploy/kubernetes/*.yaml
# Replace the tag with your verified digest (e.g. v1.12.0@sha256:<digest>) before `kubectl apply`.
```

Apply the namespace and service account first. Once the Secrets and ConfigMap exist, apply the reviewed network policies and workload resources. Check the Raft quorum, shard startup and coordinator endpoints, then verify ingestion and read-back before opening traffic. Use [the operating guide](../../docs/operations/production-deployment.md) for maintenance and rollback.
