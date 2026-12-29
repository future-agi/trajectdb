# Install TrajectDB with Helm

Use a dedicated namespace. Review [the chart defaults](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/values.yaml) and [upgrade constraints](production-deployment.md#rolling-upgrades-and-rollback) before choosing the shard count. Run the examples from the repository root.

## Local Kubernetes

For an **isolated development cluster only**, `values-local-dev.yaml` disables TLS, authentication, KMS, object storage, network policies and Raft, and sets `allowInsecureBind: true` so the shard and coordinator pods pass `--allow-insecure-bind` on `0.0.0.0`. Without authentication a server rejects non-loopback `Host` headers, so the chart also sets `TRAJECTDB_ALLOWED_HOSTS` to the in-cluster shard and Service names; the coordinator can then forward writes to the shards. Keep the Service internal. Do not publish ports or combine this file with staging or production overlays. Use a cluster with a default storage class.

<!-- illustrative -->
```bash
helm upgrade --install trajectdb deploy/helm/trajectdb \
  -n trajectdb-dev --create-namespace \
  -f deploy/helm/trajectdb/values/values-local-dev.yaml
kubectl -n trajectdb-dev port-forward --address 127.0.0.1 svc/trajectdb 4318:4318
```

## Production prerequisites

1. Create the namespace, label it for Pod Security Admission and check admission events. The chart sets security contexts compatible with the restricted profile. It does not label namespaces. QoS depends on all containers' requests and limits. Default reader and coordinator resources yield Burstable QoS. Each coordinator worker can hold one request body of up to 96 MiB, so `coordinator.resources.limits.memory` has to cover `coordinator.workers` × 96 MiB. Leave room on top for the process and for queries that run at the same time: each distributed aggregate may use `coordinator.memoryLimitMb` (256 MiB by default). The default limit is 4Gi per coordinator pod. Compare it with the `limits.memory` quota and the LimitRange of the namespace before an upgrade, including the pods that the HPA can add.
2. Provision the storage classes named in your overlay, a private bucket, and an immutable image digest. Confirm access from every role using the bucket. Install Prometheus Operator CRDs if enabling `serviceMonitor.enabled` or `monitoring.prometheusRule.enabled`.
3. Provision the Secrets below in the release namespace before starting pods. Validate keys, file permissions, issuers, expiration dates and certificate chains. Helm fails rendering when an enabled TLS, mesh, Raft, authentication or KMS Secret name is empty, validates the backup PVC claim name when `backupVerify.enabled=true` and enforces distinct Multi-Raft mesh role Secret names when `tls.enabled=true` and `multiRaft.enabled=true`, but it does not check whether Secrets exist in the cluster or inspect their contents.

<!-- illustrative -->
```bash
kubectl create namespace trajectdb
kubectl label namespace trajectdb pod-security.kubernetes.io/enforce=restricted
```

### Secret inventory

For the examples, both release and namespace are `trajectdb`. In the DNS rules, substitute the rendered release name for `R`, the namespace for `N` and every pod ordinal starting at zero for `i`. Use different CAs for public ingress, the shard mesh and control-plane Raft. Use PEM certificate chains with the matching private keys. The [sample manifests](https://github.com/future-agi/trajectdb/blob/main/deploy/kubernetes/secrets-example.yaml) contain placeholders. Provision real values through a secret manager.

| Value and default Secret | Required keys and identities |
| --- | --- |
| `tls.existingSecret` → `trajectdb-public-tls` | `tls.crt` and `tls.key` for `R.N.svc.cluster.local` plus every client-facing DNS name. For public client authentication also provide `tls.clientAuth.caSecret` with `ca.crt`. |
| `meshTls.existingSecret` → `trajectdb-mesh-tls` | `ca.crt` plus `R-shard-i.crt` and `R-shard-i.key` for **each** ordinal. Each leaf needs its own exact `R-shard-i.R-shards.N.svc.cluster.local` DNS SAN and both client and server use. |
| `meshTls.coordinatorSecret` → `trajectdb-coordinator-mesh-tls` | `ca.crt`, `tls.crt`, `tls.key` with client SAN `R-coordinator.N.svc.cluster.local`. |
| `meshTls.readersSecret` → `trajectdb-readers-mesh-tls` | When readers are enabled, the same three filenames with a distinct leaf for `R-readers.N.svc.cluster.local`. |
| `meshTls.backupVerifySecret` → `trajectdb-backup-mesh-tls` | For the optional [verification drill](backup-restore-pitr.md#kubernetes), the same filenames with a distinct client leaf for `R-backup-verify.N.svc.cluster.local`. |
| `raft.tls.existingSecret` → `trajectdb-raft-tls` | `ca.crt` and each `R-raft-i.crt`, `R-raft-i.key`. Exact peer SAN `R-raft-i.R-raft.N.svc.cluster.local`. Include the Raft Service DNS name `R-raft.N.svc.cluster.local` where used for SNI. |
| `raft.tls.clientSecret` → `trajectdb-raft-client-tls` | `ca.crt`, `tls.crt` and `tls.key` for the coordinator client, SAN `R-coordinator.N.svc.cluster.local`. Keep this identity separate from peers. |
| `auth.existingSecret` → `trajectdb-auth` | `api-keys` with one `role:secret` per line. Use separate random values for admin, ingestion and read roles. |
| `kms.existingSecret` → `trajectdb-kms` | `kms-keys` in [KeyRing format](key-management.md). Preserve the original keys for existing volumes and backups. |
| `objectStore.credentialsSecret` → `trajectdb-s3-creds` | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of a long-lived S3 key. Pods read them once at start, so restart the workloads after a change. A temporary `AWS_SESSION_TOKEN` stops working when it expires, so use IRSA or Workload Identity (`objectStore.useIrsa=true`) for short-lived credentials. |
| `objectStore.caSecret` → unset | Optional. `ca.crt` with the PEM CA that signed a private object-store endpoint, see [MinIO or Ceph](#cloud-overlays). |
| `objectStore.publishIntervalMs` → `1000` | Timed publication flush interval in ms under `objectStore.primary=true` (`0` disables; each flush rotates a WAL archive segment, see [retention and restore](backup-restore-pitr.md#point-in-time-recovery-limits)). |

Issue all new leaves **before** adding pods. The default (`meshTls.perPodCerts=true`, `meshTls.csi.enabled=false`) mounts a shared Secret containing the set of peer key files within each StatefulSet, paired with dedicated role Secrets for coordinator, reader and backup-verify pods. Per-pod file selection does not isolate private keys from other pods mounting that Secret; for stricter isolation, enable `meshTls.csi.enabled=true` with `cert-manager-csi-driver` (or another cluster certificate CSI integration). When both `tls.enabled=true` and `multiRaft.enabled=true` are set, Helm fails template rendering if `meshTls.perPodCerts=false` or if any role Secret is empty or matches `meshTls.existingSecret`.

A generic role Secret takes this shape. This local dry run needs a directory of already issued files in `MESH_CLIENT_DIR`. Keep the generated manifest private.

<!-- illustrative -->
```bash
kubectl create secret generic trajectdb-coordinator-mesh-tls -n trajectdb \
  --from-file=ca.crt="${MESH_CLIENT_DIR:?}/ca.crt" \
  --from-file=tls.crt="$MESH_CLIENT_DIR/tls.crt" \
  --from-file=tls.key="$MESH_CLIENT_DIR/tls.key" \
  --dry-run=client -o yaml > /dev/null
```

## Cloud overlays

`objectStore.uri` names a bucket without a path. The chart stores the objects of each shard at `<objectStore.prefixRoot>/<release>-shard-<ordinal>` and fails the render when the URI has a path. The namespace is not part of that location, so give every release that shares a bucket its own `objectStore.prefixRoot`. Do not change it on an existing release.

- **EKS**. Use `values-aws-eks.yaml`, set `objectStore.uri=s3://BUCKET` and `objectStore.region` to the bucket region. Leave `objectStore.endpoint` empty for a regional AWS endpoint. Bind the IAM role to the Kubernetes ServiceAccount and replace its `eks.amazonaws.com/role-arn` annotation. The S3 client can use IRSA. [AWS KMS has different requirements](key-management.md).
- **GKE**. Use `values-gcp-gke.yaml` with native `gs://BUCKET`. Enable Workload Identity Federation for the cluster and node pool. Grant the Google service account `roles/storage.objectAdmin` on the bucket. Grant `roles/iam.workloadIdentityUser` on that account to `serviceAccount:PROJECT_ID.svc.id.goog[trajectdb/trajectdb-sa]`. Set the annotation `iam.gke.io/gcp-service-account` to its email. The overlay suppresses the static S3 Secret. Confirm the pod can use the GKE metadata server.
- **AKS**. Use `values-azure-aks.yaml` with a compatible S3 gateway, matching endpoint, bucket, region and credentials. Native Azure Blob URIs are outside this configuration.
- **MinIO or Ceph**. Use `values-baremetal-minio.yaml`, set the gateway HTTPS endpoint and credentials. For a private CA, create a Secret with a `ca.crt` key in the release namespace and set `objectStore.caSecret` to its name. The chart mounts that file read-only at `/etc/trajectdb/object-store-ca/ca.crt` on shard, reader, compactor and pg-mirror pods and the compactor's `gc` CronJob, and sets `TRAJECTDB_S3_CA_CERT` to it. Without `objectStore.caSecret` the S3 client uses the image's system CA bundle. The coordinator Service uses `LoadBalancer` in this overlay and publishes only the client ports such as `:4318`. Probes and `/metrics` stay on the internal `<release>-health` ClusterIP Service at `:8081`.

Render before installing. This example requires `GCS_BUCKET` (bucket name only), `GSA_EMAIL` and a verified `TRAJECTDB_IMAGE_DIGEST` including the `sha256:` prefix. Review all generated volume claims, identities and resource limits. For an approved first install run the same arguments with `helm install` in place of `helm template`.

<!-- illustrative -->
```bash
helm template trajectdb deploy/helm/trajectdb -n trajectdb \
  -f deploy/helm/trajectdb/values/values-gcp-gke.yaml \
  --set-string "objectStore.uri=gs://${GCS_BUCKET:?}" \
  --set-string "serviceAccount.annotations.iam\.gke\.io/gcp-service-account=${GSA_EMAIL:?}" \
  --set-string "image.digest=${TRAJECTDB_IMAGE_DIGEST:?}"
```

## Change settings on a running release {#change-settings}

`helm upgrade` restarts the pods that use one of the settings below when it changes. Shard pods restart one at a time. A shard without replicas is unavailable while its pod restarts, so plan such a change like a [rolling upgrade](production-deployment.md#rolling-upgrades-and-rollback).

| Setting | Pods that restart |
| --- | --- |
| `engine.drainSecs` | Shards, readers and coordinators |
| `engine.pgMaxConns` | Shards and coordinators, only with `pgwire.enabled=true` |
| `engine.blockCacheMb`, `engine.maxQueryMs`, `engine.maxQueryMemoryMb`, `engine.rateLimitRps` | Shards and readers |
| `engine.workers`, `engine.walFsyncEvery`, `engine.piiRedact`, `engine.scrubIntervalSecs` | Shards |
| `objectStore.publishIntervalMs` | Shards, only with `statelessS3.enabled=false` |
| `shards.preserveDowngrade`, `shards.nvmeCache` | Shards |
| `engine.compactIntervalSecs`, `engine.gcGraceSecs`, `engine.keepManifests` | Compactors. With `statelessS3.enabled=true`, `engine.gcGraceSecs` also restarts the shards. |

`shards.preserveDowngrade=true` sets `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1` in the shard container and, with `shards.rolesCheck.enabled=true`, in the init container that opens `/data` before it. Read [Helm and Kubernetes manifests](upgrades.md#helm-kubernetes) before you use it.

`objectStore.uri`, `objectStore.endpoint` and `objectStore.region` decide where data is stored. The upgrade restarts no pod for them, except the PostgreSQL mirror for a new `objectStore.uri`. A running pod keeps the old value. A container that starts later, for any reason, and the next garbage collection job use the new one. To move to another bucket:

1. Stop all writes, including the PostgreSQL mirror. Run `helm upgrade` with `compactor.enabled=false`, which removes the compactors and the garbage collection job, so that no object is deleted during the copy. With `statelessS3.enabled=true`, also scale the shards to zero for the copy, because they delete retired objects themselves.
2. Copy the objects and compare the inventories of both buckets.
3. Run `helm upgrade` with the new location, still with `compactor.enabled=false`, and restart shards, readers, coordinators and the mirror.
4. Check reads, then set `compactor.enabled=true` and resume writes.

`shards.replicas` decides how keys are routed, and a new value adds or removes shard pods at once. Read [Scale out without changing the live ring](#scale-out-without-changing-the-live-ring) first. With `multiRaft.enabled=true` the upgrade also restarts all shards and coordinators. A new `raft.replicas` does not restart the running Raft members, which keep their list of peers.

## Mount replicated cold readers

With Multi-Raft, the chart's `TRAJECTDB_READER_PREFIXES` ConfigMap key supplies the reader's `TRAJECTDB_OBJECT_STORE_PREFIXES` environment variable as a grouped `ID=PREFIX` list. A manual reader takes the same grouped list through `--object-store-prefixes`. The separate `TRAJECTDB_OBJECT_STORE_PREFIXES` ConfigMap key retains all physical prefixes for compaction and GC. Follow [reader rollout and recovery](production-deployment.md#multi-raft-reader-rollout-and-recovery) before changing reader routing or pod assignments.

## Scale out without changing the live ring

The [chart helpers](https://github.com/future-agi/trajectdb/blob/main/deploy/helm/trajectdb/templates/_helpers.tpl) derive endpoints and storage prefixes from pod ordinals. Changing `shards.replicas`, the release name or Multi-Raft grouping can reroute existing keys. Neither a Helm upgrade nor a rebalance request provides a migration of all stored data.

1. Record source manifests, PVCs, prefixes, routing and key versions. Obtain a tested recovery point. Establish a replayable source or pause writes and record the cutoff.
2. Provision a second release with a separate bucket or prefix, separate volumes, suitable SANs and complete replica groups. Recreate schemas and import through the new coordinator using a tested migration for each data type. Preserve IDs and deletes. Stop if any durable state lacks a migration path.
3. Reconcile counts and representative IDs for each tenant and shard, replay the tail through a fixed cutoff and restart the new pods to verify routing persists. Fence writes to the old cluster before switching traffic.
4. Keep the source intact until sign-off. To roll back, stop writes to the new release, reconcile post-cutoff writes into the old routing scheme, verify counts and switch back. If reconciliation fails, keep traffic paused.

After installation confirm Service endpoints and [readiness](monitoring-and-alerts.md), then ingest and retrieve a known trace through the coordinator. Review [retention and restore](backup-restore-pitr.md) before enabling background removal of objects.
