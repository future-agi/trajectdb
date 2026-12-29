# Sandbox & Shadow-Diff Production Validation

Before cutting over a production observability or AI-telemetry workload from ClickHouse to TrajectDB, teams can validate **100% of their schema migrations, queries, protocols, failover behavior, backups, and sustained load** in an isolated sandbox without ever touching production data or production namespaces.

TrajectDB ships three integrated validation tools:

1. **Automated 7-Gate Local Sandbox Harness** (`deploy/sandbox/run_full_sandbox_validation.py`) — Zero-dependency Python 3 harness running 7 end-to-end production readiness gates (**Gates A–G**) against temporary isolated directories, POSIX process groups (`start_new_session=True`, signal-safe `os.killpg` teardown on `SIGINT`/`SIGTERM`), and loopback ports.
2. **Isolated Kubernetes Staging Sandbox Bundle** (`deploy/k8s-sandbox/`) — Production-mirrored `trajectdb-sandbox` namespace protected by a default-deny cross-namespace `NetworkPolicy` blocking RFC1918 production CIDRs, paired with an ephemeral ClickHouse instance, 3-replica Multi-Raft TrajectDB, a scheduled `--shadow-diff` `CronJob`, and a soak/failover `Job`.
3. **Resumable Migration & Paired Shadow-Diff Engine** (`deploy/migration/clickhouse_to_trajectdb.py`) — Checkpointed backfill + paired ClickHouse-vs-TrajectDB parity verification emitting Prometheus pass/mismatch metrics.

> For full ClickHouse schema compatibility details and SDK client configuration, see [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md) and [ClickHouse Native TCP](../interfaces/clickhouse-native-tcp.md).

---

## 1. Zero-Production-Risk Validation Architecture

<!-- illustrative -->
```mermaid
flowchart TB
    subgraph Prod["Production Environment (AIR-GAPPED / BLOCKED BY NETWORKPOLICY)"]
        ProdCH["Production ClickHouse\n(Read-Only Anonymized Export Only)"]
    end

    ProdCH -. "Offline Anonymized\nSnapshot Export" .-> CHSand

    subgraph Sandbox["Namespace: trajectdb-sandbox (Default-Deny Cross-NS Egress)"]
        CHSand["clickhouse-sandbox\nStatefulSet :8123 / :9000"]
        Migrate["Backfill & Migration Job\ntrajectdb migrate up +\nclickhouse_to_trajectdb.py"]
        TDBCoord["trajectdb-sandbox Coordinator\nHTTPS :4318 | TCP :9000 | PG :5432"]
        TDBShards["3-Replica Multi-Raft Shards\nTLS 1.3 + mTLS + KMS"]
        ShadowCron["Shadow-Diff CronJob (*/15m)\n--shadow-diff -> JSON + Prometheus"]
        SoakJob["Sandbox Soak Job\nEmbedded Gates + Cluster Load & RSS Check"]

        CHSand --> Migrate
        Migrate --> TDBCoord
        TDBCoord <--> TDBShards
        CHSand --> ShadowCron
        TDBCoord --> ShadowCron
        SoakJob --> TDBCoord
    end

    ShadowCron --> Prom["Monitoring Namespace\nPrometheus :8081 / :9108 / :9091"]
    TDBShards --> S3Sand["Dedicated Sandbox S3 Bucket\ns3://my-sandbox-bucket"]
```

### Hard Isolation Controls

| Guardrail | Mechanism | What It Prevents |
| :--- | :--- | :--- |
| **Dedicated Namespace** | `trajectdb-sandbox` (`namespace.yaml`) | Shared secrets, PVCs, or accidental service-DNS collisions with production |
| **Default-Deny Cross-NS Egress** | `NetworkPolicy/sandbox-isolate-egress-block-prod` | Blocks pod-to-pod egress to all other namespaces and blocks RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) cluster-internal production CIDRs; permits only intra-namespace traffic, CoreDNS (`kube-system:53`), Prometheus Pushgateway egress to `monitoring:9091` (plus scrape ingress from `monitoring` on `:8081`, `:9108`, `:9091`), and external HTTPS `:443` |
| **Namespace ResourceQuota** | `ResourceQuota/trajectdb-sandbox-quota` | Caps total sandbox usage (`24` CPU req / `32` CPU limit, `48Gi` mem req / `64Gi` mem limit, `16` PVCs, `30` pods) so soak tests cannot starve a shared staging cluster |
| **Zero Job K8s API Permissions** | `automountServiceAccountToken: false` on both sandbox Jobs (zero RBAC `Role` / `ClusterRole` bindings) | Prevents sandbox validation and shadow-diff Jobs from authenticating to the Kubernetes API or modifying pods in any namespace |
| **Isolated Sandbox Bucket** | `objectStore.uri` in the sandbox overlay set to a dedicated bucket you own, for example `s3://my-sandbox-bucket` (`prefixRoot: sandbox-replay`) | Guarantees zero writes or GC sweeps against production S3 buckets |

---

## 2. Running the Local 7-Gate Sandbox Validation Suite

`deploy/sandbox/run_full_sandbox_validation.py` spins up a 100% isolated temporary sandbox using your compiled `trajectdb` binary, executes all **7 production readiness gates (Gates A–G) live**, writes structured JSON and Markdown reports, terminates all child process groups (`start_new_session=True` + signal-safe `os.killpg` on `SIGINT`/`SIGTERM`) and temporary directories cleanly on exit, redacts API keys from SQL error strings, and returns exit code `0` **only if every gate passes**.

The servers that the harness starts get a clean environment. TrajectDB settings, object-store addresses and cloud credentials that are exported in the calling shell are not passed on to them; each gate sets what it needs. The same holds for the two nodes of `shadow_cutover_verifier.py --self-test`.

### Prerequisites & Execution

<!-- illustrative -->
```bash
# 1. Build the release binary (see Installation guide)
cargo build --release --locked --bin trajectdb

# 2. Run all 7 gates locally (Python 3 stdlib; use `uv run --with clickhouse-driver`
#    to exercise live Native TCP :9000 client verification in Gate B, Gate F & Gate G)
uv run --with clickhouse-driver \
  python3 deploy/sandbox/run_full_sandbox_validation.py \
    --bin ./target/release/trajectdb \
    --migrations-dir /path/to/your/clickhouse/migrations \
    --soak-secs 60 \
    --soak-writers 4 \
    --soak-readers 4 \
    --max-rss-growth-mb 256 \
    --report /tmp/trajectdb-sandbox-report
```

### CLI Flags (`run_full_sandbox_validation.py`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--bin PATH` | `./target/release/trajectdb` | Path to the compiled `trajectdb` binary |
| `--migrations-dir DIR` | Built-in representative suite | Directory of `.sql` ClickHouse migration files to execute in Gate A & Gate G |
| `--soak-secs N` | `60` | Duration of Gate F concurrent stress & RSS stability soak in seconds (minimum `6` to collect at least 2 post-warmup RSS samples) |
| `--soak-writers N` | `4` | Number of concurrent writer workers during Gate F |
| `--soak-readers N` | `4` | Number of concurrent SQL/`SEARCH_TEXT` reader workers during Gate F |
| `--max-rss-growth-mb N` | `256` | Maximum permitted RSS growth ceiling during Gate F before failing |
| `--skip-native-tcp` | `false` | Explicitly allow skipping Native TCP `:9000` checks in Gate C and Gate F when `clickhouse-driver` / `uv` are unavailable (without this flag, missing Native TCP drivers fail closed; set via `SOAK_SKIP_NATIVE_TCP="true"` in `deploy/k8s-sandbox/sandbox-soak-job.yaml` on `python:3.12-slim`) |
| `--report PATH` | Auto-generated temp prefix | Base path for `.json` and `.md` readiness reports |
| `--cluster-url URL` | *(embedded mode)* | Optional target URL for running cluster-mode soak against a live Kubernetes staging cluster |
| `--cluster-health-url URLS` | — | Comma-separated plaintext `:8081` health/metrics URLs, one per server process, polled unauthenticated on `/metrics` for cluster-mode RSS (required when `--cluster-url` is set without `--skip-rss-check`). Each URL is measured on its own, and one without enough samples or over the bound fails the gate |
| `--skip-rss-check` | `false` | Only with `--cluster-url`, otherwise exit code `2`: runs Gate F without the memory check, for servers that export no RSS gauge. The report title then says `(RSS not measured)`. Set via `SOAK_SKIP_RSS_CHECK="true"` in `deploy/k8s-sandbox/sandbox-soak-job.yaml` |
| `--api-key KEY` | `$TRAJECTDB_API_KEY` | Optional admin API key when targeting an authenticated cluster (also reads `TRAJECTDB_API_KEY` env var; redacted from error output) |

### The 7 Production Readiness Gates

| Gate | Scope | Exact Verification Criteria |
| :--- | :--- | :--- |
| **Gate A — ClickHouse Migrations & CLI Ops** | `trajectdb migrate` (`plan`, `up`, `status`, `validate`), `doctor`, `system.*` | Applies every ClickHouse migration in `--migrations-dir` (else `TRAJECTDB_SANDBOX_MIGRATIONS_DIR`, else the built-in representative suite) with 0 errors; confirms idempotent second `migrate up`; verifies `migrate validate` passes (and detects drift); inspects `system.tables`, `system.columns`, `system.migrations`, `SHOW CREATE TABLE`, `OPTIMIZE TABLE`, `CHECK TABLE`, and `trajectdb doctor` |
| **Gate B — Python `clickhouse-driver` TCP `:9000` & Schema Evolution** | Native TCP uncompressed + LZ4, online `ALTER TABLE` | Inserts and queries across `spans`, `traces`, `trace_sessions`, `spans_per_session`, `trajectory_items`, and `trace_dict`; checks that the `spans_per_session` rollup counted the seeded spans; executes live `ALTER TABLE` (`ADD`, `RENAME`, `MODIFY`, `UPDATE`, `DROP COLUMN`) on both custom tables and built-in `spans` over Native TCP `:9000` |
| **Gate C — 3-Shard Multi-Raft + Coordinator + `SIGKILL` Failover** | Multi-Raft consensus (**Raft §9.6 Pre-Vote** + **§4.2.3 Leader Lease**), Coordinator HTTP & TCP `:9000` | Boots a 3-shard Multi-Raft cluster + Coordinator; writes spans and broadcasts DDL (`ALTER TABLE`); kills the current Multi-Raft leader with `SIGKILL` after its 30-span pre-kill batch is acknowledged (no write is in flight at the kill), then writes 25 more spans while it is down; restarts the shard and asserts **0 lost committed spans**, clean snapshot catch-up without disruptive term inflation, and 100% schema consistency |
| **Gate D — 2-Pod Stateless S3 Mode** | `--stateless-s3 --stateless-s3-durability sync` | Boots Writer Pod A + Reader Pod B sharing only `--object-store-dir`; verifies that no `.wal` or `.tseg` files appear in either pod's `--data-dir` (a stateless pod keeps its WAL and evaluation store in a per-process scratch directory under the system temp directory, which this gate does not inspect; see [stateless durability](../architecture/durability.md#records)); verifies cross-pod `SEARCH_TEXT`, deletes, and catalog/schema sync |
| **Gate E — Unified Atomic BLAKE3 Backup & Restore** | `trajectdb backup` -> `verify-backup` -> `restore` | Backs up a populated node (spans, scores, `.ctseg` evolved custom tables, MVs, dictionaries, `spans` extensions, `system.migrations`), verifies every BLAKE3 digest, restores into a clean directory and boots; compares the names, engines, keys and reported DDL of all tables, views and dictionaries (the DDL of a view does not include its `WHERE` filter), compares all seeded rows, and checks that the restored view still counts a new span |
| **Gate F — 60s Concurrent Stress & RSS Stability Soak** | Parallel HTTP + TCP writers, SQL + `SEARCH_TEXT` readers, `OPTIMIZE` + `CHECK` | Drives sustained mixed read/write/DDL/maintenance load; records throughput and P50/P99 latency; enforces **0 errors** and bounded RSS growth (`<= --max-rss-growth-mb`); every reader query must find at least the warmup rows, and after the soak the span count and the `SEARCH_TEXT` hits must reach the number of acknowledged spans, as must the rows of the custom table in embedded mode. With `--cluster-url` these reads repeat for up to 30 seconds and ask the primary before a loss is reported |
| **Gate G — Live Production Query-Builder Parity (`:9000`)** | Native TCP `:9000` (uncompressed & LZ4) across all 10 production observability domains | Applies migrations, ingests spans, scores, voice sessions/turns, `trace_sessions`, and `trajectory_items`, and executes live `clickhouse-driver` queries covering all 10 production query-builder domains: **spans**, **traces**, **sessions** (`trace_sessions FINAL` + `spans_per_session` MV `*Merge`), **users**, **dashboards** (`quantile(0.95)` + cost rollups), **evals**, **voice calls** (`voice_sessions` + `voice_turns`), **agent graphs**, **property catalog** (`system.columns` + `attribute_catalog`), and **trajectory hydration** (`trajectory_items FINAL`) |

---

## 3. Deploying the Isolated Kubernetes Staging Sandbox

Use `deploy/k8s-sandbox/` to run a production-mirrored staging environment on `kind`, AWS EKS, or GCP GKE.

### Bundle Contents

| Manifest File | Responsibility |
| :--- | :--- |
| `deploy/k8s-sandbox/namespace.yaml` | Creates `trajectdb-sandbox` namespace, `sandbox-isolate-egress-block-prod` `NetworkPolicy`, and `trajectdb-sandbox-quota` `ResourceQuota` |
| `deploy/k8s-sandbox/clickhouse-sandbox.yaml` | Ephemeral ClickHouse `StatefulSet` + `Service` (`:8123` HTTP, `:9000` Native TCP) with `20Gi` PVC and `sandbox` user (`sandbox_ro` profile) |
| `deploy/k8s-sandbox/trajectdb-values-sandbox.yaml` | Helm overlay for `deploy/helm/trajectdb`: 3-replica Multi-Raft (`:7200`), 2 Coordinators, TLS 1.3 mTLS, ClickHouse Native TCP (`:9000`), KMS encryption, Compactor, and Prometheus `ServiceMonitor` (`15s`) |
| `deploy/k8s-sandbox/shadow-diff-cronjob.yaml` | `CronJob` running every 15 minutes (`*/15 * * * *`) executing `clickhouse_to_trajectdb.py --shadow-diff` and emitting Prometheus pass/mismatch metrics |
| `deploy/k8s-sandbox/sandbox-soak-job.yaml` | Kubernetes `Job` (`automountServiceAccountToken: false`, zero RBAC Roles) supporting `SOAK_MODE=embedded` (self-contained harness gates `A,C,D,E,F` by default, including in-pod process `SIGKILL` failover) and `SOAK_MODE=cluster` (sustained live coordinator HTTP/SQL load + `OPTIMIZE`/`CHECK` + RSS monitoring of each shard pod in `TDB_SHARD_HEALTH_URLS`; no Kubernetes pod deletion). Servers that export no RSS gauge fail cluster mode unless `SOAK_SKIP_RSS_CHECK="true"` |
| `deploy/k8s-sandbox/kustomization.yaml` | Kustomize assembly for `namespace.yaml`, `clickhouse-sandbox.yaml`, `shadow-diff-cronjob.yaml`, and `sandbox-soak-job.yaml` |

### Step-by-Step Deployment

<!-- illustrative -->
```bash
# 1. Offline dry-run validation (requires zero cluster access)
helm template trajectdb-sandbox deploy/helm/trajectdb \
  -n trajectdb-sandbox \
  -f deploy/k8s-sandbox/trajectdb-values-sandbox.yaml > /dev/null
kubectl kustomize deploy/k8s-sandbox > /dev/null

# 2. Verify you are on a staging or local `kind` kube-context (never production)
kubectl config current-context

# 3. Apply namespace, NetworkPolicy, ResourceQuota, ClickHouse sandbox, and Job definitions
kubectl apply -k deploy/k8s-sandbox

# 4. Mount migration and validation scripts as read-only ConfigMaps
kubectl -n trajectdb-sandbox create configmap trajectdb-migration-scripts \
  --from-file=clickhouse_to_trajectdb.py=deploy/migration/clickhouse_to_trajectdb.py \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n trajectdb-sandbox create configmap trajectdb-sandbox-harness \
  --from-file=run_full_sandbox_validation.py=deploy/sandbox/run_full_sandbox_validation.py \
  --dry-run=client -o yaml | kubectl apply -f -

# 5. Provision ephemeral sandbox-only credentials (never copy production secrets)
#    TLS, mesh and Raft Secrets and IAM bindings: follow the Helm Secret inventory below.
SANDBOX_ADMIN_KEY="tdb_sandbox_$(openssl rand -hex 16)"
SANDBOX_KMS_KEY="$(openssl rand -hex 32)"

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
  --from-literal=ro-password="test" \
  --from-literal=loader-password="$(openssl rand -hex 16)" \
  --dry-run=client -o yaml | kubectl apply -f -

# 6. Deploy TrajectDB Multi-Raft cluster into `trajectdb-sandbox`
helm upgrade --install trajectdb-sandbox deploy/helm/trajectdb \
  -n trajectdb-sandbox \
  -f deploy/k8s-sandbox/trajectdb-values-sandbox.yaml

kubectl -n trajectdb-sandbox rollout status statefulset/clickhouse-sandbox --timeout=180s
kubectl -n trajectdb-sandbox rollout status statefulset/trajectdb-sandbox-shard --timeout=240s
kubectl -n trajectdb-sandbox rollout status deployment/trajectdb-sandbox-coordinator --timeout=180s
```

Before installation follow the [Helm Secret inventory](kubernetes.md#secret-inventory) with the sandbox release and namespace. Use the exact names in the sandbox overlay and any inherited defaults for coordinator and reader Secrets. Provide the sandbox `admin-api-key` entry for Jobs in addition to `api-keys`. Generate a new bare hex `kms-keys` value with `openssl rand -hex 32` for fresh sandbox storage. Set `objectStore.uri` in `deploy/k8s-sandbox/trajectdb-values-sandbox.yaml` to a sandbox bucket you own. Configure actual sandbox bucket access and separate ClickHouse credentials through your secret manager.

!!! warning "Local development only"
    For an isolated `kind` trial see [local Kubernetes](kubernetes.md#local-kubernetes). `values-local-dev.yaml` disables TLS and authentication and sets the dev-only `allowInsecureBind: true`, so the chart itself passes `--allow-insecure-bind` to the shard and coordinator pods; never publish ports. Disabling TLS on the staging overlay alone will not produce this setup: the chart renders `--allow-insecure-bind` only when `tls.enabled=false` and `allowInsecureBind=true`.

---

## 4. Resumable Backfill & Paired `--shadow-diff` Parity Checks

`deploy/migration/clickhouse_to_trajectdb.py` (stdlib-only Python 3) performs checkpointed, parallel, idempotent ClickHouse-to-TrajectDB backfill backed by a SQLite WAL journal, and runs paired ClickHouse-vs-TrajectDB SQL parity checks via `--shadow-diff`.

### Running Backfill & Shadow-Diff

<!-- illustrative -->
```bash
# 1. Resumable backfill from clickhouse-sandbox -> trajectdb-sandbox
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:18123 \
  --ch-database sandbox \
  --ch-user sandbox \
  --ch-password test \
  --tdb-url https://127.0.0.1:14318 \
  --tdb-api-key "${SANDBOX_ADMIN_KEY}" \
  --tables spans,scores,annotations \
  --batch-size 2000 \
  --workers 4 \
  --checkpoint-db /tmp/sandbox-backfill.sqlite \
  --resume

# 2. Paired shadow-diff parity verification (row counts, token/cost sums, point lookups of the 50 oldest spans)
python3 deploy/migration/clickhouse_to_trajectdb.py \
  --ch-url http://127.0.0.1:18123 \
  --ch-database sandbox \
  --ch-user sandbox \
  --ch-password test \
  --tdb-url https://127.0.0.1:14318 \
  --tdb-api-key "${SANDBOX_ADMIN_KEY}" \
  --tables spans,scores,annotations \
  --sample-size 50 \
  --float-tolerance 1e-4 \
  --max-bytes-per-query 500000000 \
  --max-execution-time 60 \
  --shadow-diff \
  --output-json /tmp/shadow-diff-report.json
```

### Key CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--tables LIST` | `spans,scores` | Comma-separated tables to migrate/verify (`spans`, `observations`, `tracer_observation_span`, `scores`, `eval_results`, `tracer_eval_logger`, `tracer_eval_logger_v2`, `model_hub_score`, `annotations`) |
| `--batch-size N` | `2000` | Rows per ClickHouse/TrajectDB batch (`1..=10000`) |
| `--workers N` | `4` | Parallel partition backfill workers |
| `--checkpoint-db PATH` | `./trajectdb_migration_checkpoint.sqlite` | SQLite WAL checkpoint file enabling safe resume after crashes |
| `--resume` | `false` | Skip partitions/batches already marked complete in `--checkpoint-db` |
| `--shadow-diff` | `false` | Execute paired parity suite (aggregates and sampled spans) and output structured JSON report. Exit `0` when those checks match or `2` for observed drift. |
| `--sample-size N` | `20` | Number of span point lookups compared field-by-field during `--shadow-diff`: the N oldest spans, checked by span ID, trace ID, model, status, input tokens, output tokens and cost. |
| `--float-tolerance F` | `1e-4` | Relative/absolute tolerance for floating-point cost comparisons. Scores are compared by row count only. |
| `--cutoff-ts T` | Unbounded | Filter ClickHouse source queries and the `--shadow-diff` TrajectDB queries (`spans.start_time`, `scores.created_at`) through UTC timestamp `T`, inclusive. |
| `--overlap-secs N` | `0` | Extend the upper bound by N seconds for backfill and for both sides of `--shadow-diff`. |
| `--cutoff-ts-col COLUMN` | Table default | Override the ClickHouse source timestamp column when the source table differs from defaults. Custom tables keep source column names, so their TrajectDB comparison uses the same column. TrajectDB `spans` and `scores` always use `start_time` and `created_at`. |
| `--max-bytes-per-query N` | Safe default | ClickHouse `SETTINGS max_bytes_to_read` guardrail protecting source ClickHouse |
| `--max-execution-time S` | Safe default | ClickHouse `SETTINGS max_execution_time` cap in seconds |

### Automated CronJob & Prometheus Metrics

Trigger an on-demand run or watch the scheduled 15-minute `CronJob` in `trajectdb-sandbox`:

<!-- illustrative -->
```bash
kubectl -n trajectdb-sandbox create job \
  --from=cronjob/trajectdb-sandbox-shadow-diff shadow-diff-manual-1
kubectl -n trajectdb-sandbox logs -f job/shadow-diff-manual-1
```

Each run emits five Prometheus gauges (written to `/tmp/shadow-diff.prom` and optionally pushed to `PROMETHEUS_PUSHGATEWAY_URL`):

- `trajectdb_sandbox_shadow_diff_pass{namespace="trajectdb-sandbox"}` (`1` = 0 mismatches, `0` = failure)
- `trajectdb_sandbox_shadow_diff_checks_total{namespace="trajectdb-sandbox"}`
- `trajectdb_sandbox_shadow_diff_passed_total{namespace="trajectdb-sandbox"}`
- `trajectdb_sandbox_shadow_diff_mismatches_total{namespace="trajectdb-sandbox"}`
- `trajectdb_sandbox_shadow_diff_last_run_timestamp_seconds{namespace="trajectdb-sandbox"}`

---

## 5. Phased Production Cutover & Rollback Runbook

Never perform a "big bang" cutover directly from ClickHouse to TrajectDB. Follow this five-phase zero-downtime rollout gated by objective SLO metrics, together with the detailed [cutover guide](production-cutover-runbook.md) before switching readers:

<!-- illustrative -->
```mermaid
flowchart LR
    P0["Phase 0: Sandbox\nAll 7 Gates (A-G) PASS +\n0 Shadow-Diff Mismatches"] --> P1["Phase 1: Dual-Write\nProd Apps Write ClickHouse +\nTrajectDB (Async/Shadow)"]
    P1 --> P2["Phase 2: Backfill & Parity\nclickhouse_to_trajectdb.py --resume\n+ 72h Continuous --shadow-diff"]
    P2 --> P3["Phase 3: Read Canary\n5% -> 25% -> 50% -> 100%\nDashboard & API Reads"]
    P3 --> P4["Phase 4: Primary Cutover\nTrajectDB = Primary Writer\nClickHouse = Warm Standby (7d)"]
    P3 -. "SLO regression" .-> RB["Confirm dual-write parity,\nthen route reads to ClickHouse"]
    P4 -. "Critical incident" .-> REC["Backfill missed writes and verify\nClickHouse parity before rollback"]
```

### Phase-by-Phase Execution Checklist

1. **Phase 0 — Sandbox Sign-Off:**
   - Run `run_full_sandbox_validation.py` against all production `.sql` migrations — all 7 gates (`A..G`) must pass with `0` errors.
   - Deploy `deploy/k8s-sandbox/` with an anonymized snapshot copy and observe 24 hours of green `trajectdb_sandbox_shadow_diff_pass == 1`.
2. **Phase 1 — Production Schema Apply & Dual-Write:**
   - Provision the production TrajectDB cluster (see [Production Deployment](production-deployment.md)) and apply all migrations via `trajectdb migrate up`.
   - Enable dual-write in your ingestion gateway/collector (writing to both ClickHouse and TrajectDB with `Idempotency-Key` headers). Monitor `trajectdb_ingests_total`, `trajectdb_wal_errors_total == 0`, and `trajectdb_s3_errors_total == 0`.
3. **Phase 2 — Historical Backfill & 72-Hour Continuous Shadow-Diff:**
   - Run `clickhouse_to_trajectdb.py --resume` across historical partitions (setting `--max-bytes-per-query` and `--max-execution-time` to keep production ClickHouse CPU unaffected).
   - Run `--shadow-diff` continuously for **72 hours**. Require **0 mismatches** across row counts, token/cost aggregates, and sampled point lookups.
4. **Phase 3 — Progressive Read Canary (`5% -> 25% -> 50% -> 100%`):**
   - Route `5%` of read traffic (ClickHouse Native TCP `:9000`, HTTP, and Grafana PGwire `:5432`) to TrajectDB.
   - Advance to `25%`, `50%`, and `100%` only when P99 query latency, error rate (`0%` 5xx), and RSS stay within SLO thresholds (see [Monitoring & Alerts](monitoring-and-alerts.md)).
5. **Phase 4 — Primary Write Cutover & Warm Standby:**
   - Promote TrajectDB to primary write target and disable ClickHouse writes once `100%` of reads have served cleanly for 48+ hours.
   - Keep ClickHouse read-only in warm standby for 7 days, take a verified BLAKE3 backup of TrajectDB, and then decommission ClickHouse.

### Rollback Triggers & Procedure

Immediately revert the read/write routing feature flag back to ClickHouse if **any** of the following triggers fire during Phases 1–3:

- `trajectdb_scrub_corrupted_objects > 0`
- `trajectdb_sandbox_shadow_diff_mismatches_total > 0`
- Sustained `5xx` error rate `> 0.5%` for 5 minutes or query P99 exceeding 2x ClickHouse baseline for 10 minutes
- `trajectdb_coordinator_ejected_endpoints > 0` or Multi-Raft quorum degradation

During Phases 1–3, confirm ClickHouse has received the latest writes before switching reads back. The target recovery time is under 30 seconds.

After Phase 4 disables dual-write, ClickHouse misses subsequent writes. Backfill the gap and verify parity before restoring ClickHouse routing. Keep the original cutover `--out-dir` so the CLI can detect `trajectdb-only` execution. Rollback then requires `--allow-post-trajectdb-only-rollback`. See the [cutover guide](production-cutover-runbook.md#phase-4-rollback-history) for the recovery procedure.

---

## Related Documentation

- [Schema Migrations](schema-migrations.md) — Applying and validating ClickHouse migration directories with `trajectdb migrate`
- [Monitoring & Alerts](monitoring-and-alerts.md) — Prometheus alerting rules for cutover SLOs and shadow-diff mismatches
- [ClickHouse Migration Guide](../MIGRATION_CLICKHOUSE.md) — Data type mapping and client driver cutover recipes
- [Deploy on Any Cloud](../DEPLOY_ANY_CLOUD.md) — Cloud infrastructure templates for AWS, GCP, and Azure
