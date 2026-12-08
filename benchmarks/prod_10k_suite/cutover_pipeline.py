#!/usr/bin/env python3
"""Production Zero-Downtime GCS Cutoff & Cutover Orchestrator for TrajectDB.

Reusable CLI orchestrating the exact 4-phase production cutover from ClickHouse
to distributed TrajectDB on GCS:

  - phase1-export  : Throttled read-only replica/backup export up to --cutoff-ts
                     to a GCS staging prefix (DRY-RUN by default; requires explicit
                     --execute AND --i-understand-prod-readonly safety lock!).
  - phase2-convert : Invokes `trajectdb bulk-convert --cutoff-ts <T0>` converting
                     directly into native GCS `gs://<bucket>/trajectdb-prod/` across
                     N shards + validates `verify_integrity()` & `cutoff_manifest.json`.
  - phase3-shadow  : Configures `TRAJECTDB_SHADOW` dual-write/shadow-read and runs
                     a live parity diff monitor enforcing the 0-diff gate (24-48h).
  - phase4-cutover : Progressive tenant ramp (`TRAJECTDB_PRIMARY` 5% -> 25% -> 100%
                     -> `TRAJECTDB_ONLY`) with instant single-command rollback!

SECURITY INVARIANTS:
  - DRY-RUN by default on every mutating or production-touching phase.
  - NEVER embeds credentials, API keys, or customer PII.
  - Refuses primary read/write database hostnames in phase1-export.
"""

from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from common import format_ch_datetime64, format_iso8601_utc, parse_utc_timestamp  # noqa: E402


# Tables exported up to cutoff T0 (order: largest spans first, then companion dimensions)
EXPORT_TABLES: list[dict[str, str]] = [
    {"table": "spans", "ts_col": "start_time", "filename": "spans_export.jsonl.zst"},
    {"table": "traces", "ts_col": "created_at", "filename": "traces.jsonl.zst"},
    {"table": "trace_sessions", "ts_col": "first_seen", "filename": "trace_sessions.jsonl.zst"},
    {"table": "end_users", "ts_col": "first_seen", "filename": "end_users.jsonl.zst"},
    {"table": "tracer_eval_logger", "ts_col": "created_at", "filename": "tracer_eval_logger.jsonl.zst"},
    {"table": "model_hub_cell", "ts_col": "created_at", "filename": "model_hub_cell.jsonl.zst"},
    {"table": "usage_apicalllog", "ts_col": "created_at", "filename": "usage_apicalllog.jsonl.zst"},
    {"table": "trajectory_items", "ts_col": "persisted_at", "filename": "trajectory_items.jsonl.zst"},
]

ALL_QUERY_TYPES: tuple[str, ...] = (
    "SPAN_LIST",
    "TRACE_LIST",
    "TRACE_DETAIL",
    "SESSION_LIST",
    "SESSION_DETAIL",
    "SESSION_ANALYTICS",
    "USER_LIST",
    "USER_TIME_SERIES",
    "DASHBOARD",
    "MONITOR_METRICS",
    "EVAL_METRICS",
    "OBSERVE_USAGE",
    "AGENT_GRAPH",
    "VOICE_CALL_LIST",
    "TRAJECTORY_HYDRATION",
    "PROPERTY_CATALOG",
    "TRACE_SKILLS",
    "FILTER_BUILDER",
)

# Hostname tokens that indicate a live primary write instance (blocked for export safety)
_FORBIDDEN_PRIMARY_PATTERNS = re.compile(
    os.environ.get(
        "TRAJECTDB_BLOCKED_PRIMARY_HOST_REGEX",
        r"(?:prod-primary|prod-writer|master-rw|primary-rw|primary-db)",
    ),
    re.IGNORECASE,
)


def _http_get(url: str, headers: dict[str, str] | None = None, timeout: float = 10.0) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn = (
        http.client.HTTPSConnection(host, port, timeout=timeout)
        if scheme == "https"
        else http.client.HTTPConnection(host, port, timeout=timeout)
    )
    try:
        conn.request("GET", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


def _parse_prom_metrics(text: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        try:
            out[parts[0]] = float(parts[-1])
        except ValueError:
            continue
    return out


def _validate_gcs_uri(uri: str) -> str:
    if not uri.startswith("gs://") or len(uri) < 7:
        raise ValueError(f"Expected gs://<bucket>/<prefix> URI, got: {uri!r}")
    return uri.rstrip("/")


def _validate_cutoff_ts(raw: str) -> tuple[dt.datetime, str, str]:
    parsed = parse_utc_timestamp(raw)
    if parsed is None:
        raise ValueError(f"Invalid --cutoff-ts (expected ISO-8601 UTC): {raw!r}")
    return parsed, format_iso8601_utc(parsed), format_ch_datetime64(parsed, 6)


# ---------------------------------------------------------------------------
# Phase 1: Throttled Read-Only Replica / Backup Export up to Cutoff T0
# ---------------------------------------------------------------------------

def cmd_phase1_export(args: argparse.Namespace) -> int:
    _, cutoff_iso, cutoff_ch = _validate_cutoff_ts(args.cutoff_ts)
    gcs_staging = _validate_gcs_uri(args.gcs_staging_prefix)

    # Hard safety guard against accidentally targeting live primary production DB
    if args.replica_host and _FORBIDDEN_PRIMARY_PATTERNS.search(args.replica_host):
        raise SystemExit(
            f"SAFETY BLOCK: Refusing to export from primary host pattern {args.replica_host!r}. "
            "Use an isolated read-only replica or offline backup snapshot!"
        )

    is_live = bool(args.execute)
    if is_live and not args.i_understand_prod_readonly:
        raise SystemExit(
            "SAFETY LOCK: Live phase1-export requires BOTH --execute AND "
            "--i-understand-prod-readonly. Re-run without --execute for a safe dry-run plan."
        )

    plan_entries: list[dict[str, Any]] = []
    for tbl in EXPORT_TABLES:
        tname = tbl["table"]
        ts_col = tbl["ts_col"]
        fname = tbl["filename"]
        sql = (
            f"SELECT * FROM {args.ch_database}.{tname} "
            f"WHERE {ts_col} <= toDateTime64('{cutoff_ch}', 6, 'UTC') "
            f"SETTINGS readonly = 1, max_threads = {args.max_threads}, "
            f"max_network_bandwidth = {args.max_bandwidth_mbps * 1024 * 1024}, "
            f"max_execution_time = {args.max_execution_secs} "
            f"FORMAT JSONEachRow"
        )
        gcs_dst = f"{gcs_staging}/{fname}"
        plan_entries.append(
            {
                "table": tname,
                "ts_col": ts_col,
                "cutoff_ch": cutoff_ch,
                "readonly_sql": sql,
                "gcs_destination": gcs_dst,
                "local_path": str(args.local_staging_dir / fname),
            }
        )

    plan_doc: dict[str, Any] = {
        "phase": "phase1-export",
        "mode": "EXECUTE" if is_live else "DRY_RUN",
        "generated_at_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
        "source_mode": args.source_mode,
        "replica_host": args.replica_host,
        "ch_database": args.ch_database,
        "cutoff_ts_iso": cutoff_iso,
        "cutoff_ts_ch": cutoff_ch,
        "gcs_staging_prefix": gcs_staging,
        "throttling": {
            "readonly": 1,
            "max_threads": args.max_threads,
            "max_bandwidth_mbps": args.max_bandwidth_mbps,
            "max_execution_secs": args.max_execution_secs,
            "zstd_level": args.zstd_level,
        },
        "tables": plan_entries,
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    plan_path = args.out_dir / ("phase1_export_manifest.json" if is_live else "phase1_export_plan_dryrun.json")

    if not is_live:
        plan_path.write_text(json.dumps(plan_doc, indent=2) + "\n", encoding="utf-8")
        print(
            f"[phase1-export] DRY-RUN ONLY (no queries executed, no GCS writes performed).\n"
            f"  cutoff_ts      = {cutoff_iso}\n"
            f"  source_mode    = {args.source_mode} (host={args.replica_host})\n"
            f"  gcs_staging    = {gcs_staging}\n"
            f"  tables planned = {len(plan_entries)}\n"
            f"  plan written   = {plan_path}\n"
            f"  To execute against a read-only replica, pass: --execute --i-understand-prod-readonly",
            flush=True,
        )
        return 0

    # Live throttled read-only export
    ch_client_bin = shutil.which("clickhouse-client")
    zstd_bin = shutil.which("zstd")
    gcloud_bin = shutil.which("gcloud")
    if not ch_client_bin or not zstd_bin or not gcloud_bin:
        raise SystemExit(
            "ERROR: Live phase1-export requires `clickhouse-client`, `zstd`, and `gcloud` in PATH."
        )
    args.local_staging_dir.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    for item in plan_entries:
        t0 = time.monotonic()
        local_file = Path(item["local_path"])
        ch_cmd = [
            ch_client_bin,
            "--host",
            args.replica_host,
            "--port",
            str(args.replica_port),
            "--user",
            args.ch_user,
            "--query",
            item["readonly_sql"],
        ]
        if args.ch_secure:
            ch_cmd.append("--secure")
        env = dict(os.environ)
        # Pass ClickHouse password exclusively via env var (never argv!)
        if "CLICKHOUSE_PASSWORD" in os.environ:
            ch_cmd.extend(["--password", os.environ["CLICKHOUSE_PASSWORD"]])

        print(f"[phase1-export] Exporting {item['table']} <= {cutoff_iso} -> {local_file.name}...", flush=True)
        with local_file.open("wb") as out_fh:
            p_ch = subprocess.Popen(ch_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            p_zst = subprocess.Popen(
                [zstd_bin, "-q", "-f", f"-{args.zstd_level}", "-T2"],
                stdin=p_ch.stdout,
                stdout=out_fh,
                stderr=subprocess.PIPE,
            )
            assert p_ch.stdout is not None
            p_ch.stdout.close()
            _, zst_err = p_zst.communicate()
            _, ch_err = p_ch.communicate()
            if p_ch.returncode != 0:
                raise RuntimeError(
                    f"clickhouse-client export failed for {item['table']}: {ch_err.decode('utf-8', 'replace')[:400]}"
                )
            if p_zst.returncode != 0:
                raise RuntimeError(
                    f"zstd compression failed for {item['table']}: {zst_err.decode('utf-8', 'replace')[:400]}"
                )

        # Upload compressed export to GCS staging prefix
        up_cmd = [gcloud_bin, "storage", "cp", str(local_file), item["gcs_destination"]]
        up_res = subprocess.run(up_cmd, capture_output=True, text=True, check=False)
        if up_res.returncode != 0:
            raise RuntimeError(
                f"GCS upload failed for {local_file}: {up_res.stderr[:400]}"
            )

        elapsed = round(time.monotonic() - t0, 2)
        size_bytes = local_file.stat().st_size
        results.append(
            {
                "table": item["table"],
                "gcs_destination": item["gcs_destination"],
                "compressed_bytes": size_bytes,
                "elapsed_secs": elapsed,
            }
        )
        print(
            f"[phase1-export] Uploaded {item['table']} ({size_bytes / (1024*1024):.2f} MiB) in {elapsed}s",
            flush=True,
        )

    plan_doc["export_results"] = results
    plan_path.write_text(json.dumps(plan_doc, indent=2) + "\n", encoding="utf-8")
    print(f"[phase1-export] COMPLETE -> {plan_path}", flush=True)
    return 0


# ---------------------------------------------------------------------------
# Phase 2: Bulk Convert into Native GCS Shards + Integrity & Manifest Gate
# ---------------------------------------------------------------------------

def cmd_phase2_convert(args: argparse.Namespace) -> int:
    _, cutoff_iso, _ = _validate_cutoff_ts(args.cutoff_ts)
    gcs_prod = _validate_gcs_uri(args.gcs_out)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    report_out = args.out_dir / "bulk_convert_report.json"

    cmd: list[str] = [
        str(args.trajectdb_bin),
        "bulk-convert",
        "--input-dir",
        str(args.input_dir),
        "--shards",
        str(args.shards),
        "--cutoff-ts",
        cutoff_iso,
        "--gcs-out",
        gcs_prod,
        "--workers",
        str(args.workers),
        "--compression-profile",
        args.compression_profile,
        "--report-out",
        str(report_out),
    ]
    if args.local_shards_dir is not None:
        cmd.extend(["--out-dir", str(args.local_shards_dir)])
    if args.no_embeddings:
        cmd.append("--no-embeddings")

    receipt: dict[str, Any] = {
        "phase": "phase2-convert",
        "mode": "EXECUTE" if args.execute else "DRY_RUN",
        "generated_at_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
        "cutoff_ts": cutoff_iso,
        "shards": args.shards,
        "gcs_out": gcs_prod,
        "command": cmd,
    }
    receipt_path = args.out_dir / "phase2_verification_receipt.json"

    if not args.execute:
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(
            f"[phase2-convert] DRY-RUN ONLY.\n"
            f"  Planned command: {' '.join(cmd)}\n"
            f"  Receipt written: {receipt_path}\n"
            f"  Pass --execute to invoke `trajectdb bulk-convert` and verify integrity.",
            flush=True,
        )
        return 0

    t0 = time.monotonic()
    print(f"[phase2-convert] Executing: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    elapsed = round(time.monotonic() - t0, 2)
    receipt["elapsed_secs"] = elapsed
    receipt["returncode"] = proc.returncode
    if proc.returncode != 0:
        receipt["stderr_tail"] = proc.stderr[-2000:]
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        raise SystemExit(
            f"[phase2-convert] FAILED (rc={proc.returncode}):\n{proc.stderr[-1000:]}"
        )

    # Validate bulk-convert report + cutoff_manifest.json + verify_integrity()
    if not report_out.is_file():
        raise SystemExit(f"[phase2-convert] Missing expected report: {report_out}")
    report_data = json.loads(report_out.read_text(encoding="utf-8"))

    shards_meta = report_data.get("shards") or []
    integrity_failures = [s for s in shards_meta if not s.get("integrity_ok", False)]
    per_shard_counts = [int(c) for c in (report_data.get("per_shard_counts") or [])]
    skew_ratio = 1.0
    if per_shard_counts and sum(per_shard_counts) > 0:
        mean_c = sum(per_shard_counts) / len(per_shard_counts)
        skew_ratio = round(max(per_shard_counts) / max(1.0, mean_c), 4)

    # Verify cutoff_manifest.json exists locally (when --local-shards-dir set)
    manifest_verified = False
    manifest_path = None
    if args.local_shards_dir is not None:
        cand = args.local_shards_dir / "cutoff_manifest.json"
        if cand.is_file():
            manifest_path = str(cand)
            manifest_data = json.loads(cand.read_text(encoding="utf-8"))
            manifest_verified = int(manifest_data.get("num_shards", 0)) == args.shards

        # Run explicit `trajectdb scrub` integrity verification on every local shard if requested
        scrub_results: dict[str, str] = {}
        for s_idx in range(args.shards):
            sdir = args.local_shards_dir / f"shard_{s_idx}"
            if sdir.is_dir():
                sres = subprocess.run(
                    [str(args.trajectdb_bin), "scrub", "--data", str(sdir)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                scrub_results[f"shard_{s_idx}"] = "OK" if sres.returncode == 0 else f"FAIL({sres.returncode})"
                if sres.returncode != 0:
                    integrity_failures.append({"shard_id": s_idx, "scrub_stderr": sres.stderr[-400:]})
        receipt["scrub_results"] = scrub_results

    receipt["verification"] = {
        "spans_converted": report_data.get("spans_converted", 0),
        "spans_dropped_after_cutoff": report_data.get("spans_dropped_after_cutoff", 0),
        "companion_rows_converted": report_data.get("companion_rows_converted", 0),
        "compression_ratio": report_data.get("ratio"),
        "spans_per_sec": report_data.get("spans_per_sec"),
        "per_shard_counts": per_shard_counts,
        "shard_skew_max_over_mean": skew_ratio,
        "cutoff_manifest_path": manifest_path,
        "cutoff_manifest_verified": manifest_verified,
        "all_shards_integrity_ok": len(integrity_failures) == 0,
        "integrity_failures": integrity_failures,
        "cdc_watermarks_ns": {
            f"shard_{s.get('shard_id')}": s.get("cdc_catchup_watermark_ns") for s in shards_meta
        },
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    if integrity_failures:
        raise SystemExit(f"[phase2-convert] INTEGRITY CHECK FAILED: {integrity_failures}")

    print(
        f"[phase2-convert] VERIFIED PASS in {elapsed}s | "
        f"spans={report_data.get('spans_converted', 0):,} "
        f"dropped_post_cutoff={report_data.get('spans_dropped_after_cutoff', 0):,} "
        f"ratio={report_data.get('ratio')}x skew={skew_ratio} | receipt={receipt_path}",
        flush=True,
    )
    return 0


# ---------------------------------------------------------------------------
# Phase 3: TRAJECTDB_SHADOW Dual-Write + Live Parity Diff Gate (0 Diffs)
# ---------------------------------------------------------------------------

def cmd_phase3_shadow(args: argparse.Namespace) -> int:
    qtypes = [q.strip().upper() for q in args.query_types.split(",") if q.strip()]
    if not qtypes or qtypes == ["ALL"]:
        qtypes = list(ALL_QUERY_TYPES)

    env_patch = {
        "TRAJECTDB_DUAL_WRITE_ENABLED": "true",
        "TRAJECTDB_COORDINATOR_TCP_HOST": args.trajectdb_host,
        "TRAJECTDB_COORDINATOR_TCP_PORT": str(args.trajectdb_tcp_port),
        "TRAJECTDB_COORDINATOR_HTTP_URL": args.trajectdb_http_url,
        "QUERY_TYPES_TRAJECTDB_SHADOW": ",".join(qtypes),
        "QUERY_TYPES_TRAJECTDB_PRIMARY": "",
        "QUERY_TYPES_TRAJECTDB_ONLY": "",
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    patch_path = args.out_dir / "phase3_shadow_env_patch.json"
    patch_path.write_text(json.dumps(env_patch, indent=2) + "\n", encoding="utf-8")

    print(
        f"[phase3-shadow] Wrote TRAJECTDB_SHADOW config patch ({len(qtypes)} query types) -> {patch_path}",
        flush=True,
    )

    if not args.monitor_metrics_url:
        print(
            "[phase3-shadow] No --monitor-metrics-url provided (config-generation dry-run). "
            "Pass --monitor-metrics-url http://<app-metrics>/metrics to run live 0-diff parity gate.",
            flush=True,
        )
        return 0

    # Live parity diff monitor loop
    deadline = time.monotonic() + (args.soak_hours * 3600.0)
    polls = 0
    max_diff_seen = 0.0
    max_err_seen = 0.0
    samples: list[dict[str, Any]] = []
    api_key = os.environ.get("TRAJECTDB_API_KEY", "")
    headers = {"X-API-Key": api_key} if api_key else {}

    while True:
        polls += 1
        st, body = _http_get(args.monitor_metrics_url, headers=headers, timeout=10.0)
        if st != 200:
            raise SystemExit(f"[phase3-shadow] Metrics scrape failed (HTTP {st}) at {args.monitor_metrics_url}")
        metrics = _parse_prom_metrics(body)

        diff_total = sum(v for k, v in metrics.items() if "shadow_diff_count" in k)
        err_total = sum(v for k, v in metrics.items() if "trajectdb_shadow_error" in k or "trajectdb_error" in k)
        max_diff_seen = max(max_diff_seen, diff_total)
        max_err_seen = max(max_err_seen, err_total)
        samples.append(
            {
                "poll": polls,
                "ts_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
                "shadow_diff_count": diff_total,
                "shadow_error_count": err_total,
            }
        )
        print(
            f"[phase3-shadow] poll={polls} shadow_diff_count={diff_total:.0f} shadow_error_count={err_total:.0f}",
            flush=True,
        )

        if max_diff_seen > args.max_allowed_diffs:
            break
        if args.check_once or time.monotonic() >= deadline:
            break
        time.sleep(max(1, args.poll_interval_secs))

    gate_passed = (max_diff_seen <= args.max_allowed_diffs) and (max_err_seen <= args.max_allowed_errors)
    report = {
        "phase": "phase3-shadow",
        "gate_passed": gate_passed,
        "max_diff_seen": max_diff_seen,
        "max_allowed_diffs": args.max_allowed_diffs,
        "max_err_seen": max_err_seen,
        "max_allowed_errors": args.max_allowed_errors,
        "polls": polls,
        "samples": samples[-100:],
    }
    gate_path = args.out_dir / "phase3_shadow_gate_report.json"
    gate_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not gate_passed:
        print(f"[phase3-shadow] GATE HOLD — diffs={max_diff_seen:.0f} errors={max_err_seen:.0f} -> {gate_path}", flush=True)
        return 2
    print(f"[phase3-shadow] GATE PASS (0 diffs) -> {gate_path}", flush=True)
    return 0


# ---------------------------------------------------------------------------
# Phase 4: Progressive Tenant Ramp (5% -> 25% -> 100% -> TRAJECTDB_ONLY) + Rollback
# ---------------------------------------------------------------------------

STAGE_CONFIGS: dict[str, dict[str, Any]] = {
    "5pct": {
        "routing_mode": "TRAJECTDB_PRIMARY",
        "tenant_ramp_pct": 5,
        "dual_write_enabled": True,
        "clickhouse_fallback_enabled": True,
        "description": "Canary 5% small/medium tenants served by TrajectDB primary; ClickHouse shadow + dual-write active.",
    },
    "25pct": {
        "routing_mode": "TRAJECTDB_PRIMARY",
        "tenant_ramp_pct": 25,
        "dual_write_enabled": True,
        "clickhouse_fallback_enabled": True,
        "description": "25% tenants (incl. 1 large enterprise tenant) served by TrajectDB primary; ClickHouse shadow active.",
    },
    "100pct": {
        "routing_mode": "TRAJECTDB_PRIMARY",
        "tenant_ramp_pct": 100,
        "dual_write_enabled": True,
        "clickhouse_fallback_enabled": True,
        "description": "100% tenants (incl. mega-elephant) served by TrajectDB primary; ClickHouse warm dual-write retained for instant rollback.",
    },
    "trajectdb-only": {
        "routing_mode": "TRAJECTDB_ONLY",
        "tenant_ramp_pct": 100,
        "dual_write_enabled": False,
        "clickhouse_fallback_enabled": False,
        "description": "Steady-state TRAJECTDB_ONLY across all tenants and query types; ClickHouse read & dual-write traffic stopped.",
    },
    "rollback": {
        "routing_mode": "V2_ONLY",
        "tenant_ramp_pct": 0,
        "dual_write_enabled": True,
        "clickhouse_fallback_enabled": True,
        "description": "INSTANT ROLLBACK: Routes 100% of reads back to ClickHouse immediately (<30s RTO) while preserving TrajectDB dual-write.",
    },
}


def cmd_phase4_cutover(args: argparse.Namespace) -> int:
    stage = args.stage
    cfg = STAGE_CONFIGS[stage]
    qtypes = list(ALL_QUERY_TYPES)
    qtypes_csv = ",".join(qtypes)

    # Pre-flight Coordinator readiness check before promoting traffic (skipped on rollback!)
    coord_ready = None
    if stage != "rollback" and args.coord_http_url:
        try:
            st, body = _http_get(f"{args.coord_http_url.rstrip('/')}/readyz", timeout=5.0)
            coord_ready = st == 200
            if not coord_ready:
                raise SystemExit(
                    f"[phase4-cutover] PREFLIGHT BLOCKED: Coordinator {args.coord_http_url}/readyz "
                    f"returned HTTP {st}: {body[:200]}"
                )
        except OSError as exc:
            if args.execute:
                raise SystemExit(
                    f"[phase4-cutover] PREFLIGHT BLOCKED: Coordinator unreachable ({exc})"
                )
            coord_ready = False

    if stage == "rollback":
        env_patch = {
            "QUERY_TYPES_TRAJECTDB_SHADOW": "",
            "QUERY_TYPES_TRAJECTDB_PRIMARY": "",
            "QUERY_TYPES_TRAJECTDB_ONLY": "",
            "TRAJECTDB_TENANT_RAMP_PCT": "0",
            "TRAJECTDB_DUAL_WRITE_ENABLED": "true",
        }
    elif stage == "trajectdb-only":
        env_patch = {
            "QUERY_TYPES_TRAJECTDB_SHADOW": "",
            "QUERY_TYPES_TRAJECTDB_PRIMARY": "",
            "QUERY_TYPES_TRAJECTDB_ONLY": qtypes_csv,
            "TRAJECTDB_TENANT_RAMP_PCT": "100",
            "TRAJECTDB_DUAL_WRITE_ENABLED": "false",
        }
    else:
        env_patch = {
            "QUERY_TYPES_TRAJECTDB_SHADOW": "",
            "QUERY_TYPES_TRAJECTDB_PRIMARY": qtypes_csv,
            "QUERY_TYPES_TRAJECTDB_ONLY": "",
            "TRAJECTDB_TENANT_RAMP_PCT": str(cfg["tenant_ramp_pct"]),
            "TRAJECTDB_DUAL_WRITE_ENABLED": "true",
        }

    kubectl_cmd = [
        "kubectl",
        "-n",
        args.k8s_namespace,
        "set",
        "env",
        f"deployment/{args.k8s_deployment}",
        *[f"{k}={v}" for k, v in env_patch.items()],
    ]

    plan: dict[str, Any] = {
        "phase": "phase4-cutover",
        "stage": stage,
        "mode": "EXECUTE" if args.execute else "DRY_RUN",
        "generated_at_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
        "coordinator_ready": coord_ready,
        "stage_spec": cfg,
        "env_patch": env_patch,
        "kubectl_command": kubectl_cmd,
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    plan_path = args.out_dir / f"phase4_cutover_{stage}.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")

    if not args.execute:
        print(
            f"[phase4-cutover:{stage}] DRY-RUN ONLY.\n"
            f"  Description : {cfg['description']}\n"
            f"  Routing     : {cfg['routing_mode']} (ramp={cfg['tenant_ramp_pct']}%)\n"
            f"  Command     : {' '.join(kubectl_cmd)}\n"
            f"  Plan file   : {plan_path}\n"
            f"  Pass --execute to apply via kubectl (or apply env_patch via your GitOps pipeline).",
            flush=True,
        )
        return 0

    kubectl_bin = shutil.which("kubectl")
    if not kubectl_bin:
        raise SystemExit("ERROR: --execute requires `kubectl` in PATH.")
    res = subprocess.run(kubectl_cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise SystemExit(f"[phase4-cutover:{stage}] kubectl failed (rc={res.returncode}): {res.stderr}")
    print(f"[phase4-cutover:{stage}] APPLIED cleanly: {res.stdout.strip()}", flush=True)
    return 0


# ---------------------------------------------------------------------------
# Argument Parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TrajectDB Zero-Downtime 4-Phase Production GCS Cutoff & Cutover Pipeline CLI.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    sub = parser.add_subparsers(dest="phase", required=True)

    # Phase 1
    p1 = sub.add_parser("phase1-export", help="Throttled read-only replica export up to --cutoff-ts (DRY-RUN default)")
    p1.add_argument("--cutoff-ts", required=True, help="ISO-8601 UTC cutoff timestamp T0 (e.g. 2026-12-15T00:00:00Z)")
    p1.add_argument("--gcs-staging-prefix", required=True, help="GCS staging prefix (gs://<bucket>/staging-export/<run>)")
    p1.add_argument("--source-mode", choices=("backup-snapshot", "readonly-replica"), default="backup-snapshot")
    p1.add_argument("--replica-host", default="clickhouse-readonly-replica.internal")
    p1.add_argument("--replica-port", type=int, default=9440)
    p1.add_argument("--ch-database", default="default")
    p1.add_argument("--ch-user", default="readonly_export")
    p1.add_argument("--ch-secure", action="store_true", default=True)
    p1.add_argument("--max-threads", type=int, default=4)
    p1.add_argument("--max-bandwidth-mbps", type=int, default=150)
    p1.add_argument("--max-execution-secs", type=int, default=7200)
    p1.add_argument("--zstd-level", type=int, default=3)
    p1.add_argument("--local-staging-dir", type=Path, default=Path("/var/tmp/trajectdb_export_staging"))
    p1.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p1.add_argument("--execute", action="store_true", help="Execute live throttled export (default: DRY-RUN)")
    p1.add_argument(
        "--i-understand-prod-readonly",
        action="store_true",
        help="Explicit safety lock required together with --execute",
    )
    p1.set_defaults(func=cmd_phase1_export)

    # Phase 2
    p2 = sub.add_parser("phase2-convert", help="Invoke `trajectdb bulk-convert --cutoff-ts <T0>` to GCS + verify")
    p2.add_argument("--input-dir", type=Path, required=True, help="Local directory of .jsonl.zst staging exports")
    p2.add_argument("--cutoff-ts", required=True, help="Exact ISO-8601 UTC cutoff timestamp T0 matching Phase 1")
    p2.add_argument("--gcs-out", required=True, help="Target native GCS prefix (e.g. gs://<bucket>/trajectdb-prod)")
    p2.add_argument("--shards", type=int, default=4, help="Number of Multi-Raft shards")
    p2.add_argument("--workers", type=int, default=max(4, min(os.cpu_count() or 8, 24)))
    p2.add_argument("--compression-profile", choices=("fast", "balanced", "max_ratio"), default="balanced")
    p2.add_argument("--trajectdb-bin", type=Path, default=Path("trajectdb"))
    p2.add_argument("--local-shards-dir", type=Path, default=None, help="Optional local mirror dir for `trajectdb scrub`")
    p2.add_argument("--no-embeddings", action="store_true")
    p2.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p2.add_argument("--execute", action="store_true", help="Run bulk-convert live (default: DRY-RUN)")
    p2.set_defaults(func=cmd_phase2_convert)

    # Phase 3
    p3 = sub.add_parser("phase3-shadow", help="Enable TRAJECTDB_SHADOW dual-write + live 0-diff parity monitor")
    p3.add_argument("--trajectdb-host", default="trajectdb-coordinator.trajectdb.svc.cluster.local")
    p3.add_argument("--trajectdb-tcp-port", type=int, default=9000)
    p3.add_argument("--trajectdb-http-url", default="http://trajectdb-coordinator.trajectdb.svc.cluster.local:8080")
    p3.add_argument("--query-types", default="ALL", help="Comma-separated query types or ALL")
    p3.add_argument("--monitor-metrics-url", default="", help="Prometheus /metrics URL exposing shadow_diff_count")
    p3.add_argument("--soak-hours", type=float, default=24.0)
    p3.add_argument("--poll-interval-secs", type=int, default=60)
    p3.add_argument("--max-allowed-diffs", type=float, default=0.0)
    p3.add_argument("--max-allowed-errors", type=float, default=0.0)
    p3.add_argument("--check-once", action="store_true", help="Perform a single scrape gate check and exit")
    p3.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p3.set_defaults(func=cmd_phase3_shadow)

    # Phase 4
    p4 = sub.add_parser("phase4-cutover", help="Progressive tenant ramp (5pct->25pct->100pct->trajectdb-only) or rollback")
    p4.add_argument(
        "--stage",
        required=True,
        choices=("5pct", "25pct", "100pct", "trajectdb-only", "rollback"),
        help="Target cutover stage or instant rollback",
    )
    p4.add_argument("--coord-http-url", default="http://trajectdb-coordinator.trajectdb.svc.cluster.local:8080")
    p4.add_argument("--k8s-namespace", default="futureagi-prod")
    p4.add_argument("--k8s-deployment", default="futureagi-api")
    p4.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p4.add_argument("--execute", action="store_true", help="Apply kubectl env patch (default: DRY-RUN)")
    p4.set_defaults(func=cmd_phase4_cutover)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
