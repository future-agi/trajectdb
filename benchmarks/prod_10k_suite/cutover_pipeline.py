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
                     -> `TRAJECTDB_ONLY`) with a guarded return to ClickHouse.

SECURITY INVARIANTS:
  - DRY-RUN by default on every mutating or production-touching phase.
  - NEVER embeds credentials, API keys, or customer PII.
  - Refuses primary read/write database hostnames in phase1-export.
"""

from __future__ import annotations

import argparse
import atexit
import datetime as dt
import http.client
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from common import format_ch_datetime64, format_iso8601_utc, parse_utc_timestamp  # noqa: E402


# Tables exported up to cutoff T0 (order: largest spans first, then all application companion tables)
EXPORT_TABLES: list[dict[str, str]] = [
    {"table": "spans", "ts_col": "start_time", "filename": "spans_export.jsonl.zst"},
    {"table": "traces", "ts_col": "created_at", "filename": "traces.jsonl.zst"},
    {"table": "trace_sessions", "ts_col": "first_seen", "filename": "trace_sessions.jsonl.zst"},
    {"table": "end_users", "ts_col": "first_seen", "filename": "end_users.jsonl.zst"},
    {"table": "tracer_eval_logger", "ts_col": "created_at", "filename": "tracer_eval_logger.jsonl.zst"},
    {"table": "tracer_eval_logger_v2", "ts_col": "created_at", "filename": "tracer_eval_logger_v2.jsonl.zst"},
    {"table": "model_hub_score", "ts_col": "created_at", "filename": "model_hub_score.jsonl.zst"},
    {"table": "model_hub_cell", "ts_col": "created_at", "filename": "model_hub_cell.jsonl.zst"},
    {"table": "end_user_id_remap", "ts_col": "updated_at", "filename": "end_user_id_remap.jsonl.zst"},
    {"table": "trace_session_id_remap", "ts_col": "updated_at", "filename": "trace_session_id_remap.jsonl.zst"},
    {"table": "derived_metric_spans", "ts_col": "updated_at", "filename": "derived_metric_spans.jsonl.zst"},
    {"table": "derived_metric_traces", "ts_col": "updated_at", "filename": "derived_metric_traces.jsonl.zst"},
    {"table": "derived_metric_sessions", "ts_col": "updated_at", "filename": "derived_metric_sessions.jsonl.zst"},
    {"table": "property_catalog", "ts_col": "updated_at", "filename": "property_catalog.jsonl.zst"},
    {"table": "property_values", "ts_col": "updated_at", "filename": "property_values.jsonl.zst"},
    {"table": "list_current_spans", "ts_col": "updated_at", "filename": "list_current_spans.jsonl.zst"},
    {"table": "list_current_traces", "ts_col": "updated_at", "filename": "list_current_traces.jsonl.zst"},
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


_CH_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def validate_ch_identifier(name: str, label: str = "ClickHouse identifier") -> str:
    if not isinstance(name, str) or not _CH_IDENT_RE.match(name):
        raise ValueError(f"Invalid {label}: {name!r} (must match ^[A-Za-z_][A-Za-z0-9_]*$)")
    return name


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
# Secure ClickHouse Client Config & Resumable Phase-1 Checkpoint Journal
# ---------------------------------------------------------------------------

def create_clickhouse_password_config_file(password: str, directory: Path | None = None) -> Path:
    """Create a mode-0600 temporary ClickHouse XML config file holding `<password>`.

    Guarantees ClickHouse credentials NEVER appear on process argv (`ps aux` / `/proc/pid/cmdline`).
    Caller MUST unlink the returned path in a `finally:` block!
    """
    base_dir = str(directory) if directory is not None else tempfile.gettempdir()
    fd, raw_path = tempfile.mkstemp(prefix="tdb_ch_auth_", suffix=".xml", dir=base_dir)
    path = Path(raw_path)
    try:
        os.chmod(path, 0o600)
        escaped = xml_escape(password)
        payload = f"<config><password>{escaped}</password></config>\n".encode("utf-8")
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def build_clickhouse_client_cmd(
    ch_client_bin: str,
    replica_host: str,
    replica_port: int,
    ch_user: str,
    readonly_sql: str,
    ch_secure: bool = True,
    password_config_file: Path | None = None,
) -> list[str]:
    """Build `clickhouse-client` argv WITHOUT ever passing `--password` on process argv!"""
    cmd = [
        ch_client_bin,
        "--host",
        replica_host,
        "--port",
        str(replica_port),
        "--user",
        ch_user,
    ]
    if ch_secure:
        cmd.append("--secure")
    if password_config_file is not None:
        cmd.extend(["--config-file", str(password_config_file)])
    cmd.extend(["--query", readonly_sql])
    return cmd


class Phase1CheckpointStore:
    """Crash-atomic JSON checkpoint journal for resumable partition/day Phase-1 exports.

    Fails closed on corrupt checkpoint JSON, writes atomically via `tempfile.mkstemp` (0600),
    and binds `(cutoff_ts, gcs_staging_prefix, ch_database)` into checkpoint keys when supplied.
    """

    def __init__(
        self,
        path: Path,
        *,
        cutoff_ts: str = "",
        gcs_staging_prefix: str = "",
        ch_database: str = "",
    ) -> None:
        self.path = path
        self.scope: dict[str, str] | None = None
        if cutoff_ts or gcs_staging_prefix or ch_database:
            self.scope = {
                "cutoff_ts": cutoff_ts,
                "gcs_staging_prefix": gcs_staging_prefix,
                "ch_database": ch_database,
            }
        self.data: dict[str, Any] = {"version": 1, "entries": {}}
        if self.scope is not None:
            self.data["scope"] = dict(self.scope)
        if self.path.is_file():
            try:
                raw_text = self.path.read_text(encoding="utf-8")
                loaded = json.loads(raw_text)
            except (OSError, ValueError) as exc:
                raise ValueError(f"Corrupt Phase-1 checkpoint file {self.path}: {exc}") from exc
            if not isinstance(loaded, dict) or not isinstance(loaded.get("entries"), dict):
                raise ValueError(
                    f"Corrupt Phase-1 checkpoint schema in {self.path}: expected JSON object with 'entries' dict"
                )
            self.data = loaded
            if self.scope is not None:
                self.data.setdefault("scope", dict(self.scope))

    def _key(self, table: str, partition: str) -> str:
        base = f"{table}::{partition}"
        if self.scope is None:
            return base
        return (
            f"{self.scope['ch_database']}|{self.scope['gcs_staging_prefix']}|"
            f"{self.scope['cutoff_ts']}|{base}"
        )

    def is_completed(self, table: str, partition: str) -> bool:
        entry = self.data["entries"].get(self._key(table, partition))
        return isinstance(entry, dict) and entry.get("status") == "completed"

    def record(self, table: str, partition: str, status: str, **meta: Any) -> None:
        entry: dict[str, Any] = {
            "table": table,
            "partition": partition,
            "status": status,
            "updated_at_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
            **meta,
        }
        if self.scope is not None:
            entry["scope"] = dict(self.scope)
        self.data["entries"][self._key(table, partition)] = entry
        self._save_atomic()

    def _save_atomic(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_tmp = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        tmp = Path(raw_tmp)
        encoded = (json.dumps(self.data, indent=2, sort_keys=True) + "\n").encode("utf-8")
        try:
            os.chmod(tmp, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise


def _build_day_windows(start_dt: dt.datetime, cutoff_dt: dt.datetime) -> list[tuple[str, str, str, bool]]:
    """Split `[start_dt, cutoff_dt]` into half-open UTC day partitions `[cur, next_day)`
    with an inclusive upper bound `<= cutoff_dt` on the final window (zero sub-microsecond drops!).

    Returns `(label, lower_ch, upper_ch, upper_inclusive)`.
    """
    if start_dt > cutoff_dt:
        raise ValueError("--start-ts must be <= --cutoff-ts")
    windows: list[tuple[str, str, str, bool]] = []
    cur = start_dt
    while cur <= cutoff_dt:
        next_day = dt.datetime(
            cur.year, cur.month, cur.day, tzinfo=dt.timezone.utc
        ) + dt.timedelta(days=1)
        label = cur.strftime("%Y-%m-%d")
        if next_day <= cutoff_dt:
            windows.append((label, format_ch_datetime64(cur, 6), format_ch_datetime64(next_day, 6), False))
            cur = next_day
        else:
            windows.append((label, format_ch_datetime64(cur, 6), format_ch_datetime64(cutoff_dt, 6), True))
            break
    return windows


# ---------------------------------------------------------------------------
# Phase 1: Throttled Read-Only Replica / Backup Export up to Cutoff T0
# ---------------------------------------------------------------------------

def cmd_phase1_export(args: argparse.Namespace) -> int:
    cutoff_dt, cutoff_iso, cutoff_ch = _validate_cutoff_ts(args.cutoff_ts)
    gcs_staging = _validate_gcs_uri(args.gcs_staging_prefix)
    ch_db = validate_ch_identifier(args.ch_database, "ch_database")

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

    selected_tables = EXPORT_TABLES
    if getattr(args, "tables", ""):
        wanted = {t.strip().lower() for t in args.tables.split(",") if t.strip()}
        selected_tables = [t for t in EXPORT_TABLES if t["table"].lower() in wanted]
        if not selected_tables:
            raise SystemExit(f"ERROR: --tables {args.tables!r} matched none of EXPORT_TABLES")

    day_windows: list[tuple[str, str, str, bool]] | None = None
    if getattr(args, "partition_by_day", False) or getattr(args, "start_ts", ""):
        if not getattr(args, "start_ts", ""):
            raise SystemExit("ERROR: --partition-by-day requires --start-ts (ISO-8601 UTC)")
        start_dt, _, _ = _validate_cutoff_ts(args.start_ts)
        day_windows = _build_day_windows(start_dt, cutoff_dt)

    plan_entries: list[dict[str, Any]] = []
    for tbl in selected_tables:
        tname = validate_ch_identifier(tbl["table"], "table")
        ts_col = validate_ch_identifier(tbl["ts_col"], "timestamp column")
        base_fname = tbl["filename"]
        if day_windows is not None:
            stem = base_fname.removesuffix(".jsonl.zst")
            for day_label, lower_ch, upper_ch, upper_inclusive in day_windows:
                fname = f"{stem}_{day_label}.jsonl.zst"
                upper_op = "<=" if upper_inclusive else "<"
                sql = (
                    f"SELECT * FROM `{ch_db}`.`{tname}` "
                    f"WHERE `{ts_col}` >= toDateTime64('{lower_ch}', 6, 'UTC') "
                    f"AND `{ts_col}` {upper_op} toDateTime64('{upper_ch}', 6, 'UTC') "
                    f"SETTINGS readonly = 1, max_threads = {args.max_threads}, "
                    f"max_network_bandwidth = {args.max_bandwidth_mbps * 1024 * 1024}, "
                    f"max_execution_time = {args.max_execution_secs} "
                    f"FORMAT JSONEachRow"
                )
                plan_entries.append(
                    {
                        "table": tname,
                        "partition": day_label,
                        "ts_col": ts_col,
                        "cutoff_ch": upper_ch,
                        "upper_inclusive": upper_inclusive,
                        "readonly_sql": sql,
                        "gcs_destination": f"{gcs_staging}/{fname}",
                        "local_path": str(args.local_staging_dir / fname),
                    }
                )
        else:
            sql = (
                f"SELECT * FROM `{ch_db}`.`{tname}` "
                f"WHERE `{ts_col}` <= toDateTime64('{cutoff_ch}', 6, 'UTC') "
                f"SETTINGS readonly = 1, max_threads = {args.max_threads}, "
                f"max_network_bandwidth = {args.max_bandwidth_mbps * 1024 * 1024}, "
                f"max_execution_time = {args.max_execution_secs} "
                f"FORMAT JSONEachRow"
            )
            plan_entries.append(
                {
                    "table": tname,
                    "partition": "full",
                    "ts_col": ts_col,
                    "cutoff_ch": cutoff_ch,
                    "upper_inclusive": True,
                    "readonly_sql": sql,
                    "gcs_destination": f"{gcs_staging}/{base_fname}",
                    "local_path": str(args.local_staging_dir / base_fname),
                }
            )

    checkpoint_path = (
        args.checkpoint_file
        if getattr(args, "checkpoint_file", None) is not None
        else args.out_dir / "phase1_export_checkpoint.json"
    )
    checkpoint = Phase1CheckpointStore(
        checkpoint_path,
        cutoff_ts=cutoff_iso,
        gcs_staging_prefix=gcs_staging,
        ch_database=ch_db,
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
        "checkpoint_file": str(checkpoint_path),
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
            f"  exports planned= {len(plan_entries)}\n"
            f"  checkpoint     = {checkpoint_path}\n"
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

    # Pass ClickHouse password exclusively via 0600 temporary --config-file (NEVER argv OR child env!)
    ch_password = os.environ.get("CLICKHOUSE_PASSWORD")
    pw_config_path: Path | None = None
    if ch_password:
        pw_config_path = create_clickhouse_password_config_file(ch_password)

    child_env = {k: v for k, v in os.environ.items() if k != "CLICKHOUSE_PASSWORD"}

    def _cleanup_pw_file() -> None:
        if pw_config_path is not None:
            try:
                pw_config_path.unlink(missing_ok=True)
            except OSError:
                pass

    prev_sigterm = None
    prev_sigint = None
    active_procs: list[subprocess.Popen[Any]] = []
    if pw_config_path is not None:
        atexit.register(_cleanup_pw_file)

        def _handle_signal(signum: int, _frame: Any) -> None:
            for p in list(active_procs):
                try:
                    p.terminate()
                except OSError:
                    pass
            _cleanup_pw_file()
            if signum == signal.SIGINT:
                raise KeyboardInterrupt
            raise SystemExit(128 + signum)

        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
            prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
        except ValueError:
            # Non-main thread (e.g. embedded test) — atexit + finally still clean up!
            prev_sigterm = None
            prev_sigint = None

    results: list[dict[str, Any]] = []
    try:
        for item in plan_entries:
            tbl_name = item["table"]
            part_label = item["partition"]
            if getattr(args, "resume", True) and checkpoint.is_completed(tbl_name, part_label):
                print(
                    f"[phase1-export] SKIP completed checkpoint {tbl_name}[{part_label}] -> {item['gcs_destination']}",
                    flush=True,
                )
                results.append(
                    {
                        "table": tbl_name,
                        "partition": part_label,
                        "gcs_destination": item["gcs_destination"],
                        "skipped_resumed": True,
                    }
                )
                continue

            t0 = time.monotonic()
            local_file = Path(item["local_path"])
            ch_cmd = build_clickhouse_client_cmd(
                ch_client_bin=ch_client_bin,
                replica_host=args.replica_host,
                replica_port=args.replica_port,
                ch_user=args.ch_user,
                readonly_sql=item["readonly_sql"],
                ch_secure=args.ch_secure,
                password_config_file=pw_config_path,
            )
            checkpoint.record(
                tbl_name,
                part_label,
                "in_progress",
                gcs_destination=item["gcs_destination"],
            )

            print(
                f"[phase1-export] Exporting {tbl_name}[{part_label}] <= {item['cutoff_ch']} -> {local_file.name}...",
                flush=True,
            )
            try:
                with local_file.open("wb") as out_fh:
                    p_ch = subprocess.Popen(
                        ch_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env
                    )
                    p_zst = subprocess.Popen(
                        [zstd_bin, "-q", "-f", f"-{args.zstd_level}", "-T2"],
                        stdin=p_ch.stdout,
                        stdout=out_fh,
                        stderr=subprocess.PIPE,
                        env=child_env,
                    )
                    active_procs.extend([p_ch, p_zst])
                    try:
                        assert p_ch.stdout is not None
                        p_ch.stdout.close()
                        _, zst_err = p_zst.communicate()
                        _, ch_err = p_ch.communicate()
                    finally:
                        active_procs.clear()
                    if p_ch.returncode != 0:
                        raise RuntimeError(
                            f"clickhouse-client export failed for {tbl_name}[{part_label}]: "
                            f"{ch_err.decode('utf-8', 'replace')[:400]}"
                        )
                    if p_zst.returncode != 0:
                        raise RuntimeError(
                            f"zstd compression failed for {tbl_name}[{part_label}]: "
                            f"{zst_err.decode('utf-8', 'replace')[:400]}"
                        )

                # Upload compressed export to GCS staging prefix (stripped child_env!)
                up_cmd = [gcloud_bin, "storage", "cp", str(local_file), item["gcs_destination"]]
                up_res = subprocess.run(
                    up_cmd, capture_output=True, text=True, check=False, env=child_env
                )
                if up_res.returncode != 0:
                    raise RuntimeError(
                        f"GCS upload failed for {local_file}: {up_res.stderr[:400]}"
                    )
            except Exception as exc:
                checkpoint.record(
                    tbl_name,
                    part_label,
                    "failed",
                    gcs_destination=item["gcs_destination"],
                    error=str(exc)[:400],
                )
                raise

            elapsed = round(time.monotonic() - t0, 2)
            size_bytes = local_file.stat().st_size
            checkpoint.record(
                tbl_name,
                part_label,
                "completed",
                gcs_destination=item["gcs_destination"],
                compressed_bytes=size_bytes,
                elapsed_secs=elapsed,
            )
            results.append(
                {
                    "table": tbl_name,
                    "partition": part_label,
                    "gcs_destination": item["gcs_destination"],
                    "compressed_bytes": size_bytes,
                    "elapsed_secs": elapsed,
                }
            )
            print(
                f"[phase1-export] Uploaded {tbl_name}[{part_label}] ({size_bytes / (1024*1024):.2f} MiB) in {elapsed}s",
                flush=True,
            )
    finally:
        _cleanup_pw_file()
        if pw_config_path is not None:
            atexit.unregister(_cleanup_pw_file)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)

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
    if len(shards_meta) != args.shards:
        integrity_failures.append(
            {
                "error": f"shard metadata count mismatch: report has {len(shards_meta)}, expected {args.shards}"
            }
        )
    per_shard_counts = [int(c) for c in (report_data.get("per_shard_counts") or [])]
    skew_ratio = 1.0
    if per_shard_counts and sum(per_shard_counts) > 0:
        mean_c = sum(per_shard_counts) / len(per_shard_counts)
        skew_ratio = round(max(per_shard_counts) / max(1.0, mean_c), 4)

    # Verify cutoff_manifest.json exists and matches expected shard count!
    manifest_verified = False
    manifest_path = None
    if args.local_shards_dir is not None:
        cand = args.local_shards_dir / "cutoff_manifest.json"
        if cand.is_file():
            manifest_path = str(cand)
            manifest_data = json.loads(cand.read_text(encoding="utf-8"))
            manifest_verified = int(manifest_data.get("num_shards", 0)) == args.shards

        # Run explicit `trajectdb scrub` integrity verification on every local shard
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
            else:
                scrub_results[f"shard_{s_idx}"] = "MISSING"
                integrity_failures.append({"shard_id": s_idx, "error": f"missing local shard dir {sdir}"})
        receipt["scrub_results"] = scrub_results
    else:
        # Direct GCS mode without --local-shards-dir: require explicit verified cutoff manifest in report!
        manifest_path = report_data.get("cutoff_manifest_uri") or report_data.get("cutoff_manifest_path")
        manifest_verified = bool(
            report_data.get("cutoff_manifest_verified", False)
            and int(report_data.get("num_shards", len(shards_meta))) == args.shards
        )

    if not manifest_verified:
        integrity_failures.append(
            {
                "error": "cutoff_manifest.json missing or failed shard-count verification",
                "cutoff_manifest_path": manifest_path,
            }
        )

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
        "all_shards_integrity_ok": len(integrity_failures) == 0 and len(shards_meta) == args.shards and manifest_verified,
        "integrity_failures": integrity_failures,
        "cdc_watermarks_ns": {
            f"shard_{s.get('shard_id')}": s.get("cdc_catchup_watermark_ns") for s in shards_meta
        },
    }
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    if len(shards_meta) != args.shards or not manifest_verified or integrity_failures:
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
    first_exec_seen: float | None = None
    max_exec_seen = 0.0
    last_diff_series: dict[str, float] = {}
    last_exec_series: dict[str, float] = {}
    samples: list[dict[str, Any]] = []
    api_key = os.environ.get("TRAJECTDB_API_KEY", "")
    headers = {"X-API-Key": api_key} if api_key else {}
    no_data_reason = ""

    while True:
        polls += 1
        st, body = _http_get(args.monitor_metrics_url, headers=headers, timeout=10.0)
        if st != 200:
            raise SystemExit(f"[phase3-shadow] Metrics scrape failed (HTTP {st}) at {args.monitor_metrics_url}")
        metrics = _parse_prom_metrics(body)

        diff_series = {k: v for k, v in metrics.items() if k.split("{", 1)[0] == "shadow_diff_count"}
        exec_series = {k: v for k, v in metrics.items() if k.split("{", 1)[0] == "shadow_queries_executed_total"}
        err_series = {
            k: v
            for k, v in metrics.items()
            if k.split("{", 1)[0] in {"trajectdb_shadow_error_total", "trajectdb_shadow_errors_total", "shadow_error_count"}
        }
        diff_total = sum(diff_series.values())
        exec_total = sum(exec_series.values())
        err_total = sum(err_series.values())

        last_diff_series = diff_series
        last_exec_series = exec_series
        if first_exec_seen is None and exec_series:
            first_exec_seen = exec_total
        if exec_series:
            max_exec_seen = max(max_exec_seen, exec_total)
        max_diff_seen = max(max_diff_seen, diff_total)
        max_err_seen = max(max_err_seen, err_total)
        samples.append(
            {
                "poll": polls,
                "ts_utc": format_iso8601_utc(dt.datetime.now(tz=dt.timezone.utc)),
                "shadow_diff_count": diff_total,
                "shadow_queries_executed_total": exec_total if exec_series else None,
                "shadow_error_count": err_total,
            }
        )
        print(
            f"[phase3-shadow] poll={polls} shadow_diff_count={diff_total:.0f} "
            f"shadow_queries_executed_total={exec_total:.0f} shadow_error_count={err_total:.0f}",
            flush=True,
        )

        if not diff_series:
            no_data_reason = f"poll {polls}: missing required metric shadow_diff_count"
            break
        if not exec_series:
            no_data_reason = f"poll {polls}: missing required metric shadow_queries_executed_total"
            break
        if max_diff_seen > args.max_allowed_diffs:
            break
        if args.check_once or time.monotonic() >= deadline:
            break
        time.sleep(max(1, args.poll_interval_secs))

    if no_data_reason:
        pass
    elif not last_diff_series:
        no_data_reason = "missing required metric shadow_diff_count"
    elif not last_exec_series:
        no_data_reason = "missing required metric shadow_queries_executed_total"
    elif max_exec_seen <= 0.0:
        no_data_reason = "shadow_queries_executed_total is 0 (no shadow queries executed)"
    elif not args.check_once and polls > 1 and first_exec_seen is not None and max_exec_seen <= first_exec_seen:
        no_data_reason = "shadow_queries_executed_total did not increase during soak"

    diffs_ok = (max_diff_seen <= args.max_allowed_diffs) and (max_err_seen <= args.max_allowed_errors)
    gate_passed = (not no_data_reason) and diffs_ok
    report = {
        "phase": "phase3-shadow",
        "gate_passed": gate_passed,
        "no_data_reason": no_data_reason or None,
        "max_diff_seen": max_diff_seen,
        "max_allowed_diffs": args.max_allowed_diffs,
        "max_err_seen": max_err_seen,
        "max_allowed_errors": args.max_allowed_errors,
        "shadow_queries_executed_total": max_exec_seen if last_exec_series else None,
        "matched_diff_series": last_diff_series,
        "matched_exec_series": last_exec_series,
        "polls": polls,
        "samples": samples[-100:],
    }
    gate_path = args.out_dir / "phase3_shadow_gate_report.json"
    gate_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not diffs_ok:
        print(f"[phase3-shadow] GATE HOLD — diffs={max_diff_seen:.0f} errors={max_err_seen:.0f} -> {gate_path}", flush=True)
        return 2
    if no_data_reason:
        print(f"[phase3-shadow] GATE NO-DATA ({no_data_reason}) -> {gate_path}", flush=True)
        return 3
    print(f"[phase3-shadow] GATE PASS (0 diffs, executed={max_exec_seen:.0f}) -> {gate_path}", flush=True)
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
        "description": "Restore ClickHouse reads and dual-write. Any gap in ClickHouse data requires a separate backfill.",
    },
}


def _check_rollback_history(out_dir: Path, allow_post_trajectdb_only: bool) -> None:
    """Refuse rollback after an executed (or unreadable) trajectdb-only record."""
    prior_only_path = out_dir / "phase4_cutover_trajectdb-only.json"
    try:
        prior_plan = json.loads(prior_only_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        raise SystemExit(
            f"[phase4-cutover:rollback] Cannot read cutover history {prior_only_path}: {exc}"
        ) from exc
    # An unreadable or unknown record is not evidence of a dry run, so it blocks rollback.
    if not isinstance(prior_plan, dict) or prior_plan.get("mode") not in ("DRY_RUN", "EXECUTE"):
        raise SystemExit(
            f"[phase4-cutover:rollback] Invalid cutover history in {prior_only_path}. "
            "Check the previous plan before rollback."
        )
    if prior_plan["mode"] == "DRY_RUN":
        return

    # EXECUTE plans are written before kubectl runs, so an interrupted apply also counts.
    print(
        "[phase4-cutover:rollback] WARNING: Executed trajectdb-only stage disabled ClickHouse dual-write "
        "(TRAJECTDB_DUAL_WRITE_ENABLED=false); ClickHouse has missed writes since that stage. "
        "Backfill and verify parity before rollback.",
        file=sys.stderr,
        flush=True,
    )
    if not allow_post_trajectdb_only:
        raise SystemExit(
            "[phase4-cutover:rollback] REFUSED: pass --allow-post-trajectdb-only-rollback to confirm "
            "rollback after an executed trajectdb-only cutover."
        )


def cmd_phase4_cutover(args: argparse.Namespace) -> int:
    stage = args.stage
    cfg = STAGE_CONFIGS[stage]
    qtypes = list(ALL_QUERY_TYPES)
    qtypes_csv = ",".join(qtypes)
    allow_post_trajectdb_only = bool(getattr(args, "allow_post_trajectdb_only_rollback", False))

    if stage == "rollback":
        _check_rollback_history(args.out_dir, allow_post_trajectdb_only)
    elif allow_post_trajectdb_only:
        raise SystemExit("[phase4-cutover] --allow-post-trajectdb-only-rollback applies only to --stage rollback.")

    # Pre-flight Coordinator readiness check before promoting traffic. Rollback skips it,
    # because a rollback may be needed precisely when the coordinator is unavailable.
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
    if stage == "rollback":
        plan["allow_post_trajectdb_only_rollback"] = allow_post_trajectdb_only

    args.out_dir.mkdir(parents=True, exist_ok=True)
    # A preview gets its own file so it never replaces the EXECUTE record that
    # _check_rollback_history reads.
    suffix = "json" if args.execute else "dry-run.json"
    plan_path = args.out_dir / f"phase4_cutover_{stage}.{suffix}"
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
    p1.add_argument(
        "--replica-host",
        default="<readonly-replica-host>",
        help="Read-only ClickHouse replica host (example placeholder; set it to your replica's hostname)",
    )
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
    p1.add_argument("--tables", default="", help="Optional comma-separated subset of EXPORT_TABLES to export")
    p1.add_argument("--start-ts", default="", help="Optional ISO-8601 UTC start timestamp for --partition-by-day")
    p1.add_argument("--partition-by-day", action="store_true", help="Split exports into resumable UTC day partitions")
    p1.add_argument("--checkpoint-file", type=Path, default=None, help="Resumable Phase-1 export checkpoint JSON path")
    p1.add_argument("--no-resume", dest="resume", action="store_false", default=True, help="Re-export completed checkpoints")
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
    p3.add_argument("--trajectdb-http-url", default="http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318")
    p3.add_argument("--query-types", default="ALL", help="Comma-separated query types or ALL")
    p3.add_argument("--monitor-metrics-url", default="", help="Prometheus /metrics URL exposing shadow_diff_count and shadow_queries_executed_total")
    p3.add_argument("--soak-hours", type=float, default=24.0)
    p3.add_argument("--poll-interval-secs", type=int, default=60)
    p3.add_argument("--max-allowed-diffs", type=float, default=0.0)
    p3.add_argument("--max-allowed-errors", type=float, default=0.0)
    p3.add_argument("--check-once", action="store_true", help="Perform a single scrape gate check and exit")
    p3.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p3.set_defaults(func=cmd_phase3_shadow)

    # Phase 4
    # No abbreviations: a prefix such as --allow must not stand in for the rollback override.
    p4 = sub.add_parser(
        "phase4-cutover",
        allow_abbrev=False,
        help="Progressive tenant ramp (5pct->25pct->100pct->trajectdb-only) or rollback",
    )
    p4.add_argument(
        "--stage",
        required=True,
        choices=("5pct", "25pct", "100pct", "trajectdb-only", "rollback"),
        help="Target cutover stage or guarded rollback",
    )
    p4.add_argument("--coord-http-url", default="http://trajectdb-coordinator.trajectdb.svc.cluster.local:4318")
    p4.add_argument("--k8s-namespace", default="trajectdb-prod")
    p4.add_argument(
        "--k8s-deployment",
        default="<deployment>",
        help="Kubernetes Deployment whose env is patched (example placeholder; set it to your application Deployment)",
    )
    p4.add_argument("--out-dir", type=Path, default=Path("./cutover_artifacts"))
    p4.add_argument(
        "--allow-post-trajectdb-only-rollback",
        action="store_true",
        help=(
            "Confirm rollback even after an executed trajectdb-only cutover disabled ClickHouse dual-write "
            "(--stage rollback only; it does not backfill ClickHouse)"
        ),
    )
    p4.add_argument("--execute", action="store_true", help="Apply kubectl env patch (default: DRY-RUN)")
    p4.set_defaults(func=cmd_phase4_cutover)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
