#!/usr/bin/env python3
"""
TrajectDB v0.5.0 — Accelerated Multi-Node Chaos & Endurance Soak Suite
=======================================================================
A compressed, high-intensity local multi-node endurance & fault-injection suite designed to
compress days of cloud chaos into a continuous local soak before EKS/GKE rollout:

Topology (5 live OS processes):
  - 3 initial storage shards (`shard-0`, `shard-1`, `shard-2`)
  - 1 live Distributed Coordinator (`Root/Mixer`) routing ingest & Dremel scatter-gather SQL
  - 1 brand-new 4th storage shard (`shard-3`) joined LIVE mid-soak via 4-phase online rebalancing

Continuous Workload + Live Chaos Schedule (default 90s; configurable via `--duration`):
  - 6 concurrent writer threads continuously ingesting multi-tenant spans through Coordinator
    (strictly tracking EVERY HTTP 200/201 acknowledged span_id)
  - 4 concurrent query threads hammering Top-K pagination, attribute equality, attribute ILIKE,
    user ILIKE, and distributed GROUP BY queries, tracking continuous p50/p95/p99 latency
  - Chaos 1 (T+15%): Concurrent flush + size-tiered compaction storm across all shards
  - Chaos 2 (T+30%): Live `SIGKILL` (`kill -9`) of `shard-1` -> 2.5s outage -> restart & WAL recovery
  - Chaos 3 (T+55%): Live Zero-Downtime 4-Phase Online Shard Rebalancing (`3 -> 4` shards)
                     with `prune_source=true` while concurrent writers & readers continue
                     (client timeout `--rebalance-timeout`, default 300 s)
  - Chaos 4 (R+20%): Live `SIGKILL` (`kill -9`) of `shard-0` -> 2.5s outage -> restart & WAL recovery
  - Chaos 5 (R+33%): Live on-disk bit-rot corruption probe: 1 bit is flipped in a `.tseg`
                     segment of a copy of shard-2's data dir and an ephemeral node is started on
                     the copy. It counts as detected only when `/api/v1/admin/scrub` answers
                     HTTP 200 with `healthy` false or a non-empty `corruptions` list, or when the
                     node exits non-zero before it becomes ready. Any other scrub answer, a node
                     that neither becomes ready nor exits, an error, or a segment too small to
                     flip a bit fails the run
  - The soak ends at R+45%. R is when the rebalance returned and the percentages are of
    `--duration`, so with an instant rebalance this is the T+75% / T+88% / T+100% schedule, and a
    slow rebalance lengthens the run instead of skipping Chaos 4 or Chaos 5
  - RSS memory & open File Descriptor (`lsof`) telemetry across all nodes, sampled every 5s on a
    separate thread (so long chaos steps do not pause it), plus one sample right after the
    rebalance returns (the baseline) and one at the end of the soak
  - Post-soak durability audit: flushes all 4 shards, enumerates every span_id stored on each
    shard (full set, keyset-paginated) and checks that each acknowledged span_id is present
    exactly once across the cluster, that no span_id is duplicated, and that the coordinator
    COUNT(*) equals the sum of the per-shard counts
  - RSS / open-FD bound: the final and peak samples from R on must stay within 2.5x of the
    baseline sample taken at R

Run:
  cargo build --locked --release
  python3 deploy/benchmarks/accelerated_endurance_soak.py --duration 90

`TRAJECTDB_BIN` overrides the binary path (default `target/release/trajectdb`). The verdict and
`checks_run` are built from the steps and checks that actually ran. The run prints PASS and exits 0
only when all five chaos steps ran and every audit check, both bounds included, ran and passed. A
failed check, a chaos step that did not run, or a bound that could not be evaluated exits non-zero
without PASS. When `lsof` is not installed the open-FD bound cannot be measured: the verdict is then
INCOMPLETE and the exit status 2.
"""

import argparse
import http.client
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get("TRAJECTDB_BIN") or (ROOT / "target" / "release" / "trajectdb"))
RESOURCE_GROWTH_BOUND = 2.5
SAMPLE_INTERVAL_SECS = 5.0
DEFAULT_REBALANCE_TIMEOUT_SECS = 300.0
# Planned chaos times as fractions of --duration. Chaos 4, Chaos 5 and the end of the soak keep
# their planned distance from Chaos 3, counted from when the rebalance returns.
CHAOS1_AT = 0.15
CHAOS2_AT = 0.30
CHAOS3_AT = 0.55
CHAOS4_AT = 0.75
CHAOS5_AT = 0.88
REQUIRED_CHAOS_EVENTS = (
    "flush_and_compact_storm",
    "sigkill_shard_1_wal_recovery",
    "live_online_shard_rebalance_3_to_4",
    "sigkill_shard_0_post_rebalance",
    "bitrot_1bit_flip_crc32c_detected",
)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_ready(port: int, timeout: float = 20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            c.request("GET", "/healthz")
            r = c.getresponse()
            r.read()
            c.close()
            if r.status == 200:
                return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"Process on port {port} failed to become ready within {timeout}s")


def http_req(port: int, method: str, path: str, body=None, timeout: float = 30.0):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = {"Content-Type": "application/json"}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else body
    try:
        c.request(method, path, body=payload, headers=hdrs)
        r = c.getresponse()
        raw = r.read()
        return r.status, raw
    finally:
        c.close()


def rss_mb(pid: int) -> float:
    """Resident set size of `pid` in MiB, or -1.0 when `ps` gives no reading."""
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return -1.0


def open_fds(pid: int) -> int:
    try:
        out = subprocess.check_output(["lsof", "-p", str(pid)], text=True, stderr=subprocess.DEVNULL)
        return max(0, len(out.splitlines()) - 1)
    except Exception:
        return -1


def start_shard(data_dir: Path, port: int) -> subprocess.Popen:
    cmd = [
        str(BINARY),
        "serve",
        "--data", str(data_dir),
        "--bind", f"127.0.0.1:{port}",
        "--workers", "16",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wait_ready(port)
    return proc


def start_coordinator(coord_port: int, shard_ports: list[int]) -> subprocess.Popen:
    spec = ",".join(f"{i}=http://127.0.0.1:{p}" for i, p in enumerate(shard_ports))
    cmd = [
        str(BINARY),
        "coordinator",
        "--bind", f"127.0.0.1:{coord_port}",
        "--shards", spec,
        "--workers", "32",
        "--allow-insecure-bind",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wait_ready(coord_port)
    return proc


def stop_proc(proc: subprocess.Popen | None):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


class SoakAuditError(AssertionError):
    """Raised when the post-soak audit finds lost, duplicated or leaked state."""


def audit_durability(acked: set, shard_ids: list, coord_count: int) -> dict:
    """Full-set durability audit.

    `acked` is every span_id the coordinator acknowledged; `shard_ids[i]` is every span_id row
    stored on shard i (duplicates preserved). Returns the measured figures and raises
    SoakAuditError on any lost or duplicated acknowledged span, or a count mismatch.
    """
    per_shard_counts = [len(ids) for ids in shard_ids]
    seen: dict = {}
    for ids in shard_ids:
        for sid in ids:
            seen[sid] = seen.get(sid, 0) + 1
    lost = sorted(sid for sid in acked if sid not in seen)
    dup = sorted(sid for sid, n in seen.items() if n > 1)
    dup_acked = [sid for sid in dup if sid in acked]
    unacked_present = len(seen) - (len(acked) - len(lost))
    figures = {
        "acked_spans": len(acked),
        "durable_cluster_spans": coord_count,
        "per_shard_counts": per_shard_counts,
        "lost_acknowledged_spans": len(lost),
        "duplicate_span_ids": len(dup),
        "duplicate_acknowledged_span_ids": len(dup_acked),
        "unacknowledged_spans_present": unacked_present,
        "audited_span_ids": len(seen),
    }
    problems = []
    if lost:
        problems.append(f"LOST ACKNOWLEDGED SPANS: {len(lost)} (e.g. {lost[:5]})")
    if dup:
        problems.append(f"DUPLICATE span_ids across cluster: {len(dup)} (e.g. {dup[:5]})")
    if coord_count != sum(per_shard_counts):
        problems.append(
            f"coordinator COUNT(*)={coord_count} != sum(per_shard_counts)={sum(per_shard_counts)}"
        )
    if problems:
        raise SoakAuditError("; ".join(problems) + f" | figures={figures}")
    return figures


def audit_resource_bound(samples: list, baseline_from: float, bound: float = RESOURCE_GROWTH_BOUND):
    """Check `samples` ([(t, value)]) against `bound` x the first sample at/after `baseline_from`.

    Returns (status, detail) where status is "checked" or "skipped"; raises SoakAuditError when
    the final or peak value after the baseline exceeds the bound.
    """
    window = [(t, v) for t, v in samples if t >= baseline_from]
    if len(window) < 2:
        return "skipped", {"reason": "fewer than 2 samples after baseline"}
    baseline = window[0][1]
    if baseline <= 0:
        return "skipped", {"reason": "baseline sample unavailable (0)"}
    peak = max(v for _, v in window)
    end = window[-1][1]
    detail = {"baseline": baseline, "peak": peak, "end": end, "bound": bound}
    if peak > bound * baseline or end > bound * baseline:
        raise SoakAuditError(f"resource growth exceeds {bound}x baseline: {detail}")
    return "checked", detail


def bitrot_scrub_detected(status: int, raw: bytes) -> bool:
    """Whether the bit-rot probe node's scrub answer reports corruption.

    Only HTTP 200 with a JSON object holding a boolean `healthy` is an answer. It reports the
    flipped bit when `healthy` is false or `corruptions` is non-empty, the fields
    `ScrubReport::to_json` writes. Any other status or body raises SoakAuditError.
    """
    if status != 200:
        raise SoakAuditError(f"bit-rot probe scrub answered HTTP {status}: {raw[:200]!r}")
    try:
        sd = json.loads(raw)
    except ValueError as e:
        raise SoakAuditError(f"bit-rot probe scrub answer is not JSON: {raw[:200]!r}") from e
    if not isinstance(sd, dict) or not isinstance(sd.get("healthy"), bool):
        raise SoakAuditError(
            f"bit-rot probe scrub answer has no boolean `healthy`: {raw[:200]!r}"
        )
    return sd["healthy"] is False or bool(sd.get("corruptions"))


def bitrot_probe_refused_start(returncode: int | None, detail: str) -> str:
    """Classify a bit-rot probe node that did not become ready.

    Returns a description when the node exited non-zero, which counts as detection. Raises
    SoakAuditError when it is still running or exited 0, because then nothing was detected.
    """
    if returncode is None:
        raise SoakAuditError(f"bit-rot probe node neither became ready nor exited: {detail}")
    if returncode == 0:
        raise SoakAuditError(f"bit-rot probe node exited 0 before becoming ready: {detail}")
    return f"probe node refused to start (exit {returncode}): {detail}"


def fetch_shard_span_ids(port: int, page: int = 5000) -> list:
    """Every span_id on one shard, via keyset pagination (duplicates preserved)."""
    out: list = []
    last = ""
    while True:
        sql = f"SELECT span_id FROM spans WHERE span_id > '{last}' ORDER BY span_id LIMIT {page}"
        st, raw = http_req(port, "POST", "/api/v1/query", {"sql": sql}, timeout=60.0)
        if st != 200:
            raise SoakAuditError(f"span_id enumeration failed on :{port}: HTTP {st}: {raw[:200]!r}")
        rows = json.loads(raw).get("rows", [])
        ids = [str(r[next(iter(r))] if isinstance(r, dict) else r[0]) for r in rows]
        if not ids:
            return out
        out.extend(ids)
        last = ids[-1]
        if len(ids) < page:
            return out


class ResourceSampler:
    """Samples cluster RSS and open FDs on its own thread every `interval` seconds.

    A blocking chaos step (the rebalance request, a SIGKILL restart, the bit-rot probe) therefore
    never pauses the telemetry. `sample_now()` also takes a sample from the caller's thread and
    returns its time. Samples are appended to the caller's `rss_samples` and `fd_samples` lists as
    (seconds since `t0`, value). An RSS sample is recorded only when `rss_fn` answered for every
    live process; otherwise `rss_failures` counts the miss. An FD sample is recorded only when
    `fd_fn` answered for every live process; otherwise `fd_failures` counts the miss. A process
    that is not running adds 0 to both and is not a miss.
    """

    def __init__(self, procs_fn, rss_samples: list, fd_samples: list, t0: float,
                 interval: float = SAMPLE_INTERVAL_SECS, rss_fn=None, fd_fn=None,
                 on_sample=None, clock=time.perf_counter):
        self._procs_fn = procs_fn
        self.rss_samples = rss_samples
        self.fd_samples = fd_samples
        self._t0 = t0
        self._interval = interval
        self._rss_fn = rss_fn or rss_mb
        self._fd_fn = fd_fn or open_fds
        self._on_sample = on_sample
        self._clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self.rss_failures = 0
        self.fd_failures = 0
        self.errors: list[str] = []

    def start(self):
        self._thread.start()
        return self

    def sample_now(self) -> float:
        # One lock around measuring and appending keeps the samples in time order.
        with self._lock:
            elapsed = self._clock() - self._t0
            procs = list(self._procs_fn())
            live = [p is not None and p.poll() is None for p in procs]
            per_rss = [round(self._rss_fn(p.pid), 1) if ok else 0.0 for p, ok in zip(procs, live)]
            fds = [self._fd_fn(p.pid) for p, ok in zip(procs, live) if ok]
            t = round(elapsed, 1)
            # A failed reading (-1.0) is not a 0 MiB process: it would lower the cluster total.
            if all(v >= 0 for v in per_rss):
                self.rss_samples.append((t, round(sum(per_rss), 1)))
            else:
                self.rss_failures += 1
            if fds and all(n >= 0 for n in fds):
                tot_fds = sum(fds)
                self.fd_samples.append((t, tot_fds))
            else:
                tot_fds = -1
                self.fd_failures += 1
        if self._on_sample is not None:
            self._on_sample(elapsed, per_rss, tot_fds)
        return t

    def _run(self):
        while not self._stop.wait(self._interval):
            try:
                self.sample_now()
            except Exception as e:  # keep sampling; the report lists the errors
                self.errors.append(repr(e))

    def stop(self):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=60)


def post_rebalance_schedule(duration: float, rebalance_done_at: float) -> dict:
    """Times, in seconds since the soak started, of Chaos 4, Chaos 5 and the end of the soak.

    They keep their planned distance from the planned rebalance (T+55%) but are counted from when
    the rebalance returned, so a slow rebalance lengthens the run instead of skipping Chaos 4,
    Chaos 5 or the post-rebalance window in which the RSS/FD bound is checked.
    """
    start = max(rebalance_done_at, duration * CHAOS3_AT)
    return {
        "chaos4_at": start + duration * (CHAOS4_AT - CHAOS3_AT),
        "chaos5_at": start + duration * (CHAOS5_AT - CHAOS3_AT),
        "end_at": start + duration * (1.0 - CHAOS3_AT),
    }


def build_verdict(
    chaos_events: list,
    audit_checks: list,
    rss_bound: tuple,
    fd_bound: tuple,
    lsof_available: bool,
    *,
    queries_ok: int | None = None,
    query_errors_by_phase: dict | None = None,
    write_errors_by_phase: dict | None = None,
):
    """Build `checks_run` and the verdict from the steps and checks that actually ran.

    Returns (checks_run, verdict, exit_code). Raises SoakAuditError when a scheduled chaos step
    did not run, when reader queries failed to make progress or errored outside chaos windows,
    when writes errored outside chaos windows, when the RSS bound was not evaluated, or when
    the open-FD bound was not evaluated although `lsof` is installed.
    """
    ran = [e["event"] for e in chaos_events if e.get("status") == "ok"]
    missing = [name for name in REQUIRED_CHAOS_EVENTS if name not in ran]
    if missing:
        raise SoakAuditError(f"chaos steps did not run: {missing} (ran: {ran})")
    if queries_ok is not None and queries_ok <= 0:
        raise SoakAuditError(f"reader queries made zero progress (queries_ok={queries_ok})")
    if query_errors_by_phase and int(query_errors_by_phase.get("steady", 0)) > 0:
        raise SoakAuditError(
            f"steady-state query errors occurred outside chaos windows: {query_errors_by_phase}"
        )
    if write_errors_by_phase and int(write_errors_by_phase.get("steady", 0)) > 0:
        raise SoakAuditError(
            f"steady-state write errors occurred outside chaos windows: {write_errors_by_phase}"
        )
    rss_status, rss_detail = rss_bound
    if rss_status != "checked":
        raise SoakAuditError(f"RSS bound was not checked: {rss_detail}")
    fd_status, fd_detail = fd_bound
    if fd_status != "checked" and lsof_available:
        raise SoakAuditError(
            f"open-FD bound was not checked although lsof is installed: {fd_detail}"
        )
    checks_run = [f"chaos:{name}" for name in ran] + list(audit_checks)
    if queries_ok is not None:
        checks_run.append("reader_queries_succeeded")
    if query_errors_by_phase is not None:
        checks_run.append("zero_steady_state_query_errors")
    if write_errors_by_phase is not None:
        checks_run.append("zero_steady_state_write_errors")
    checks_run.append(f"rss_within_{RESOURCE_GROWTH_BOUND}x_post_rebalance_baseline")
    if fd_status != "checked":
        return checks_run, "INCOMPLETE — open-FD bound not checked (lsof unavailable)", 2
    checks_run.append(f"open_fds_within_{RESOURCE_GROWTH_BOUND}x_post_rebalance_baseline")
    return checks_run, f"PASS — all {len(checks_run)} checks in checks_run ran and passed", 0


def classify_error_phase(
    start_phase: str,
    start_epoch: int,
    end_phase: str,
    end_epoch: int,
    last_chaos_phase: str = "sigkill",
) -> str:
    """Count an error as 'steady' only when the cluster stayed in 'steady' from request start to end."""
    if start_phase == "steady" and end_phase == "steady" and start_epoch == end_epoch:
        return "steady"
    if end_phase != "steady":
        return end_phase
    if start_phase != "steady":
        return start_phase
    return last_chaos_phase


def main():
    ap = argparse.ArgumentParser(description="TrajectDB Accelerated Multi-Node Chaos & Endurance Soak")
    ap.add_argument("--duration", type=int, default=90, help="Soak duration in seconds (default 90)")
    ap.add_argument(
        "--rebalance-timeout", type=float, default=DEFAULT_REBALANCE_TIMEOUT_SECS,
        help="Client timeout in seconds for the live rebalance request (default 300)",
    )
    args = ap.parse_args()
    duration = max(30, args.duration)
    rebalance_timeout = max(1.0, args.rebalance_timeout)
    lsof_available = shutil.which("lsof") is not None

    if not BINARY.exists():
        print(f"ERROR: Release binary not found at {BINARY}. Run `cargo build --locked --release`.")
        sys.exit(1)

    tmp = Path(tempfile.mkdtemp(prefix="tdb_soak_chaos_"))
    print("=" * 84)
    print(f"TrajectDB v0.5.0 ACCELERATED MULTI-NODE CHAOS & ENDURANCE SOAK ({duration}s)")
    print(f"Host: {platform.machine()} / {os.cpu_count()} CPUs | Workspace: {tmp}")
    print("=" * 84)

    shard_dirs = [tmp / f"shard_{i}" for i in range(4)]
    shard_ports = [free_port() for _ in range(4)]
    coord_port = free_port()

    shards: list[subprocess.Popen | None] = [None, None, None, None]
    coord: subprocess.Popen | None = None
    sampler: ResourceSampler | None = None
    exit_code = 0

    try:
        # Boot initial 3-shard cluster + Coordinator
        for i in range(3):
            shards[i] = start_shard(shard_dirs[i], shard_ports[i])
        coord = start_coordinator(coord_port, shard_ports[:3])
        print(f"[T+0.0s] Cluster ONLINE: 3 shards ({shard_ports[:3]}) + Coordinator (:{coord_port})")

        stop_evt = threading.Event()
        lock = threading.Lock()
        acked_span_ids: set[str] = set()
        acked_batches = 0
        current_phase = ["steady"]
        phase_epoch = [0]
        last_chaos_phase = ["sigkill"]
        write_errors_by_phase = {"steady": 0, "sigkill": 0, "rebalance": 0}
        query_ok = 0
        query_errors_by_phase = {"steady": 0, "sigkill": 0, "rebalance": 0}

        def set_phase(new_phase: str) -> None:
            with lock:
                current_phase[0] = new_phase
                phase_epoch[0] += 1
                if new_phase != "steady":
                    last_chaos_phase[0] = new_phase
        query_lats: list[float] = []
        seq_counter = [0]
        chaos_events: list[dict] = []

        models = ["claude-4-sonnet", "gpt-5", "gemini-2.5-pro", "deepseek-r1"]
        tiers = ["free", "pro", "enterprise", "enterprise_vip"]

        def writer_thread(wid: int):
            nonlocal acked_batches
            base_ns = 1_765_000_000_000_000_000 + wid * 1_000_000_000_000
            while not stop_evt.is_set():
                with lock:
                    batch_id = seq_counter[0]
                    seq_counter[0] += 1
                spans = []
                batch_sids = []
                # 25 spans per batch across 5 traces
                for j in range(25):
                    g = batch_id * 25 + j
                    tr_num = (g // 5) + 1
                    tid = f"{tr_num:032x}"
                    sid = f"{g + 1:016x}"
                    batch_sids.append(sid)
                    proj = f"proj_{tr_num % 40:03d}"
                    st = base_ns + g * 1_000_000
                    spans.append({
                        "trace_id": tid,
                        "span_id": sid,
                        "name": "stripe_checkout_step" if g % 97 == 0 else f"agent_step_{j % 5}",
                        "kind": "LLM",
                        "start_ns": st,
                        "end_ns": st + (40 + (g % 300)) * 1_000_000,
                        "status": "OK" if g % 15 != 0 else "ERROR",
                        "model": models[g % len(models)],
                        "provider": "anthropic" if g % 2 == 0 else "openai",
                        "agent_name": f"Agent_{g % 6}",
                        "user_id": f"soak_user_{tr_num % 200:04d}",
                        "session_id": f"sess_{tr_num // 2:06d}",
                        "input_tokens": 200 + (g % 500),
                        "output_tokens": 80 + (g % 200),
                        "cost_usd": round(0.001 * ((g % 15) + 1), 5),
                        "step_index": j % 5,
                        "attributes": {
                            "project_id": proj,
                            "customer": {
                                "tier": tiers[g % len(tiers)],
                                "region": "us-east-1" if g % 2 == 0 else "eu-west-1",
                            },
                        },
                    })
                with lock:
                    req_start_phase = current_phase[0]
                    req_start_epoch = phase_epoch[0]
                try:
                    st, _ = http_req(coord_port, "POST", "/api/v1/spans", {"spans": spans}, timeout=10.0)
                    if st in (200, 201):
                        with lock:
                            acked_batches += 1
                            acked_span_ids.update(batch_sids)
                    else:
                        with lock:
                            err_phase = classify_error_phase(
                                req_start_phase,
                                req_start_epoch,
                                current_phase[0],
                                phase_epoch[0],
                                last_chaos_phase[0],
                            )
                            write_errors_by_phase[err_phase] += 1
                except Exception:
                    with lock:
                        err_phase = classify_error_phase(
                            req_start_phase,
                            req_start_epoch,
                            current_phase[0],
                            phase_epoch[0],
                            last_chaos_phase[0],
                        )
                        write_errors_by_phase[err_phase] += 1
                time.sleep(0.015)

        queries = [
            "SELECT trace_id, span_id, model, cost_usd, start_ns FROM spans ORDER BY start_ns DESC LIMIT 25",
            "SELECT model, COUNT(*), SUM(cost_usd), AVG(duration_ms) FROM spans GROUP BY model",
            "SELECT trace_id, user_id FROM spans WHERE user_id ILIKE '%user_0042%' LIMIT 20",
            "SELECT trace_id, attributes->'customer.tier' FROM spans WHERE project_id = 'proj_007' AND attributes->'customer.tier' = 'enterprise_vip' LIMIT 20",
        ]

        def reader_thread(rid: int):
            nonlocal query_ok
            i = 0
            while not stop_evt.is_set():
                sql = f"{queries[(rid + i) % len(queries)]} -- r{rid}_{i}"
                i += 1
                t0 = time.perf_counter()
                with lock:
                    req_start_phase = current_phase[0]
                    req_start_epoch = phase_epoch[0]
                try:
                    st, _ = http_req(coord_port, "POST", "/api/v1/query", {"sql": sql}, timeout=15.0)
                    dt = (time.perf_counter() - t0) * 1000.0
                    if st == 200:
                        with lock:
                            query_ok += 1
                            query_lats.append(dt)
                    else:
                        with lock:
                            err_phase = classify_error_phase(
                                req_start_phase,
                                req_start_epoch,
                                current_phase[0],
                                phase_epoch[0],
                                last_chaos_phase[0],
                            )
                            query_errors_by_phase[err_phase] += 1
                except Exception:
                    with lock:
                        err_phase = classify_error_phase(
                            req_start_phase,
                            req_start_epoch,
                            current_phase[0],
                            phase_epoch[0],
                            last_chaos_phase[0],
                        )
                        query_errors_by_phase[err_phase] += 1
                time.sleep(0.03)

        threads = []
        for w in range(6):
            t = threading.Thread(target=writer_thread, args=(w,), daemon=True)
            t.start()
            threads.append(t)
        for r in range(4):
            t = threading.Thread(target=reader_thread, args=(r,), daemon=True)
            t.start()
            threads.append(t)

        done_compact = False
        done_kill1 = False
        done_rebalance = False
        done_kill2 = False
        done_bitrot = False
        # Set when the rebalance returns: Chaos 4, Chaos 5, the end of the soak and the
        # RSS/FD bound baseline are all timed from that point.
        plan: dict | None = None
        baseline_from: float | None = None
        rebalance_secs: float | None = None

        # The audit reads these lists. The sampler thread fills them every SAMPLE_INTERVAL_SECS
        # and is stopped before the audit.
        rss_samples: list = []
        fd_samples: list = []

        def print_sample(elapsed: float, per_rss: list, tot_fds: int):
            with lock:
                a_cnt = len(acked_span_ids)
                q_cnt = query_ok
            # A per-process -1 is a failed reading: the total is then not known.
            rss_txt = f"{sum(per_rss):6.1f}" if all(v >= 0 for v in per_rss) else "   n/a"
            print(
                f"[T+{elapsed:5.1f}s] acked_spans={a_cnt:>7,} | queries_ok={q_cnt:>5,} | "
                f"rss={rss_txt} MiB (s0={per_rss[0]:.0f} s1={per_rss[1]:.0f} s2={per_rss[2]:.0f} s3={per_rss[3]:.0f} coord={per_rss[4]:.0f}) | fds={tot_fds}"
            )

        t_start = time.perf_counter()
        sampler = ResourceSampler(
            lambda: shards + [coord], rss_samples, fd_samples, t_start, on_sample=print_sample,
        ).start()

        while True:
            elapsed = time.perf_counter() - t_start
            if plan is not None and done_kill2 and done_bitrot and elapsed >= plan["end_at"]:
                break

            # CHAOS 1: Concurrent Flush & Compaction Storm
            if not done_compact and elapsed >= duration * CHAOS1_AT:
                done_compact = True
                print(f"[T+{elapsed:5.1f}s] CHAOS 1: Triggering live flush + size-tiered compaction across all shards...")
                for i in range(3):
                    http_req(shard_ports[i], "POST", "/api/v1/admin/flush", {})
                    http_req(shard_ports[i], "POST", "/api/v1/admin/compact", {})
                chaos_events.append({"t": round(elapsed, 1), "event": "flush_and_compact_storm", "status": "ok"})

            # CHAOS 2: SIGKILL hard crash of shard-1 + restart + WAL recovery
            if not done_kill1 and elapsed >= duration * CHAOS2_AT:
                done_kill1 = True
                print(f"[T+{elapsed:5.1f}s] CHAOS 2: Injecting SIGKILL (kill -9) into shard-1 (:{shard_ports[1]})!")
                set_phase("sigkill")
                try:
                    shards[1].send_signal(signal.SIGKILL)
                    shards[1].wait()
                    time.sleep(2.5)
                    shards[1] = start_shard(shard_dirs[1], shard_ports[1])
                finally:
                    set_phase("steady")
                print(f"[T+{elapsed:5.1f}s] CHAOS 2 RECOVERED: shard-1 restarted via WAL replay!")
                chaos_events.append({"t": round(elapsed, 1), "event": "sigkill_shard_1_wal_recovery", "status": "ok"})

            # CHAOS 3: Live Zero-Downtime 4-Phase Online Shard Rebalancing (3 -> 4 shards!)
            if not done_rebalance and elapsed >= duration * CHAOS3_AT:
                done_rebalance = True
                print(f"[T+{elapsed:5.1f}s] CHAOS 3: Booting shard-3 (:{shard_ports[3]}) & triggering LIVE 3->4 online rebalance!")
                shards[3] = start_shard(shard_dirs[3], shard_ports[3])
                rebal_body = {
                    "shard_id": 3,
                    "endpoints": [f"http://127.0.0.1:{shard_ports[3]}"],
                    "prune_source": True,
                }
                t_rb0 = time.perf_counter()
                set_phase("rebalance")
                try:
                    st, raw = http_req(
                        coord_port, "POST", "/api/v1/cluster/rebalance", rebal_body,
                        timeout=rebalance_timeout,
                    )
                except (socket.timeout, TimeoutError) as e:
                    raise SoakAuditError(
                        f"live rebalance gave no response within {rebalance_timeout:.0f}s "
                        f"({e!r}); Chaos 4, Chaos 5 and the post-rebalance RSS/FD bound cannot run"
                    ) from e
                finally:
                    set_phase("steady")
                rebalance_secs = time.perf_counter() - t_rb0
                if st != 200:
                    raise RuntimeError(f"Live rebalance failed HTTP {st}: {raw.decode('utf-8', 'replace')}")
                rv = json.loads(raw)
                if rv.get("phase") != "COMMITTED":
                    raise SoakAuditError(f"Rebalance did not commit: {rv}")
                plan = post_rebalance_schedule(duration, time.perf_counter() - t_start)
                # Baseline sample for the RSS/FD bound, taken right after the rebalance returned.
                baseline_from = sampler.sample_now()
                print(
                    f"[T+{elapsed:5.1f}s] CHAOS 3 COMMITTED after {rebalance_secs:.1f}s: phase={rv.get('phase')} | "
                    f"traces_migrated={rv.get('traces_migrated')} | source_pruned={rv.get('source_traces_pruned')} | "
                    f"Chaos 4 at T+{plan['chaos4_at']:.1f}s, Chaos 5 at T+{plan['chaos5_at']:.1f}s, end at T+{plan['end_at']:.1f}s"
                )
                chaos_events.append({
                    "t": round(elapsed, 1),
                    "event": "live_online_shard_rebalance_3_to_4",
                    "rebalance_secs": round(rebalance_secs, 1),
                    "traces_migrated": rv.get("traces_migrated"),
                    "source_pruned": rv.get("source_traces_pruned"),
                    "status": "ok",
                })

            # CHAOS 4: SIGKILL hard crash of shard-0 post-rebalance + WAL/rebalance durability recovery!
            if plan is not None and not done_kill2 and elapsed >= plan["chaos4_at"]:
                done_kill2 = True
                print(f"[T+{elapsed:5.1f}s] CHAOS 4: Injecting SIGKILL (kill -9) into shard-0 (:{shard_ports[0]}) post-rebalance!")
                set_phase("sigkill")
                try:
                    shards[0].send_signal(signal.SIGKILL)
                    shards[0].wait()
                    time.sleep(2.5)
                    shards[0] = start_shard(shard_dirs[0], shard_ports[0])
                finally:
                    set_phase("steady")
                print(f"[T+{elapsed:5.1f}s] CHAOS 4 RECOVERED: shard-0 restarted cleanly post-rebalance!")
                chaos_events.append({"t": round(elapsed, 1), "event": "sigkill_shard_0_post_rebalance", "status": "ok"})

            # CHAOS 5: On-Disk Bit-Rot Corruption Scrub Probe (on isolated copy of a live .tseg!)
            if plan is not None and not done_bitrot and elapsed >= plan["chaos5_at"]:
                done_bitrot = True
                http_req(shard_ports[2], "POST", "/api/v1/admin/flush", {})
                if not list((shard_dirs[2] / "segments").glob("*.tseg")):
                    raise SoakAuditError("Bit-rot probe: shard-2 has no .tseg segment to corrupt")
                probe_dir = tmp / "bitrot_probe"
                shutil.copytree(shard_dirs[2], probe_dir)
                probe_segs = list((probe_dir / "segments").glob("*.tseg"))
                if not probe_segs:
                    raise SoakAuditError("Bit-rot probe: the copied data dir has no .tseg segment")
                seg_p = probe_segs[0]
                data = bytearray(seg_p.read_bytes())
                if len(data) <= 64:
                    raise SoakAuditError(
                        f"Bit-rot probe: {seg_p.name} has only {len(data)} bytes, so no bit was flipped"
                    )
                data[len(data) // 2] ^= 0x01  # Flip 1 single bit
                seg_p.write_bytes(data)
                # Start an ephemeral node on the corrupted copy and ask it to scrub.
                probe_port = free_port()
                p_proc = subprocess.Popen(
                    [str(BINARY), "serve", "--data", str(probe_dir), "--bind", f"127.0.0.1:{probe_port}"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                bitrot_how = None
                try:
                    try:
                        wait_ready(probe_port, timeout=8.0)
                    except RuntimeError:
                        # Not ready: detection only if the node exited non-zero (refused to start).
                        rc = p_proc.poll()
                        tail = p_proc.stderr.read()[-300:] if rc is not None else b""
                        bitrot_how = bitrot_probe_refused_start(
                            rc, f"port {probe_port}, stderr tail {tail!r}"
                        )
                    else:
                        try:
                            st_s, raw_s = http_req(probe_port, "POST", "/api/v1/admin/scrub", {})
                        except (OSError, http.client.HTTPException) as e:
                            raise SoakAuditError(f"bit-rot probe scrub request failed: {e!r}") from e
                        if bitrot_scrub_detected(st_s, raw_s):
                            bitrot_how = "scrub reported corruption"
                finally:
                    stop_proc(p_proc)
                if bitrot_how is None:
                    raise SoakAuditError("Bit-rot scrubber MUST detect 1-bit flip in .tseg!")
                print(f"[T+{elapsed:5.1f}s] CHAOS 5 VERIFIED: 1-bit .tseg bit-rot detected ({bitrot_how})")
                chaos_events.append({
                    "t": round(elapsed, 1),
                    "event": "bitrot_1bit_flip_crc32c_detected",
                    "detected_by": bitrot_how,
                    "status": "ok",
                })

            time.sleep(0.2)

        # Final resource sample, then stop the sampler so the audit reads settled sample lists.
        sampler.sample_now()
        sampler.stop()

        # Stop writers & readers cleanly
        stop_evt.set()
        for t in threads:
            t.join(timeout=15)

        # Flush all 4 shards & perform EXACT post-soak durability audit!
        for i in range(4):
            http_req(shard_ports[i], "POST", "/api/v1/admin/flush", {})

        def first_cell_int(raw_bytes: bytes) -> int:
            rows = json.loads(raw_bytes).get("rows", [])
            if not rows:
                return 0
            r0 = rows[0]
            if isinstance(r0, dict):
                return int(next(iter(r0.values())))
            return int(r0[0])

        # Query total span count across all 4 shards via Coordinator AND sum per-shard counts
        st_c, raw_c = http_req(coord_port, "POST", "/api/v1/query", {"sql": "SELECT COUNT(*) FROM spans"})
        if st_c != 200:
            raise SoakAuditError(f"Final coordinator COUNT failed: {raw_c}")
        coord_count = first_cell_int(raw_c)

        per_shard_counts = []
        for i in range(4):
            _, sr = http_req(shard_ports[i], "POST", "/api/v1/query", {"sql": "SELECT COUNT(*) FROM spans"})
            per_shard_counts.append(first_cell_int(sr))

        # Full-set audit: every span_id on every shard (not a sample).
        shard_ids = [fetch_shard_span_ids(shard_ports[i]) for i in range(4)]
        total_acked = len(acked_span_ids)
        audit_checks = []
        figures = audit_durability(acked_span_ids, shard_ids, coord_count)
        audit_checks += [
            "every_acked_span_id_present",
            "no_duplicate_span_ids",
            "coord_count_equals_sum_of_shards",
        ]
        if per_shard_counts != figures["per_shard_counts"]:
            raise SoakAuditError(
                f"per-shard COUNT(*) {per_shard_counts} != enumerated span_id rows {figures['per_shard_counts']}"
            )
        audit_checks.append("per_shard_count_equals_enumerated_span_ids")
        if per_shard_counts[3] <= 0:
            raise SoakAuditError(f"New shard-3 received 0 spans after rebalance: {per_shard_counts}")
        audit_checks.append("shard3_received_spans")

        # Bounded memory & FD growth against the baseline sample taken when the rebalance returned.
        if baseline_from is None:
            raise SoakAuditError("the rebalance never returned, so no post-rebalance baseline exists")
        rss_status, rss_detail = audit_resource_bound(rss_samples, baseline_from)
        fd_status, fd_detail = audit_resource_bound(fd_samples, baseline_from)
        peak_rss = max((v for _, v in rss_samples), default=0.0)
        end_rss = rss_samples[-1][1] if rss_samples else 0.0
        peak_fds = max((v for _, v in fd_samples), default=0)
        end_fds = fd_samples[-1][1] if fd_samples else 0

        checks_run, verdict, exit_code = build_verdict(
            chaos_events,
            audit_checks,
            (rss_status, rss_detail),
            (fd_status, fd_detail),
            lsof_available,
            queries_ok=query_ok,
            query_errors_by_phase=query_errors_by_phase,
            write_errors_by_phase=write_errors_by_phase,
        )

        report = {
            "duration_secs": duration,
            "topology": "3->4 Shards + Live Coordinator (5 OS processes)",
            "acked_batches": acked_batches,
            "acked_spans": total_acked,
            "durable_cluster_spans": coord_count,
            "per_shard_counts": per_shard_counts,
            "lost_acknowledged_spans": figures["lost_acknowledged_spans"],
            "duplicate_span_ids": figures["duplicate_span_ids"],
            "unacknowledged_spans_present": figures["unacknowledged_spans_present"],
            "audited_span_ids": figures["audited_span_ids"],
            "rss_bound": {"status": rss_status, "baseline_from_t": baseline_from, **rss_detail},
            "fd_bound": {"status": fd_status, "baseline_from_t": baseline_from, **fd_detail},
            "lsof_available": lsof_available,
            "rss_samples": len(rss_samples),
            "fd_samples": len(fd_samples),
            "rss_sample_failures": sampler.rss_failures,
            "fd_sample_failures": sampler.fd_failures,
            "sampler_errors": sampler.errors,
            "rebalance_secs": None if rebalance_secs is None else round(rebalance_secs, 1),
            "post_rebalance_schedule": {k: round(v, 1) for k, v in plan.items()},
            "transient_write_errors_during_sigkill": write_errors_by_phase["sigkill"],
            "write_errors_by_phase": dict(write_errors_by_phase),
            "query_errors_by_phase": dict(query_errors_by_phase),
            "query_errors_total": sum(query_errors_by_phase.values()),
            "queries_ok": query_ok,
            "query_p50_ms": round(pct(query_lats, 0.50), 2),
            "query_p95_ms": round(pct(query_lats, 0.95), 2),
            "query_p99_ms": round(pct(query_lats, 0.99), 2),
            "cluster_peak_rss_mib": peak_rss,
            "cluster_end_rss_mib": end_rss,
            "cluster_peak_open_fds": peak_fds,
            "cluster_end_open_fds": end_fds,
            "chaos_events_passed": chaos_events,
            "checks_run": checks_run,
            "verdict": verdict,
        }
        print("\n" + "=" * 84)
        print("ACCELERATED MULTI-NODE SOAK & CHAOS REPORT:")
        print(json.dumps(report, indent=2))
        print("=" * 84)
    finally:
        if sampler is not None:
            sampler.stop()
        stop_proc(coord)
        for s in shards:
            stop_proc(s)
        shutil.rmtree(tmp, ignore_errors=True)
    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
