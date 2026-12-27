#!/usr/bin/env python3
"""
TrajectDB v0.5.0 — FutureAGI Production ClickHouse Schema & Real Query Dry-Run (1x / 10x / 100x)
==================================================================================================
SAFETY GUARANTEE:
  - Sends ZERO traffic to live production ClickHouse!
  - Faithfully models FutureAGI's production ClickHouse v2 schema (`002_spans_v2.sql`,
    `011_eval_logger_v2.sql`, `015_traces_and_trace_dict.sql`, `017_end_users.sql`,
    `018_trace_sessions.sql`, `022_attr_value_bloom_indexes.sql`,
    `023_attr_value_ngram_index.sql`, `028_trajectory_items.sql`) and scales locally
    across 1x (50,000 spans), 10x (500,000 spans), and 100x (5,000,000 spans!).
  - Optional `--prod-sample-jsonl <file>` flag lets an SRE safely export a tiny read-only
    bounded sample from ClickHouse:
      clickhouse-client --query="SELECT * FROM spans LIMIT 1000 FORMAT JSONEachRow
        SETTINGS max_execution_time=3, max_bytes_to_read=50000000" > sample.jsonl
    and blend its custom `attrs_string` attributes onto the local synthetic workload with zero ongoing production load.

Verifies ALL 15 FutureAGI Production Query Classes (SQL query cache explicitly bypassed!):
  Q1.  Global Paginated Span List (`ORDER BY start_ns DESC LIMIT 50`)          [Segment-Order Top-K]
  Q2.  Single-Tenant Paginated Span List (`WHERE project_id=... ORDER BY ...`) [project_bloom + Top-K]
  Q3.  Deep Offset Pagination (`OFFSET 200 LIMIT 50`)                          [Bounded O(K) Heap]
  Q4.  Exact Custom Attribute Search (`attributes->'customer.tier' = ...`)     [CH 022 attr_val_bloom]
  Q5.  Nested Numeric Attr + Cost Range (`gen_ai.request.temperature > 0.7`)   [ALP Float + SIMD]
  Q6.  Substring Attr Value Search (`customer.email ILIKE '%@hyperquantum%'`)  [CH 023 ngrambf_v1]
  Q7.  Exact End-User Search (`WHERE user_id = '...'`)                         [Split-Block user_bloom]
  Q8.  Substring End-User Search (`WHERE user_id ILIKE '%needle_user_42%'`)    [trigram_bloom + Dict ILIKE]
  Q9.  Substring Span Name Search (`WHERE name ILIKE '%stripe_checkout%'`)     [trigram_bloom + Late Mat]
  Q10. Multi-Value `IN (...)` Tenant Dashboard (`GROUP BY model`)              [SIMD IN + L1 Flat Array]
  Q11. Global Analytical Rollup across ALL spans (`GROUP BY model`)            [AVX2/NEON SIMD]
  Q12. Global O(1) Metadata KPI (`COUNT(*), MIN/MAX(cost_usd, duration_ms)`)   [O(1) ZoneMap]
  Q13. Single Trace Tree Reconstruction (`GET /api/v1/traces/<id>/tree`)       [trace_bloom + RG prune]
  Q14. Late-Arriving Eval/Score Aggregation (`FROM scores GROUP BY name`)      [Mutable Eval LSM, 0 FINAL]
  Q15. UI Filter-Picker Autocomplete + ClickHouse HTTP Drop-In + Tenant RLS

Run:
  cargo build --locked --release
  python3 deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py
"""

import argparse
import concurrent.futures
import http.client
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "target" / "release" / "trajectdb"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def rss_mb(pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
        return int(out) / 1024.0
    except Exception:
        return 0.0


def wait_ready(port: int, timeout: float = 30.0):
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
    raise RuntimeError(f"TrajectDB on port {port} failed to become ready within {timeout}s")


def http_req(port: int, method: str, path: str, body=None, headers=None, timeout: float = 180.0):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else body
    c.request(method, path, body=payload, headers=hdrs)
    r = c.getresponse()
    raw = r.read()
    c.close()
    if r.status >= 400:
        raise RuntimeError(f"{method} {path} -> HTTP {r.status}: {raw.decode('utf-8', 'replace')[:400]}")
    return r.status, raw


def start_server(data_dir: Path, http_port: int):
    cmd = [
        str(BINARY),
        "serve",
        "--data", str(data_dir),
        "--bind", f"127.0.0.1:{http_port}",
        "--workers", "32",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_ready(http_port)
    except Exception:
        stop_server(proc)
        err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        raise RuntimeError(f"TrajectDB failed to start: {err}")
    return proc


def stop_server(proc: subprocess.Popen):
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _extract_first_int(rows: list) -> int:
    if not rows:
        return 0
    r0 = rows[0]
    val = next(iter(r0.values())) if isinstance(r0, dict) else r0[0]
    return int(val)


def _assert_exact_count(rows: list, expected: int, qid: str) -> None:
    got = _extract_first_int(rows)
    assert got == expected, f"{qid}: expected COUNT(*) == {expected}, got {got}"


def _assert_positive_count(rows: list, qid: str) -> None:
    got = _extract_first_int(rows)
    assert got > 0, f"{qid}: expected COUNT(*) > 0, got {got}"


def _assert_contains(rows: list, needle: str, qid: str) -> None:
    dumped = json.dumps(rows)
    assert needle in dumped, f"{qid}: expected needle {needle!r} in rows, got {dumped[:200]}"


def parse_scales(scales_arg: str, tier_defs: dict) -> list[str]:
    tokens = [s.strip() for s in scales_arg.split(",") if s.strip()]
    if not tokens:
        raise ValueError(f"--scales must specify at least one tier from {list(tier_defs)}")
    unknown = [t for t in tokens if t not in tier_defs]
    if unknown:
        raise ValueError(f"Unknown --scales value(s): {unknown}; valid values: {list(tier_defs)}")
    return tokens


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


RESERVED_SAMPLE_ATTR_KEYS = frozenset(
    {
        "project_id",
        "org_id",
        "fi.usage.scope",
        "fi.cost.kind",
        "gen_ai.request.model",
        "gen_ai.request.temperature",
        "customer",
        "service.name",
    }
)


def blend_sample_attributes(attrs: dict, sample_row: dict, limit: int = 6) -> None:
    """Blend custom string attributes from a sample row without overwriting reserved generator keys."""
    raw_attrs = sample_row.get("attrs_string")
    if not isinstance(raw_attrs, dict):
        return
    added = 0
    for k, v in raw_attrs.items():
        ks = str(k)
        if ks in RESERVED_SAMPLE_ATTR_KEYS or ks.startswith("customer."):
            continue
        attrs[ks] = str(v)
        added += 1
        if added >= limit:
            break


def load_prod_sample(path: Path | None) -> list[dict]:
    if path is None:
        return []
    rows = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict) and isinstance(obj.get("attrs_string"), dict) and obj["attrs_string"]:
                rows.append(obj)
                if len(rows) >= 2000:
                    break
    if not rows:
        raise ValueError(
            f"--prod-sample-jsonl {path} contained no JSON objects with a non-empty 'attrs_string' dict"
        )
    return rows


def run_tier(label: str, total_spans: int, num_projects: int, num_scores: int, sample_rows: list[dict]) -> dict:
    print("\n" + "=" * 86)
    print(f"TIER {label}: {total_spans:,} SPANS | {num_projects:,} PROJECTS | {num_scores:,} LATE EVAL SCORES")
    print("=" * 86)

    tmp = Path(tempfile.mkdtemp(prefix=f"tdb_dryrun_{label}_"))
    port = free_port()
    proc = start_server(tmp / "db", port)
    peak_rss = rss_mb(proc.pid)

    try:
        writers = 16
        batch_size = 500
        batches_total = total_spans // batch_size
        batches_per_writer = batches_total // writers
        actual_spans = writers * batches_per_writer * batch_size

        models = ["claude-4-sonnet", "gpt-5", "gemini-2.5-pro", "deepseek-r1", "llama-4-maverick", "o3-mini"]
        providers = ["anthropic", "openai", "google", "deepseek", "meta", "openai"]
        agents = ["SupportRouter", "BillingAgent", "CodeReviewer", "RagSynthesizer", "SqlAnalyst", "VoiceConcierge"]
        tools = ["stripe_charge", "kb_search", "sql_query", "ticket_update", ""]
        statuses = ["OK", "OK", "OK", "OK", "OK", "OK", "OK", "OK", "OK", "ERROR"]
        regions = ["us-east-1", "us-west-2", "eu-central-1", "ap-south-1"]
        tiers = ["free", "pro", "team", "enterprise"]

        # Deterministic needle indices planted deep inside the dataset so we can assert 100% recall!
        target_proj = f"proj_{min(42, num_projects - 1):04d}"
        needle_gidx_vip = (actual_spans // 3) + 17
        needle_gidx_email = (actual_spans // 2) + 31
        needle_gidx_user = (actual_spans * 2 // 3) + 43
        needle_gidx_name = (actual_spans * 3 // 4) + 59
        exact_user_id = "end_user_004219"

        base_ns = 1_760_000_000_000_000_000

        def writer_worker(wid: int):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=180)
            sent = 0
            raw_bytes = 0
            kept_tids = []
            for b in range(batches_per_writer):
                batch_base = (wid * batches_per_writer + b) * batch_size
                spans = []
                for j in range(batch_size):
                    gidx = batch_base + j
                    m_i = gidx % len(models)
                    trace_num = gidx // 5
                    tid = f"{trace_num + 1:032x}"
                    sid = f"{gidx + 1:016x}"
                    step = gidx % 5
                    p_idx = (trace_num % num_projects)
                    proj = f"proj_{p_idx:04d}"
                    org = f"org_{p_idx // 5:04d}"
                    uid = f"end_user_{(trace_num % max(1000, num_projects * 100)):06d}"
                    sess = f"sess_{trace_num // 2:07d}"
                    name = f"gen_ai.chat.{agents[gidx % len(agents)]}"
                    tier = tiers[gidx % len(tiers)]
                    email = f"u{gidx % 20000}@cust{p_idx % 200}.example.com"
                    temp = 0.2 + (gidx % 8) * 0.1  # 0.2 .. 0.9

                    # Plant deterministic production-search needles at known global offsets
                    if gidx == needle_gidx_vip:
                        proj = target_proj
                        tier = "enterprise_vip"
                    elif gidx == needle_gidx_email:
                        proj = target_proj
                        email = "vp.eng@hyperquantum-labs.io"
                    elif gidx == needle_gidx_user:
                        proj = target_proj
                        uid = "alice_needle_user_42_prod"
                    elif gidx == needle_gidx_name:
                        proj = target_proj
                        name = "stripe_checkout_webhook_v2"
                    elif gidx == 100:
                        proj = target_proj
                        uid = exact_user_id

                    # Monotonically advancing start_ns so chronological segments match real prod streams
                    st = base_ns + gidx * 10_000_000  # 10ms cadence
                    dur_ns = (35 + (gidx % 750)) * 1_000_000
                    cost = round(0.0005 * ((gidx % 40) + 1), 6)

                    attrs = {
                        "project_id": proj,
                        "org_id": org,
                        "fi.usage.scope": "turn",
                        "fi.cost.kind": "provider_reported",
                        "gen_ai.request.model": models[m_i],
                        "gen_ai.request.temperature": round(temp, 2),
                        "customer": {
                            "tier": tier,
                            "region": regions[gidx % len(regions)],
                            "email": email,
                        },
                        "service.name": f"agent-svc-{p_idx % 12}",
                    }
                    # Blend custom attributes from sample without overwriting reserved generator keys
                    if sample_rows:
                        sr = sample_rows[gidx % len(sample_rows)]
                        blend_sample_attributes(attrs, sr, limit=6)

                    sp = {
                        "trace_id": tid,
                        "span_id": sid,
                        "name": name,
                        "kind": "LLM" if step % 2 == 0 else "TOOL",
                        "start_ns": st,
                        "end_ns": st + dur_ns,
                        "status": statuses[gidx % len(statuses)],
                        "model": models[m_i],
                        "provider": providers[m_i],
                        "agent_name": agents[gidx % len(agents)],
                        "tool_name": tools[gidx % len(tools)] if step % 2 == 1 else "",
                        "user_id": uid,
                        "session_id": sess,
                        "conversation_id": sess,
                        "input_tokens": 180 + (gidx % 1200),
                        "output_tokens": 60 + (gidx % 400),
                        "cost_usd": cost,
                        "step_index": step,
                        "attributes": attrs,
                    }
                    spans.append(sp)
                    if b == 1 and j < 3:
                        kept_tids.append((tid, sid))

                payload = json.dumps({"spans": spans}).encode("utf-8")
                raw_bytes += len(payload)
                conn.request("POST", "/api/v1/spans", body=payload, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                resp.read()
                if resp.status >= 400:
                    raise RuntimeError(f"Ingest HTTP {resp.status}")
                sent += len(spans)
            conn.close()
            return sent, raw_bytes, kept_tids

        t0 = time.perf_counter()
        sample_tids: list[tuple[str, str]] = []
        total_raw_bytes = 0
        total_sent_spans = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=writers) as ex:
            futs = [ex.submit(writer_worker, w) for w in range(writers)]
            while any(not f.done() for f in futs):
                peak_rss = max(peak_rss, rss_mb(proc.pid))
                time.sleep(0.25)
            for f in futs:
                s_cnt, rb, kt = f.result()
                total_sent_spans += s_cnt
                total_raw_bytes += rb
                sample_tids.extend(kt)
        assert total_sent_spans == actual_spans, f"sent {total_sent_spans} != planned {actual_spans}"
        ingest_s = time.perf_counter() - t0
        ingest_rate = total_sent_spans / ingest_s

        # Ingest late-arriving eval scores (Mutable LWW Eval LSM — ZERO ClickHouse FINAL!)
        eval_metrics = ["hallucination", "faithfulness", "toxicity", "tool_accuracy", "latency_sla"]
        score_batch_size = 500
        t_sc = time.perf_counter()
        for off in range(0, num_scores, score_batch_size):
            n_b = min(score_batch_size, num_scores - off)
            sc_list = []
            for k in range(n_b):
                idx = off + k
                tid, sid = sample_tids[idx % len(sample_tids)]
                sc_list.append({
                    "score_id": f"sc_{idx:07d}",
                    "trace_id": tid,
                    "span_id": sid,
                    "name": eval_metrics[idx % len(eval_metrics)],
                    "value_num": round(0.55 + ((idx % 45) * 0.01), 3),
                    "source": "llm_judge",
                })
            http_req(port, "POST", "/api/v1/scores", {"scores": sc_list})
        score_s = time.perf_counter() - t_sc

        # Flush memtables -> immutable `.tseg` segments with ALP + Split-Block Bloom + Trigram/AttrVal Skip!
        t_fl = time.perf_counter()
        http_req(port, "POST", "/api/v1/admin/flush", {})
        flush_s = time.perf_counter() - t_fl
        peak_rss = max(peak_rss, rss_mb(proc.pid))

        _, stats_raw = http_req(port, "GET", "/api/v1/stats")
        stats = json.loads(stats_raw)
        seg_bytes = dir_size_bytes(tmp / "db" / "segments") + dir_size_bytes(tmp / "db" / "merkle")
        disk_bytes = dir_size_bytes(tmp / "db")
        seg_mib = seg_bytes / (1024 * 1024)
        disk_mib = disk_bytes / (1024 * 1024)
        raw_mib = total_raw_bytes / (1024 * 1024)
        bytes_per_span = seg_bytes / actual_spans
        comp_ratio = total_raw_bytes / max(seg_bytes, 1)

        print(f"  Ingest       : {actual_spans:,} spans in {ingest_s:.2f}s ({ingest_rate:,.0f} spans/sec | {raw_mib/ingest_s:.1f} MiB/s JSON)")
        print(f"  Eval Scores  : {num_scores:,} scores in {score_s:.2f}s (Mutable Eval LSM, zero FINAL)")
        print(f"  Flush        : {flush_s:.2f}s | Segments={stats.get('columnar_segments')} | mmap={stats.get('mmap_segments')} | hw_crc32c={stats.get('hw_crc32c')}")
        print(f"  Storage      : {seg_mib:.2f} MiB columnar `.tseg` ({comp_ratio:.1f}x vs {raw_mib:.1f} MiB JSON, {bytes_per_span:.1f} B/span) | {disk_mib:.2f} MiB incl. WAL")
        print(f"  Peak RSS     : {peak_rss:.1f} MiB (after ingest + flush)")

        # Run ALL 15 FutureAGI Production Query Classes (SQL cache bypassed via unique `-- r{i}`!)
        def run_sql_bench(
            qid: str,
            desc: str,
            sql: str,
            min_rows: int,
            iters: int = 9,
            headers: dict | None = None,
            exact_rows: int | None = None,
            validate_rows=None,
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=180)
            hdrs = {"Content-Type": "application/json"}
            if headers:
                hdrs.update(headers)
            lats = []
            cold = 0.0
            last_res = None
            for i in range(iters):
                q = f"{sql} -- {qid}_{i}"
                body = json.dumps({"sql": q}).encode("utf-8")
                t1 = time.perf_counter()
                conn.request("POST", "/api/v1/query", body=body, headers=hdrs)
                resp = conn.getresponse()
                raw = resp.read()
                dt = (time.perf_counter() - t1) * 1000.0
                if resp.status >= 400:
                    raise RuntimeError(f"{qid} failed HTTP {resp.status}: {raw.decode('utf-8','replace')[:300]}")
                res = json.loads(raw)
                if i == 0:
                    cold = dt
                else:
                    lats.append(dt)
                last_res = res
            conn.close()
            rows = last_res.get("rows", [])
            assert len(rows) >= min_rows, f"{qid} ({desc}) expected >= {min_rows} rows, got {len(rows)}"
            if exact_rows is not None:
                assert len(rows) == exact_rows, f"{qid} ({desc}) expected == {exact_rows} rows, got {len(rows)}"
            if validate_rows is not None:
                validate_rows(rows)
            p50 = pct(lats, 0.50)
            p99 = pct(lats, 0.99)
            pruned = last_res.get("segments_pruned", 0)
            scanned = last_res.get("segments_scanned", 0)
            tot_s = pruned + scanned
            prune_pct = (100.0 * pruned / tot_s) if tot_s > 0 else 0.0
            print(
                f"  {qid:<4} {desc:<44} | cold={cold:6.2f}ms | p50={p50:6.2f}ms | p99={p99:6.2f}ms | "
                f"pruned={pruned:>3}/{tot_s:<3} ({prune_pct:5.1f}%) | rows={len(rows)}"
            )
            return {
                "qid": qid,
                "desc": desc,
                "cold_ms": round(cold, 2),
                "p50_ms": round(p50, 2),
                "p99_ms": round(p99, 2),
                "pruned": pruned,
                "scanned": scanned,
                "prune_pct": round(prune_pct, 1),
                "rows": len(rows),
            }

        print("\n  --- ALL 22 FUTUREAGI PRODUCTION QUERY CLASSES (SQL CACHE BYPASSED) ---")
        q_results = []
        q_results.append(run_sql_bench(
            "Q1", "Global Paginated List (Top-50 DESC)",
            "SELECT trace_id, span_id, user_id, model, cost_usd, duration_ms, start_ns FROM spans ORDER BY start_ns DESC LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            "Q2", f"Tenant Paginated List ({target_proj} Top-50)",
            f"SELECT trace_id, span_id, user_id, model, cost_usd, start_ns FROM spans WHERE project_id = '{target_proj}' ORDER BY start_ns DESC LIMIT 50",
            50,
        ))
        q_results.append(run_sql_bench(
            "Q3", "Deep Pagination (OFFSET 200 LIMIT 50)",
            f"SELECT trace_id, span_id, model, start_ns FROM spans WHERE project_id = '{target_proj}' ORDER BY start_ns DESC LIMIT 50 OFFSET 200",
            50,
        ))
        q_results.append(run_sql_bench(
            "Q4", "Attr Exact Value (CH 022 attr_val_bloom)",
            f"SELECT trace_id, user_id, attributes->'customer.tier' FROM spans WHERE project_id = '{target_proj}' AND attributes->'customer.tier' = 'enterprise_vip'",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_contains(rs, "enterprise_vip", "Q4"),
        ))
        q_results.append(run_sql_bench(
            "Q5", "Nested Numeric Attr + Cost (ALP+SIMD)",
            f"SELECT COUNT(*), SUM(cost_usd), AVG(duration_ms) FROM spans WHERE project_id = '{target_proj}' AND attributes->'gen_ai.request.temperature' > 0.7 AND cost_usd > 0.005",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_positive_count(rs, "Q5"),
        ))
        q_results.append(run_sql_bench(
            "Q6", "Attr Substring ILIKE (CH 023 ngrambf)",
            "SELECT trace_id, user_id, attributes->'customer.email' FROM spans WHERE attributes->'customer.email' ILIKE '%hyperquantum-labs%'",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_contains(rs, "hyperquantum-labs.io", "Q6"),
        ))
        q_results.append(run_sql_bench(
            "Q7", "Exact End-User Search (user_bloom)",
            f"SELECT trace_id, span_id, user_id, model, cost_usd FROM spans WHERE user_id = '{exact_user_id}' LIMIT 50",
            1,
            validate_rows=lambda rs: _assert_contains(rs, exact_user_id, "Q7"),
        ))
        q_results.append(run_sql_bench(
            "Q8", "Substring End-User ILIKE (trigram)",
            "SELECT trace_id, user_id, model FROM spans WHERE user_id ILIKE '%needle_user_42%'",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_contains(rs, "alice_needle_user_42_prod", "Q8"),
        ))
        q_results.append(run_sql_bench(
            "Q9", "Substring Span Name ILIKE (trigram)",
            "SELECT trace_id, name, model, cost_usd FROM spans WHERE name ILIKE '%stripe_checkout_webhook%'",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_contains(rs, "stripe_checkout_webhook_v2", "Q9"),
        ))
        q_results.append(run_sql_bench(
            "Q10", "Multi-Model IN (...) Tenant GROUP BY",
            f"SELECT model, COUNT(*), SUM(cost_usd), AVG(duration_ms) FROM spans WHERE project_id = '{target_proj}' AND model IN ('claude-4-sonnet', 'gpt-5') AND status = 'OK' GROUP BY model",
            2,
            exact_rows=2,
        ))
        q_results.append(run_sql_bench(
            "Q11", f"Global {actual_spans//1000}k-Span Rollup GROUP BY model",
            "SELECT model, COUNT(*), SUM(cost_usd), AVG(duration_ms), SUM(input_tokens) FROM spans GROUP BY model",
            6,
            exact_rows=6,
        ))
        q_results.append(run_sql_bench(
            "Q12", f"Global {actual_spans//1000}k-Span O(1) Metadata KPI",
            "SELECT COUNT(*), MIN(cost_usd), MAX(cost_usd), MAX(duration_ms) FROM spans",
            1,
            exact_rows=1,
            validate_rows=lambda rs: _assert_exact_count(rs, total_sent_spans, "Q12"),
        ))

        # Q13: Trace tree reconstruction over full dataset (each generated trace has 5 spans)
        t_tid = sample_tids[0][0]
        tree_lats = []
        for _ in range(7):
            t1 = time.perf_counter()
            _, traw = http_req(port, "GET", f"/api/v1/traces/{t_tid}/tree")
            tree_lats.append((time.perf_counter() - t1) * 1000.0)
            tdoc = json.loads(traw)
            assert tdoc.get("span_count", 0) == 5, f"Q13 expected 5 spans in trace {t_tid}, got {tdoc.get('span_count')}"
        print(
            f"  {'Q13':<4} {'Single Trace Tree Reconstruction':<44} | cold={tree_lats[0]:6.2f}ms | "
            f"p50={pct(tree_lats[1:],0.5):6.2f}ms | p99={pct(tree_lats[1:],0.99):6.2f}ms | span_count={tdoc.get('span_count')}"
        )
        q_results.append({
            "qid": "Q13",
            "desc": "Single Trace Tree Reconstruction",
            "cold_ms": round(tree_lats[0], 2),
            "p50_ms": round(pct(tree_lats[1:], 0.5), 2),
            "p99_ms": round(pct(tree_lats[1:], 0.99), 2),
        })

        # Q14: Late-arriving Eval/Score aggregation (Eval LSM — zero FINAL!)
        q_results.append(run_sql_bench(
            "Q14", "Late Eval Scores Rollup (Eval LSM)",
            "SELECT name, COUNT(*), AVG(value_num) FROM scores GROUP BY name",
            5,
        ))

        # Q15: UI Autocomplete + ClickHouse HTTP Drop-In + Tenant RLS isolation check
        t1 = time.perf_counter()
        _, ac_raw = http_req(port, "GET", "/api/v1/autocomplete?prefix=customer.&limit=10")
        ac_ms = (time.perf_counter() - t1) * 1000.0
        ac_doc = json.loads(ac_raw)

        ch_sql = urllib.parse.quote(
            f"SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS spend FROM spans WHERE project_id = '{target_proj}' GROUP BY model FORMAT JSONEachRow"
        )
        t2 = time.perf_counter()
        _, ch_raw = http_req(port, "GET", f"/?query={ch_sql}")
        ch_ms = (time.perf_counter() - t2) * 1000.0
        ch_lines = [ln for ln in ch_raw.decode("utf-8").splitlines() if ln.strip()]
        assert len(ch_lines) >= 1, "ClickHouse HTTP JSONEachRow returned 0 rows"

        # Verify RLS isolation: bootstrap superuser, create a tenant-scoped role & policy, ensure 0 leaks
        admin_hdrs = {"Authorization": "Bearer bench_admin_key"}
        http_req(port, "POST", "/api/v1/query", {"sql": "CREATE ROLE bench_admin SUPERUSER API_KEY 'bench_admin_key'"})
        http_req(port, "POST", "/api/v1/query", {"sql": "CREATE ROLE rls_tenant_42 API_KEY 'rls_key_42'"}, headers=admin_hdrs)
        http_req(port, "POST", "/api/v1/query", {"sql": "GRANT SELECT ON spans TO rls_tenant_42"}, headers=admin_hdrs)
        http_req(port, "POST", "/api/v1/query", {"sql": "GRANT SELECT ON traces TO rls_tenant_42"}, headers=admin_hdrs)
        http_req(port, "POST", "/api/v1/query", {"sql": "GRANT SELECT ON users TO rls_tenant_42"}, headers=admin_hdrs)
        http_req(port, "POST", "/api/v1/query", {
            "sql": f"CREATE POLICY pol_42 ON spans FOR rls_tenant_42 USING (project_id = '{target_proj}')"
        }, headers=admin_hdrs)
        t3 = time.perf_counter()
        _, rls_raw = http_req(
            port, "POST", "/api/v1/query",
            {"sql": "SELECT COUNT(*) FROM spans WHERE project_id = 'proj_0000'"},
            headers={"Authorization": "Bearer rls_key_42"},
        )
        rls_ms = (time.perf_counter() - t3) * 1000.0
        rls_rows = json.loads(rls_raw).get("rows", [])
        if not rls_rows:
            leaked = 0
        elif isinstance(rls_rows[0], dict):
            leaked = int(next(iter(rls_rows[0].values())))
        else:
            leaked = int(rls_rows[0][0])
        if target_proj != "proj_0000":
            assert leaked == 0, f"RLS VIOLATION: tenant 42 saw {leaked} rows of proj_0000!"

        print(
            f"  {'Q15':<4} {'Autocomplete + CH HTTP + Tenant RLS':<44} | ac={ac_ms:5.2f}ms | "
            f"ch_http={ch_ms:5.2f}ms ({len(ch_lines)} rows) | rls={rls_ms:5.2f}ms (leaks={leaked})"
        )

        # Q16–Q22: v0.6.0 Frontier-Lab Production Parity Queries (Multi-Series Graphs, Histograms,
        # Columnar Traces/Users/Sessions, Eval Semi-Joins, Regex/Any-Attr, Instant Attr Values, Clustering!)
        q_results.append(run_sql_bench(
            "Q16", "Hourly Multi-Series Graph (exact distinct+P95+Err%)",
            (
                f"SELECT toStartOfHour(start_ns) AS hr, model, COUNT(*) AS spans, "
                f"COUNT(DISTINCT trace_id) AS traces, COUNT(DISTINCT user_id) AS dau, "
                f"P50(duration_ms) AS p50, P95(duration_ms) AS p95, "
                f"COUNT_IF(status = 'ERROR') * 100.0 / COUNT(*) AS err_rate, SUM(cost_usd) AS spend "
                f"FROM spans WHERE project_id = '{target_proj}' GROUP BY hr, model ORDER BY hr ASC, spans DESC"
            ),
            1,
            iters=7,
            headers=admin_hdrs,
        ))
        q_results.append(run_sql_bench(
            "Q17", "Latency Histogram (WIDTH_BUCKET 10 bins)",
            (
                f"SELECT WIDTH_BUCKET(duration_ms, 0, 1000, 10) AS bucket, COUNT(*) AS cnt "
                f"FROM spans WHERE project_id = '{target_proj}' GROUP BY 1 ORDER BY 1 ASC"
            ),
            1,
            iters=7,
            headers=admin_hdrs,
        ))
        q_results.append(run_sql_bench(
            "Q18", "Linear Regex (~*) + Global ANY_ATTR_CONTAINS",
            "SELECT trace_id, user_id, attributes->>'customer.email' FROM spans WHERE attributes->>'customer.email' ~* 'hyperquantum-labs' AND ANY_ATTR_CONTAINS('hyperquantum-labs')",
            1,
            iters=7,
            headers=admin_hdrs,
        ))
        q_results.append(run_sql_bench(
            "Q19", "Eval Semi-Join Filter (Bloom-pruned IN)",
            "SELECT trace_id, user_id, cost_usd FROM traces WHERE trace_id IN (SELECT trace_id FROM scores WHERE score_name = 'hallucination' AND value_num < 0.65) LIMIT 50",
            1,
            iters=7,
            headers=admin_hdrs,
        ))
        # Tenant-scoped Columnar Traces & Users Rollups under RLS!
        def run_rls_sql_bench(qid: str, desc: str, sql: str, min_rows: int, iters: int = 7):
            lats = []
            cold = 0.0
            last_res = None
            for i in range(iters):
                q = f"{sql} -- {qid}_{i}"
                t1 = time.perf_counter()
                _, raw = http_req(
                    port, "POST", "/api/v1/query", {"sql": q},
                    headers={"Authorization": "Bearer rls_key_42"},
                )
                dt = (time.perf_counter() - t1) * 1000.0
                res = json.loads(raw)
                if i == 0:
                    cold = dt
                else:
                    lats.append(dt)
                last_res = res
            rows = last_res.get("rows", [])
            assert len(rows) >= min_rows, f"{qid} ({desc}) expected >= {min_rows} rows, got {len(rows)}"
            p50 = pct(lats, 0.50)
            p99 = pct(lats, 0.99)
            print(f"  {qid:<4} {desc:<44} | cold={cold:6.2f}ms | p50={p50:6.2f}ms | p99={p99:6.2f}ms | rows={len(rows)}")
            return {"qid": qid, "desc": desc, "cold_ms": round(cold, 2), "p50_ms": round(p50, 2), "p99_ms": round(p99, 2), "rows": len(rows)}

        _, t_allow_raw = http_req(
            port,
            "POST",
            "/api/v1/query",
            {"sql": f"SELECT DISTINCT trace_id FROM spans WHERE project_id = '{target_proj}' AND attributes->'customer.tier' = 'enterprise_vip'"},
            headers=admin_hdrs,
        )
        allowed_vip_tids = {
            (r["trace_id"] if isinstance(r, dict) else r[0])
            for r in json.loads(t_allow_raw).get("rows", [])
        }
        _, u_allow_raw = http_req(
            port,
            "POST",
            "/api/v1/query",
            {"sql": f"SELECT DISTINCT user_id FROM spans WHERE project_id = '{target_proj}'"},
            headers=admin_hdrs,
        )
        allowed_tenant_uids = {
            (r["user_id"] if isinstance(r, dict) else r[0])
            for r in json.loads(u_allow_raw).get("rows", [])
        }

        q20_res = run_rls_sql_bench(
            "Q20", "Columnar Traces + Child-Attr Filter (RLS)",
            "SELECT trace_id, user_id, span_count, cost_usd, start_ns, end_ns FROM traces WHERE attributes->'customer.tier' = 'enterprise_vip' ORDER BY start_ns DESC LIMIT 50",
            1,
        )
        _, q20_check_raw = http_req(
            port,
            "POST",
            "/api/v1/query",
            {"sql": "SELECT trace_id FROM traces WHERE attributes->'customer.tier' = 'enterprise_vip' LIMIT 50"},
            headers={"Authorization": "Bearer rls_key_42"},
        )
        q20_tids = {
            (r["trace_id"] if isinstance(r, dict) else r[0])
            for r in json.loads(q20_check_raw).get("rows", [])
        }
        assert q20_tids and q20_tids.issubset(allowed_vip_tids), (
            f"Q20 RLS tenant isolation violation: returned {q20_tids - allowed_vip_tids}"
        )
        q_results.append(q20_res)

        q21_res = run_rls_sql_bench(
            "Q21", "Columnar Users Rollup Top-20 Spend (RLS)",
            "SELECT user_id, trace_count, session_count, span_count, total_cost_usd FROM users ORDER BY total_cost_usd DESC LIMIT 20",
            1,
        )
        _, q21_check_raw = http_req(
            port,
            "POST",
            "/api/v1/query",
            {"sql": "SELECT user_id FROM users ORDER BY total_cost_usd DESC LIMIT 20"},
            headers={"Authorization": "Bearer rls_key_42"},
        )
        q21_uids = {
            (r["user_id"] if isinstance(r, dict) else r[0])
            for r in json.loads(q21_check_raw).get("rows", [])
        }
        assert q21_uids and q21_uids.issubset(allowed_tenant_uids), (
            f"Q21 RLS tenant isolation violation: returned {q21_uids - allowed_tenant_uids}"
        )
        q_results.append(q21_res)

        # Q22: Instant O(dict_len) Attribute Values Autocomplete + Tenant-Safe Clustering!
        av_lats = []
        for _ in range(7):
            t1 = time.perf_counter()
            _, av_raw = http_req(
                port, "GET", "/api/v1/attributes/values?key=customer.tier&prefix=ent&limit=20",
                headers={"Authorization": "Bearer rls_key_42"},
            )
            av_lats.append((time.perf_counter() - t1) * 1000.0)
            av_doc = json.loads(av_raw)
            assert "enterprise_vip" in av_doc.get("values", []), f"Q22 attr values missing enterprise_vip: {av_doc}"

        t_cl = time.perf_counter()
        _, cl_raw = http_req(
            port, "POST", "/api/v1/cluster",
            {"entity": "failures", "k": 4},
            headers={"Authorization": "Bearer rls_key_42"},
        )
        cl_ms = (time.perf_counter() - t_cl) * 1000.0
        cl_doc = json.loads(cl_raw)
        cl_cnt = len(cl_doc.get("clusters", []))
        assert cl_cnt >= 1, f"Q22 clustering returned 0 clusters: {cl_doc}"
        print(
            f"  {'Q22':<4} {'Attr Values Dict + RLS Semantic Clustering':<44} | "
            f"attr_vals_p50={pct(av_lats[1:],0.5):5.2f}ms | cluster={cl_ms:6.2f}ms ({cl_cnt} clusters)"
        )
        q_results.append({
            "qid": "Q22",
            "desc": "Attr Values Dict + RLS Semantic Clustering",
            "attr_vals_p50_ms": round(pct(av_lats[1:], 0.5), 2),
            "cluster_ms": round(cl_ms, 2),
            "clusters": cl_cnt,
        })

        peak_rss = max(peak_rss, rss_mb(proc.pid))
        print(f"  Final Peak RSS: {peak_rss:.1f} MiB | AC keys={len(ac_doc.get('suggestions', ac_doc.get('attributes', [])))}")

        return {
            "tier": label,
            "spans": actual_spans,
            "projects": num_projects,
            "scores": num_scores,
            "ingest_s": round(ingest_s, 2),
            "ingest_spans_per_sec": round(ingest_rate, 1),
            "flush_s": round(flush_s, 2),
            "disk_mib": round(disk_mib, 2),
            "raw_json_mib": round(raw_mib, 2),
            "compression_ratio": round(comp_ratio, 2),
            "bytes_per_span": round(bytes_per_span, 1),
            "peak_rss_mib": round(peak_rss, 1),
            "segments": stats.get("columnar_segments"),
            "queries": q_results,
            "autocomplete_ms": round(ac_ms, 2),
            "ch_http_ms": round(ch_ms, 2),
            "rls_ms": round(rls_ms, 2),
            "rls_leaks": leaked,
        }
    finally:
        stop_server(proc)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="FutureAGI Prod ClickHouse 1x/10x/100x Dry-Run")
    ap.add_argument("--scales", default="1x,10x,100x", help="Comma-separated scales to run (1x,10x,100x)")
    ap.add_argument("--prod-sample-jsonl", type=Path, default=None, help="Optional safe read-only prod JSONL sample")
    args = ap.parse_args()

    if not BINARY.exists():
        print(f"ERROR: Release binary not found at {BINARY}. Run `cargo build --locked --release` first.")
        sys.exit(1)

    sample_rows = load_prod_sample(args.prod_sample_jsonl)
    print(f"TrajectDB v0.6.0 Production ClickHouse Dry-Run | Host: {platform.machine()} / {os.cpu_count()} CPUs")
    if sample_rows:
        print(f"Loaded {len(sample_rows)} rows from local prod sample: {args.prod_sample_jsonl} (0 live prod queries!)")
    else:
        print("Mode: 100% Local FutureAGI CH v2 Schema Replay (0 live production queries!)")

    tier_defs = {
        "1x": (50_000, 50, 2_000),
        "10x": (500_000, 500, 10_000),
        "100x": (5_000_000, 1_000, 25_000),
    }
    try:
        selected = parse_scales(args.scales, tier_defs)
    except ValueError as exc:
        ap.error(str(exc))
    summary = []
    for s in selected:
        spans, projs, scs = tier_defs[s]
        summary.append(run_tier(s, spans, projs, scs, sample_rows))

    print("\n" + "=" * 86)
    print("DRY-RUN SUMMARY (JSON):")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
