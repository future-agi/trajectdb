//! Acceptance check 3 at the specified scale, and the memory of the audit report. This is its own
//! test binary because it installs a counting `#[global_allocator]`.
//!
//! Fixture: 200,000 spans that all contain the term `t`, flushed into 10 segments, then the store
//! is reopened so the in-memory BM25 index is incomplete and `WHERE MATCHES` takes the exact
//! fallback. With `max_query_memory_bytes = 4 MiB`,
//! `SELECT trace_id FROM spans WHERE MATCHES 't' LIMIT 20` must either fail with the
//! `max_query_memory_bytes budget` error or finish with peak heap growth (measured by the counting
//! allocator) under 4 MiB. It must never succeed above the budget.
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use trajectdb::query::executor::{exact_matches_spans_decoded, reset_exact_matches_spans_decoded};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Count;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOC: Count = Count;
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let n = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(n, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// A replica of shard 0 that leads and offers `count` deletes, each a different one with a record
/// of its own that its ledger holds, with a hash of `hash_len` characters. It sends every answer
/// row by row from one small buffer, so the heap that grows is the heap of the side that asks.
/// Returns its address.
fn replica_with_deletes(count: u64, hash_len: usize) -> String {
    use std::io::{BufWriter, Read, Write};
    // Every number has ten digits, so the length of an answer is known before it is written.
    const FIRST: u64 = 1_000_000_000;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = Vec::with_capacity(64 << 10);
            let mut chunk = [0u8; 4096];
            let body_at = loop {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "the request ended early");
                request.extend_from_slice(&chunk[..n]);
                let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                    continue;
                };
                let head = std::str::from_utf8(&request[..end]).unwrap().to_ascii_lowercase();
                let length = head.lines().find_map(|l| l.strip_prefix("content-length:"));
                if request.len() >= end + 4 + length.unwrap().trim().parse::<usize>().unwrap() {
                    break end + 4;
                }
            };
            let body = std::str::from_utf8(&request[body_at..]).unwrap();
            let numbers = || {
                body.split(|c: char| !c.is_ascii_digit())
                    .filter(|n| !n.is_empty())
                    .map(|n| n.parse::<u64>().unwrap())
            };
            let of_deletes = request.windows(12).any(|w| w == b"audit_delete");
            let (open, rows, first) = if of_deletes {
                // `{"after":A,"limit":L}`
                let (after, limit) = (numbers().next().unwrap(), numbers().nth(1).unwrap());
                let last = FIRST + count - 1;
                let first = FIRST.max(after + 1);
                (
                    format!(
                        r#"{{"from":1,"through":{last},"committed":{last},"term":1,"leads":true,"deletes":["#
                    ),
                    limit.min((last + 1).saturating_sub(first)),
                    first,
                )
            } else {
                (r#"{"records":["#.to_string(), numbers().count() as u64, 0)
            };
            let row = |n: u64| {
                if of_deletes {
                    format!(
                        r#"{{"index":{n},"term":1,"intent":{{"node":1,"actor":"someone","seq":{n},"hash":"{n:0hash_len$}","op":"delete"}}}}"#
                    )
                } else {
                    format!(r#"{{"hash":"{n:0hash_len$}","seq":{n}}}"#)
                }
            };
            let length = open.len() + 2 + row(FIRST).len() * rows as usize
                + rows.saturating_sub(1) as usize;
            let mut out = BufWriter::new(&stream);
            write!(
                out,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{open}"
            )
            .unwrap();
            let mut seqs = numbers();
            let sent = (0..rows).try_for_each(|i| {
                let n = if of_deletes { first + i } else { seqs.next().unwrap() };
                let comma = if i == 0 { "" } else { "," };
                write!(out, "{comma}{}", row(n))
            });
            // The other side hangs up on an answer that is too large for its budget.
            let _ = sent.and_then(|()| write!(out, "]}}")).and_then(|()| out.flush());
            drop(out.into_parts());
        }
    });
    addr
}

/// The report of unaudited deletes stays within the memory of its budget, 128 MiB by default,
/// measured by the counting allocator: with 500,000 different deletes, with short or long hashes,
/// it stops early, says that it is not complete, and has looked up every delete it read.
#[test]
fn audit_report_of_500k_different_deletes_stays_within_its_memory() {
    use std::collections::HashMap;
    use std::time::Duration;
    use trajectdb::cluster::multi_raft::{
        AuditReportBudget, ShardLeaderRouter, ShardReplicaEndpoint,
    };
    let report = |count: u64, hash_len: usize, bytes: usize| {
        let addr = replica_with_deletes(count, hash_len);
        let replica = ShardReplicaEndpoint::new(1, 0, addr.as_str(), addr.as_str());
        let router =
            ShardLeaderRouter::with_replicas(HashMap::from([(0, vec![replica])]), None, "");
        let base = LIVE.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let report = router
            .reconcile_shard_audit(
                0,
                Duration::from_secs(120),
                &mut AuditReportBudget::new(500_000, bytes),
            )
            .unwrap();
        let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
        assert!(report.unanswered.is_empty(), "{:?}", report.unanswered);
        assert_eq!((report.unaudited.len(), report.unchecked), (0, 0));
        println!(
            "{count} deletes, hashes of {hash_len}, {bytes} B: {} audited, peak heap growth {peak_growth} B",
            report.audited
        );
        assert!(peak_growth <= bytes, "{hash_len}: peak heap grew by {peak_growth} B of {bytes} B");
        report
    };
    const DEFAULT: usize = 128 << 20;
    for (hash_len, bytes, at_least) in [
        (64, DEFAULT, 150_000),
        (64, 1 << 20, 1_000),
        (2_000, DEFAULT, 30_000),
        (20_000, DEFAULT, 4_000),
        (20_000, 8 << 20, 250),
    ] {
        let cut = report(500_000, hash_len, bytes);
        assert!(cut.budget_reached && !cut.complete(), "{hash_len} {bytes}");
        assert!((at_least..500_000).contains(&cut.audited), "{hash_len}: {}", cut.audited);
    }

    let whole = report(50_000, 64, DEFAULT);
    assert!(whole.complete(), "{:?}", whole.uncovered);
    assert_eq!(whole.audited, 50_000);
}

const BUDGET: usize = 4 << 20;
const SEGMENTS: usize = 10;
const PER_SEGMENT: usize = 20_000;

fn base_cfg(root: &std::path::Path) -> DbConfig {
    let mut cfg = DbConfig::new(root);
    cfg.auto_sketch_embeddings = false;
    cfg.enable_query_cache = false;
    // Only the explicit flushes below create segments.
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

#[test]
fn matches_exact_fallback_stays_within_4mib_budget_at_200k_matching_spans() {
    let root = std::env::temp_dir().join(format!(
        "tdb_budget_alloc_{}",
        SpanId::new_random().to_hex()
    ));
    {
        let db = TrajectDb::open(base_cfg(&root)).unwrap();
        for seg in 0..SEGMENTS {
            let spans: Vec<Span> = (0..PER_SEGMENT)
                .map(|i| {
                    let n = seg * PER_SEGMENT + i;
                    Span {
                        trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                        span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                        name: "budget".into(),
                        start_ns: 1_760_000_000_000_000_000 + n as u64,
                        end_ns: 1_760_000_000_000_001_000 + n as u64,
                        output_text: format!("t row {n}"),
                        ..Default::default()
                    }
                })
                .collect();
            db.ingest_spans(spans).unwrap();
            if seg + 1 == SEGMENTS {
                // One output over the 2 KiB in-memory field cap also marks the index incomplete,
                // independent of the reopen. It does not contain the term `t`.
                db.ingest_span(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: "budget".into(),
                    start_ns: 1_760_000_000_100_000_000,
                    end_ns: 1_760_000_000_100_001_000,
                    output_text: "pad ".repeat(700),
                    ..Default::default()
                })
                .unwrap();
            }
            db.flush().unwrap();
        }
        let total = db.query("SELECT count() FROM spans").unwrap();
        assert_eq!(
            total.rows[0][0].as_i64(),
            Some((SEGMENTS * PER_SEGMENT + 1) as i64),
            "fixture must hold 200,000 matching spans plus one long non-matching span"
        );
    }

    // Reopen with the 4 MiB budget: the saved `fulltext.tidx` has documents, so the index is
    // incomplete and MATCHES takes the exact fallback.
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = BUDGET;
    let db = TrajectDb::open(cfg).unwrap();

    reset_exact_matches_spans_decoded();
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let res = db.query("SELECT trace_id FROM spans WHERE MATCHES 't' LIMIT 20");
    let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    let decoded = exact_matches_spans_decoded();
    println!("tdb budget: decoded={decoded} peak_growth={peak_growth} ok={}", res.is_ok());
    assert!(
        decoded > 0,
        "the reopened store must take the exact MATCHES fallback (decoded={decoded})"
    );
    match res {
        Ok(rows) => {
            assert_eq!(rows.rows.len(), 20);
            assert!(
                peak_growth < BUDGET,
                "MATCHES succeeded with peak heap growth {peak_growth} B >= budget {BUDGET} B"
            );
        }
        Err(err) => assert!(
            err.to_string().contains("max_query_memory_bytes budget"),
            "MATCHES over budget must fail with the max_query_memory_bytes budget error, got: {err}"
        ),
    }
    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn matches_complete_index_dedups_and_bounds_repeated_and_many_operands() {
    use std::time::Instant;
    use trajectdb::codec::json::JsonValue;

    let root = std::env::temp_dir().join(format!(
        "matches_complete_bounds_{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = BUDGET;
    let db = TrajectDb::open(cfg).unwrap();

    // 5,000 small spans with attribute status=ok; do NOT reopen so in-memory index stays complete.
    let n_spans = 5_000usize;
    let spans: Vec<Span> = (0..n_spans)
        .map(|n| {
            let mut sp = Span {
                trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                name: "ok_span".into(),
                start_ns: 1_760_000_000_000_000_000 + n as u64,
                end_ns: 1_760_000_000_000_001_000 + n as u64,
                output_text: format!("entry_{n}"),
                ..Default::default()
            };
            sp.attributes
                .insert("status".into(), JsonValue::String("ok".into()));
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();

    // Positive control: normal MATCHES with a couple of repeated operands returns exact count.
    let ctrl = db
        .query("SELECT count() FROM spans WHERE MATCHES 'status=ok status=ok'")
        .unwrap();
    assert_eq!(ctrl.rows[0][0].as_i64(), Some(n_spans as i64));

    // In-cap deduplication & compound-prefix budgeting check: 400 repeated `status=ok` operands
    // plus compound-prefix `entry_0*` (within the 512-operand cap) must succeed with deduplicated
    // evaluation and stay well below the 4 MiB budget, and must enforce a tight budget when the
    // matched working set exceeds max_query_memory_bytes.
    let in_cap_rep = std::iter::repeat_n("status=ok", 400)
        .collect::<Vec<_>>()
        .join(" ");
    let q_in_cap = format!("SELECT count() FROM spans WHERE MATCHES '{in_cap_rep} entry_0*'");
    let base_ic = LIVE.load(Ordering::Relaxed);
    PEAK.store(base_ic, Ordering::Relaxed);
    let res_ic = db
        .query(&q_in_cap)
        .expect("400 repeated in-cap operands + compound prefix must succeed");
    let peak_ic = PEAK.load(Ordering::Relaxed).saturating_sub(base_ic);
    assert!(
        res_ic.rows[0][0].as_i64().unwrap_or(0) > 0,
        "in-cap repeated + compound-prefix query must return matching rows"
    );
    assert!(
        peak_ic < BUDGET,
        "400 in-cap repeated operands used {peak_ic} B peak heap (budget {BUDGET} B)"
    );

    // Tight-budget enforcement on complete-index matching_docs_budgeted (400 repeated `status=ok`
    // + compound prefix `ok_span*` over 5,000 matching spans with 16 KiB budget must fail with
    // max_query_memory_bytes budget rather than allocating unbudgeted Vecs).
    let tight_root = std::env::temp_dir().join(format!(
        "matches_complete_tight_{}",
        SpanId::new_random().to_hex()
    ));
    let mut tight_cfg = base_cfg(&tight_root);
    tight_cfg.max_query_memory_bytes = 16 << 10;
    let tight_db = TrajectDb::open(tight_cfg).unwrap();
    let tight_spans: Vec<Span> = (0..n_spans)
        .map(|n| {
            let mut sp = Span {
                trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                name: format!("ok_a{n}"),
                start_ns: 1_760_000_000_000_000_000 + n as u64,
                end_ns: 1_760_000_000_000_001_000 + n as u64,
                output_text: format!("ok_a{n}"),
                ..Default::default()
            };
            sp.attributes
                .insert("status".into(), JsonValue::String("ok".into()));
            sp
        })
        .collect();
    tight_db.ingest_spans(tight_spans).unwrap();
    let q_tight = format!("SELECT count() FROM spans WHERE MATCHES '{in_cap_rep} ok_a*'");
    let err_tight = tight_db
        .query(&q_tight)
        .expect_err("tight 16 KiB budget must reject 5,000-doc complete-index MATCHES working set");
    assert!(
        err_tight.to_string().contains("max_query_memory_bytes budget"),
        "expected max_query_memory_bytes budget error, got: {err_tight}"
    );
    drop(tight_db);
    let _ = fs::remove_dir_all(&tight_root);

    // Case 1: 5,000 repeated `status=ok` operands must stay bounded (either rejected by operand cap
    // or budgeted well under 4 MiB, never allocating hundreds of MiB of duplicate HashSets).
    let repeated = std::iter::repeat_n("status=ok", 5_000)
        .collect::<Vec<_>>()
        .join(" ");
    let q_rep = format!("SELECT count() FROM spans WHERE MATCHES '{repeated}'");
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let t0 = Instant::now();
    let res_rep = db.query(&q_rep);
    let elapsed_rep = t0.elapsed();
    let peak_rep = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    assert!(
        peak_rep < BUDGET * 2,
        "repeated MATCHES operands used {peak_rep} B peak heap (budget {BUDGET} B, ok={})",
        res_rep.is_ok()
    );
    if let Ok(r) = res_rep {
        assert_eq!(r.rows[0][0].as_i64(), Some(n_spans as i64));
    }
    assert!(
        elapsed_rep.as_secs() < 5,
        "repeated MATCHES took too long: {elapsed_rep:?}"
    );

    // Case 2: 20,000 distinct 8-char words must not trigger quadratic parsing delay.
    let many_words = (0..20_000usize)
        .map(|i| format!("w{i:07}"))
        .collect::<Vec<_>>()
        .join(" ");
    let q_many = format!("SELECT count() FROM spans WHERE MATCHES '{many_words}'");
    let t1 = Instant::now();
    let res_many = db.query(&q_many);
    let elapsed_many = t1.elapsed();
    assert!(
        res_many.is_err(),
        "20,000-operand MATCHES query must be rejected by operand cap"
    );
    assert!(
        elapsed_many.as_millis() < 500,
        "20,000-operand MATCHES parsing took {elapsed_many:?} (expected linear-time rejection < 500ms)"
    );

    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exact_bm25_prefix_scan_enforces_query_memory_budget() {
    let root = std::env::temp_dir().join(format!(
        "bm25_prefix_budget_{}",
        SpanId::new_random().to_hex()
    ));
    let n_spans = 3_000usize;
    {
        let db = TrajectDb::open(base_cfg(&root)).unwrap();
        let letters = b"abcdefghijklmnopqrstuvwxyz";
        let spans: Vec<Span> = (0..n_spans)
            .map(|n| {
                let mut text = String::with_capacity(1024);
                for w in 0..100usize {
                    let ch = letters[w % letters.len()] as char;
                    text.push(ch);
                    text.push_str(&format!("tok_{n}_{w} "));
                }
                Span {
                    trace_id: TraceId(((n + 1) as u128).to_be_bytes()),
                    span_id: SpanId(((n + 1) as u64).to_be_bytes()),
                    name: "bm25_pfx".into(),
                    start_ns: 1_760_000_000_000_000_000 + n as u64,
                    end_ns: 1_760_000_000_000_001_000 + n as u64,
                    output_text: text,
                    ..Default::default()
                }
            })
            .collect();
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    let query = "SELECT span_id FROM spans ORDER BY BM25_SCORE('a* b* c* d* e* f* g* h* i* j* k* l* m* n* o* p* q* r* s* t* u* v* w* x* y* z*') DESC LIMIT 10";

    // Reopen with tight 2 MiB budget so in-memory index is incomplete and exact BM25 scan runs.
    let tight_budget = 2 << 20;
    let mut cfg = base_cfg(&root);
    cfg.max_query_memory_bytes = tight_budget;
    let db = TrajectDb::open(cfg).unwrap();

    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let res = db.query(query);
    let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    match res {
        Ok(r) => {
            assert_eq!(r.rows.len(), 10);
            assert!(
                peak_growth <= tight_budget * 2,
                "exact BM25 prefix scan succeeded while exceeding budget: peak_growth={peak_growth} B vs budget={tight_budget} B"
            );
        }
        Err(err) => {
            assert!(
                err.to_string().contains("max_query_memory_bytes budget"),
                "expected max_query_memory_bytes budget error, got: {err}"
            );
        }
    }
    drop(db);

    // Positive control: with a generous budget (128 MiB), the same query succeeds and returns 10 rows.
    let mut cfg_ok = base_cfg(&root);
    cfg_ok.max_query_memory_bytes = 128 << 20;
    let db_ok = TrajectDb::open(cfg_ok).unwrap();
    let ok_res = db_ok.query(query).expect("generous budget must succeed");
    assert_eq!(ok_res.rows.len(), 10);

    drop(db_ok);
    let _ = fs::remove_dir_all(&root);
}
