use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use trajectdb::{
    DbConfig, Result, Span, SpanId, TraceId, TrajectDb,
    codec::json::JsonValue as J,
    query::{executor::execute_statement_with_ctx, parser::parse_query},
    server::http::spawn_server,
    storage::{
        object_store::{InMemoryObjectStore, ObjectStore},
        stateless_ingest::StatelessS3Config,
    },
};

#[derive(Default)]
struct Counted {
    store: InMemoryObjectStore,
    seen: Mutex<HashSet<String>>,
    cancel: Arc<AtomicBool>,
    cancel_at: usize,
}
impl Counted {
    fn note(&self, key: &str) {
        if !key.ends_with(".tseg") {
            return;
        }
        let mut keys = self.seen.lock().unwrap();
        keys.insert(key.to_owned());
        if keys.len() == self.cancel_at {
            self.cancel.store(true, Ordering::SeqCst);
        }
    }
}
impl ObjectStore for Counted {
    fn put(&self, k: &str, d: &[u8]) -> Result<()> {
        self.store.put(k, d)
    }
    fn put_if_none_match(&self, k: &str, d: &[u8]) -> Result<bool> {
        self.store.put_if_none_match(k, d)
    }
    fn get(&self, k: &str) -> Result<Vec<u8>> {
        self.note(k);
        self.store.get(k)
    }
    fn get_range(&self, k: &str, a: u64, b: u64) -> Result<Vec<u8>> {
        self.note(k);
        self.store.get_range(k, a, b)
    }
    fn exists(&self, k: &str) -> Result<bool> {
        self.store.exists(k)
    }
    fn delete(&self, k: &str) -> Result<()> {
        self.store.delete(k)
    }
    fn list(&self, k: &str) -> Result<Vec<String>> {
        self.store.list(k)
    }
}
fn sample(i: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("s{i}"),
        model: if i.is_multiple_of(2) { "gpt-4o" } else { "other" }.into(),
        start_ns: i + 10,
        end_ns: i + 20,
        ..Default::default()
    }
}
fn run(cancel_at: usize, segments: usize, rows: u64, test: impl FnOnce(&TrajectDb, &Counted)) {
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store = Arc::new(Counted {
        cancel_at,
        ..Default::default()
    });
    let cfg = StatelessS3Config::new("lake", dir.join("cache")).with_manifest_poll_ttl_ms(0);
    let mut dbcfg = DbConfig::new(dir.join("db")).with_stateless_s3(store.clone(), cfg);
    dbcfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(dbcfg).unwrap();
    let engine = db.stateless_s3().unwrap();
    for i in 0..segments as u64 {
        engine
            .ingest((0..rows).map(|j| sample(i * rows + j)).collect())
            .unwrap();
    }
    assert_eq!(engine.list_active_segments().unwrap().len(), segments);
    test(&db, &store);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn top_k_filters_before_retaining_rows_and_charges_unbounded_results() {
    run(0, 20, 256, |db, _| {
        let data=db.query("SELECT trace_id, name, duration_ms FROM spans WHERE model = 'gpt-4o' ORDER BY start_ns DESC LIMIT 50").unwrap();
        assert_eq!(data.rows.len(), 50);
        for (i, r) in data.rows.iter().enumerate() {
            assert_eq!(r[1].as_str().unwrap(), format!("s{}", 5118 - 2 * i));
        }
        let data = db
            .query(
                "SELECT name FROM spans WHERE model='other' ORDER BY start_ns ASC LIMIT 3 OFFSET 4",
            )
            .unwrap();
        assert_eq!(
            data.rows
                .iter()
                .map(|v| v[0].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["s9", "s11", "s13"]
        );
        let err = db
            .query("SELECT trace_id,output_text FROM spans")
            .unwrap_err();
        assert!(err.to_string().contains("max_query_memory_bytes"), "{err}");
    });
}
/// Check 1 with traces split across segments: each of 1,200 traces has one span in every one of
/// 21 segments of 1,200 rows (three row groups each). The newest segment also holds a
/// higher-`_version` rename and a tombstone for two of the newest gpt-4o spans; both sit in its
/// third row group, as do the rows they replace. Under a 16 MiB budget and a 60 s deadline the
/// ordered LIMIT 50 page must return the 50 newest live gpt-4o rows, and finding LWW rivals must
/// decode each probed row group about once: at most segment pairs x row groups decodes, however
/// many traces there are. Before the per-query rival cache every trace of every segment decoded
/// one row group in each newer segment, about 1,200 x 210 = 252,000 decodes for this data.
#[test]
fn ordered_page_over_split_traces_decodes_each_rival_row_group_once() {
    const SEGMENTS: u64 = 20;
    const TRACES: u64 = 1_200;
    const BASE: u64 = 1_000_000;
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store = Arc::new(Counted::default());
    let cfg = StatelessS3Config::new("lake", dir.join("cache")).with_manifest_poll_ttl_ms(0);
    let mut dbcfg = DbConfig::new(dir.join("db")).with_stateless_s3(store, cfg);
    dbcfg.max_query_memory_bytes = 16 * 1024 * 1024;
    dbcfg.max_query_ms = Some(60_000);
    let db = TrajectDb::open(dbcfg).unwrap();
    let eng = db.stateless_s3().unwrap();
    // Trace ids sort by `t`, so trace `t` is row `t` of every segment.
    let prefix = TraceId::new_random().0;
    let trace = |t: u64| {
        let mut id = prefix;
        id[8..].copy_from_slice(&t.to_be_bytes());
        TraceId(id)
    };
    let span = |s: u64, t: u64, start_ns: u64| Span {
        trace_id: trace(t),
        span_id: SpanId::new_random(),
        name: format!("s{s}t{t}"),
        model: if t.is_multiple_of(2) { "gpt-4o" } else { "other" }.into(),
        start_ns,
        end_ns: start_ns + 5,
        ..Default::default()
    };
    let mut newest = Vec::new();
    for s in 0..SEGMENTS {
        let batch: Vec<Span> = (0..TRACES)
            .map(|t| span(s, t, BASE + s * TRACES + t))
            .collect();
        newest.clone_from(&batch);
        eng.ingest(batch).unwrap();
    }
    // The 21st segment: one more span per trace with a start_ns far below the page, except a
    // `_version` 2 rename of the newest span of trace 1198 and a tombstone of trace 1196's.
    let (renamed, deleted) = (TRACES - 2, TRACES - 4);
    let lww: Vec<Span> = (0..TRACES)
        .map(|t| {
            if t != renamed && t != deleted {
                return span(SEGMENTS, t, 1 + t);
            }
            let mut sp = newest[t as usize].clone();
            sp.attributes.insert("_version".into(), J::Int(2));
            if t == renamed {
                sp.name = "renamed".into();
            } else {
                sp.attributes.insert("is_deleted".into(), J::Int(1));
            }
            sp
        })
        .collect();
    eng.ingest(lww).unwrap();
    let segments = SEGMENTS + 1;
    assert_eq!(eng.list_active_segments().unwrap().len() as u64, segments);

    let sql = "SELECT trace_id, name, duration_ms FROM spans WHERE model = 'gpt-4o' \
               ORDER BY start_ns DESC LIMIT 50";
    let qctx = db.default_query_ctx(None);
    let page = execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qctx)
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    let got: Vec<&str> = page.rows.iter().map(|r| r[1].as_str().unwrap()).collect();
    let mut want = vec!["renamed".to_string()];
    want.extend((0..49).map(|k| format!("s{}t{}", SEGMENTS - 1, TRACES - 6 - 2 * k)));
    assert_eq!(got, want);

    let decodes = qctx.exec_stats.stateless_rival_group_decodes();
    let groups = TRACES.div_ceil(512);
    let bound = segments * (segments + 1) / 2 * groups;
    eprintln!("ordered page decoded {decodes} rival row groups (bound {bound})");
    assert!(decodes > 0, "the page must probe the newer segments for rivals");
    assert!(
        decodes <= bound,
        "{decodes} rival row-group decodes for {segments} segments of {groups} row groups"
    );
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

/// The check above with multi-span traces in two tenants and a rival cache smaller than its
/// working set. Each of 400 traces has three spans in every one of 8 segments of 1,200 rows
/// (three row groups each), so a visit also probes its own segment through the cache, and as
/// 512 and 1,024 are not multiples of 3 a trace straddles each row-group boundary. Even traces
/// belong to tenant `acme`, odd ones to `globex`. A 9th segment renames, tombstones and moves
/// three of the newest gpt-4o spans with `_version` 2. The 2 MiB budget caps the cache at
/// 256 KiB, about five full row groups, while a visit of one of the three oldest segments
/// probes up to nine, so there probes beyond the cap are refused and decode just the trace's
/// range. The ordered page must equal the expected rows and the same query on a local server.
/// Finding LWW rivals must never decode more than one row group per probe, the count without
/// the cache: at most traces x segment pairs (a segment with itself included, since each trace
/// has several spans in its own segment). It must also decode fewer than the ordinary
/// segments' probes, so the cache served some of them.
#[test]
fn ordered_page_with_rival_cache_over_its_cap_matches_a_local_server() {
    const SEGMENTS: u64 = 8;
    const TRACES: u64 = 400;
    const SPANS: u64 = 3;
    const BASE: u64 = 1_000_000;
    let dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let store = Arc::new(InMemoryObjectStore::default());
    let cfg = StatelessS3Config::new("lake", dir.join("cache")).with_manifest_poll_ttl_ms(0);
    let mut dbcfg = DbConfig::new(dir.join("db")).with_stateless_s3(store, cfg);
    dbcfg.max_query_memory_bytes = 2 * 1024 * 1024;
    dbcfg.max_query_ms = Some(60_000);
    let db = TrajectDb::open(dbcfg).unwrap();
    let local_dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let local = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
    let eng = db.stateless_s3().unwrap();
    // Trace ids sort by `t`.
    let prefix = TraceId::new_random().0;
    let trace = |t: u64| {
        let mut id = prefix;
        id[8..].copy_from_slice(&t.to_be_bytes());
        TraceId(id)
    };
    let span = |s: u64, t: u64, k: u64| {
        let start_ns = BASE + (s * TRACES + t) * SPANS + k;
        let mut sp = Span {
            trace_id: trace(t),
            span_id: SpanId::new_random(),
            name: format!("s{s}t{t}k{k}"),
            model: if k < 2 { "gpt-4o" } else { "other" }.into(),
            start_ns,
            end_ns: start_ns + 1,
            ..Default::default()
        };
        let tenant = if t.is_multiple_of(2) { "acme" } else { "globex" };
        sp.attributes
            .insert("tenant_id".into(), J::String(tenant.into()));
        sp
    };
    let mut all = Vec::new();
    for s in 0..SEGMENTS {
        let mut batch = Vec::new();
        for t in 0..TRACES {
            for k in 0..SPANS {
                batch.push(span(s, t, k));
            }
        }
        eng.ingest(batch.clone()).unwrap();
        local.ingest_spans(batch.clone()).unwrap();
        all.extend(batch);
    }
    // The 9th segment, in both tenants: a rename of the newest gpt-4o span (globex), a
    // tombstone of the third newest (acme) and a move of another (globex) below the page.
    let last = SEGMENTS - 1;
    let pick = |t: u64, k: u64| {
        let name = format!("s{last}t{t}k{k}");
        all.iter().find(|sp| sp.name == name).unwrap().clone()
    };
    let mut renamed = pick(TRACES - 1, 1);
    renamed.name = "renamed".into();
    let mut deleted = pick(TRACES - 2, 1);
    deleted.attributes.insert("is_deleted".into(), J::Int(1));
    let mut moved = pick(TRACES - 3, 0);
    moved.name = "moved".into();
    moved.start_ns = 5;
    moved.end_ns = 6;
    let mut lww = vec![renamed, deleted, moved];
    for sp in &mut lww {
        sp.attributes.insert("_version".into(), J::Int(2));
    }
    eng.ingest(lww.clone()).unwrap();
    local.ingest_spans(lww.clone()).unwrap();
    let segments = SEGMENTS + 1;
    assert_eq!(eng.list_active_segments().unwrap().len() as u64, segments);

    let mut live: Vec<(u64, String, String)> = all
        .iter()
        .filter(|sp| !lww.iter().any(|w| w.span_id == sp.span_id))
        .chain(lww.iter().filter(|sp| !sp.is_lww_deleted()))
        .map(|sp| (sp.start_ns, sp.name.clone(), sp.model.clone()))
        .collect();
    live.sort_by_key(|row| row.0);
    let mut want = expected(&live, Some("gpt-4o"), 0, true);
    want.truncate(50);
    assert_eq!(want[0], "renamed");
    assert!(!want.iter().any(|n| n == "moved"));

    let sql = "SELECT name FROM spans WHERE model = 'gpt-4o' \
               ORDER BY start_ns DESC LIMIT 50";
    let qctx = db.default_query_ctx(None);
    let page = execute_statement_with_ctx(&db, parse_query(sql).unwrap(), None, "", &qctx)
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    let got: Vec<&str> = page.rows.iter().map(|r| r[0].as_str().unwrap()).collect();
    assert_eq!(got, want, "stateless: {sql}");
    assert_eq!(names(&local, sql), want, "local: {sql}");

    let decodes = qctx.exec_stats.stateless_rival_group_decodes();
    let pairs = segments * (segments + 1) / 2;
    let probes = TRACES * pairs;
    let groups = (TRACES * SPANS).div_ceil(512);
    eprintln!("over-cap page decoded {decodes} rival row groups (at most {probes} probes)");
    assert!(
        decodes <= probes,
        "{decodes} rival row-group decodes, more than one per probe ({probes})"
    );
    // Had the cache held every probed group, about segment pairs x row groups would do.
    assert!(
        decodes > pairs * groups,
        "{decodes} rival row-group decodes: the cache never reached its cap"
    );
    // The ordinary segments alone take this many probes; with the cache off from the start
    // each would decode once. Fewer decodes show that the cache still served probes.
    let uncached = TRACES * SEGMENTS * (SEGMENTS + 1) / 2;
    assert!(
        decodes < uncached,
        "{decodes} rival row-group decodes: the cache served no probe ({uncached} uncached)"
    );
    drop(db);
    drop(local);
    fs::remove_dir_all(dir).unwrap();
    let _ = fs::remove_dir_all(local_dir);
}

#[test]
fn unordered_limit_reads_at_most_two_segments() {
    run(0, 20, 128, |db, store| {
        assert_eq!(
            db.query("SELECT trace_id FROM spans LIMIT 50")
                .unwrap()
                .rows
                .len(),
            50
        );
        let touched = store.seen.lock().unwrap().len();
        eprintln!("LIMIT 50 touched {touched} segments");
        assert!((1..=2).contains(&touched));
    });
}
#[test]
fn cancellation_stops_fetching_before_the_fourth_segment() {
    run(3, 20, 128, |db, store| {
        let e = db
            .query_with_cancel(
                "SELECT name FROM spans ORDER BY start_ns DESC LIMIT 5",
                None,
                "stream-test",
                Some(store.cancel.clone()),
            )
            .unwrap_err();
        assert!(e.to_string().contains("cancel"), "{e}");
        let touched = store.seen.lock().unwrap().len();
        eprintln!("cancel on third segment touched {touched} segments");
        assert!((3..=4).contains(&touched));
    });
}
/// SQL `PROVE TRACE` resolves the target trace through the per-segment Bloom filter and trace
/// index (skipping unrelated segments for missing traces), then scans the active segments to
/// collect the tenant's spans and build the Merkle proof. Both phases run under the statement's
/// own context, so KILL QUERY (the cancel flag) stops the proof scan part way instead of after
/// every segment is fetched.
#[test]
fn prove_trace_scans_obey_the_statement_cancel_flag() {
    for tenant_clause in ["", " TENANT 'default'"] {
        run(3, 20, 128, |db, store| {
            let missing_sql = format!(
                "PROVE TRACE '{}'{tenant_clause}",
                TraceId::new_random().to_hex()
            );
            let miss_err = db.query(&missing_sql).unwrap_err();
            assert!(
                matches!(miss_err, trajectdb::error::DbError::NotFound(_)),
                "{missing_sql}: expected NotFound, got {miss_err}"
            );
            let miss_touched = store.seen.lock().unwrap().len();
            assert!(
                miss_touched < 3,
                "{missing_sql}: expected indexed lookup to prune unrelated segments, touched {miss_touched}"
            );
            store.seen.lock().unwrap().clear();
            store.cancel.store(false, Ordering::SeqCst);

            let target = TraceId::new_random();
            db.stateless_s3()
                .unwrap()
                .ingest(vec![Span {
                    trace_id: target,
                    ..sample(0)
                }])
                .unwrap();
            let sql = format!("PROVE TRACE '{}'{tenant_clause}", target.to_hex());
            let e = db
                .query_with_cancel(&sql, None, "prove-cancel", Some(store.cancel.clone()))
                .unwrap_err();
            assert!(e.to_string().contains("cancel"), "{sql}: {e}");
            let touched = store.seen.lock().unwrap().len();
            eprintln!("{sql}: cancel on third segment touched {touched} segments");
            assert!((3..=4).contains(&touched), "{sql} touched {touched} segments");
        });
    }
}

/// SQL `MINE SCENARIOS` collects scenario-annotated spans from the whole bucket on a stateless
/// server, with and without TENANT. That scan must run under the statement's own context, so
/// KILL QUERY (the cancel flag) stops it part way instead of after every segment is fetched.
#[test]
fn mine_scenarios_scan_obeys_the_statement_cancel_flag() {
    for tenant_clause in ["", " TENANT 'default'"] {
        run(3, 20, 128, |db, store| {
            let sql = format!("MINE SCENARIOS DISENGAGEMENT{tenant_clause}");
            let e = db
                .query_with_cancel(&sql, None, "mine-cancel", Some(store.cancel.clone()))
                .unwrap_err();
            assert!(e.to_string().contains("cancel"), "{sql}: {e}");
            let touched = store.seen.lock().unwrap().len();
            eprintln!("{sql}: cancel on third segment touched {touched} segments");
            assert!((3..=4).contains(&touched), "{sql} touched {touched} segments");
        });
    }
}

/// `MINE DPO`, `MINE GRPO`, `ANALYZE KV_CACHE` and `DETECT AGENT_LOOPS` read the whole bucket
/// through the shared bounded span scan on a stateless server. That scan must run under the
/// statement's own context, so KILL QUERY (the cancel flag) stops it part way instead of after
/// every segment is fetched.
#[test]
fn whole_bucket_analytics_scans_obey_the_statement_cancel_flag() {
    for sql in [
        "MINE DPO PAIRS",
        "MINE GRPO GROUPS",
        "ANALYZE KV_CACHE",
        "DETECT AGENT_LOOPS",
    ] {
        run(3, 20, 128, |db, store| {
            let e = db
                .query_with_cancel(sql, None, "scan-cancel", Some(store.cancel.clone()))
                .unwrap_err();
            assert!(e.to_string().contains("cancel"), "{sql}: {e}");
            let touched = store.seen.lock().unwrap().len();
            eprintln!("{sql}: cancel on third segment touched {touched} segments");
            assert!((3..=4).contains(&touched), "{sql} touched {touched} segments");
        });
    }
}

fn names(db: &TrajectDb, sql: &str) -> Vec<String> {
    db.query(sql)
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_owned())
        .collect()
}

/// Names of `live` rows (`(start_ns, name, model)`, sorted by start_ns) passing the filter.
fn expected(live: &[(u64, String, String)], model: Option<&str>, min_start: u64, desc: bool) -> Vec<String> {
    let mut out: Vec<String> = live
        .iter()
        .filter(|row| row.0 >= min_start && model.is_none_or(|m| m == row.2))
        .map(|row| row.1.clone())
        .collect();
    if desc {
        out.reverse();
    }
    out
}

/// `POST /?query=INSERT INTO spans FORMAT JSONEachRow`, the ClickHouse HTTP insert route.
fn clickhouse_http_insert_spans(addr: &str, rows: &[String]) {
    let mut body = rows.join("\n");
    body.push('\n');
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    let req = format!(
        "POST /?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).expect("read response");
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    assert_eq!(status, 200, "ClickHouse HTTP INSERT failed: {text}");
}

/// Multi-span traces, each contiguous in its own segment, with LWW rivals in a later segment.
/// The update (higher `_version`, new name, start_ns moved out of the window) and the delete are
/// sent as ClickHouse HTTP `INSERT INTO spans FORMAT JSONEachRow` rows to a stateless server and
/// to a non-stateless server. Every query must return the expected rows on both, with and
/// without the time window. SEARCH_TEXT and trace_id lookups are positive controls.
#[test]
fn multi_span_lww_rivals_and_search_text_match_a_local_server() {
    let local_dir = std::env::temp_dir().join(SpanId::new_random().to_hex());
    let local = TrajectDb::open(DbConfig::new(&local_dir)).unwrap();
    run(0, 0, 0, |db, _| {
        // 4 segments x 4 traces x 3 spans.
        let mut all: Vec<Span> = Vec::new();
        for b in 0..4u64 {
            let mut batch = Vec::new();
            for k in 0..4u64 {
                let trace_id = TraceId::new_random();
                for j in 0..3u64 {
                    let g = (b * 4 + k) * 3 + j;
                    batch.push(Span {
                        trace_id,
                        span_id: SpanId::new_random(),
                        name: format!("b{b}t{k}s{j}"),
                        model: if j < 2 { "gpt-4o" } else { "other" }.into(),
                        start_ns: 1_000 + 10 * g,
                        end_ns: 1_005 + 10 * g,
                        output_text: if j == 1 { "needle" } else { "hay" }.into(),
                        ..Default::default()
                    });
                }
            }
            db.ingest_spans(batch.clone()).unwrap();
            local.ingest_spans(batch.clone()).unwrap();
            all.extend(batch);
        }
        assert_eq!(db.stateless_s3().unwrap().list_active_segments().unwrap().len(), 4);

        // Trace 2 of segment 1: spans b1t2s0, b1t2s1, b1t2s2.
        let target: Vec<Span> = all
            .iter()
            .filter(|sp| sp.name.starts_with("b1t2"))
            .cloned()
            .collect();
        assert_eq!(target.len(), 3);
        let trace_sql = format!(
            "SELECT name FROM spans WHERE trace_id = '{}' ORDER BY start_ns",
            target[0].trace_id.to_hex()
        );
        let needle_sql = "SELECT name FROM spans WHERE SEARCH_TEXT('needle') ORDER BY start_ns";
        let needles: Vec<String> = all
            .iter()
            .filter(|sp| sp.output_text == "needle")
            .map(|sp| sp.name.clone())
            .collect();
        assert_eq!(needles.len(), 16);
        for (label, server) in [("stateless", db), ("local", &local)] {
            assert_eq!(names(server, needle_sql), needles, "{label}: SEARCH_TEXT");
            assert_eq!(
                names(server, &trace_sql),
                ["b1t2s0", "b1t2s1", "b1t2s2"],
                "{label}: trace_id before LWW"
            );
        }

        // Re-insert b1t2s1 with a higher `_version` and a new name, and b1t2s2 as a tombstone,
        // both with a start_ns below the `start_ns >= 100` window, over ClickHouse HTTP.
        let tid = target[0].trace_id.to_hex();
        let lww_rows = [
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{}","name":"moved","model":"gpt-4o","start_ns":1,"end_ns":2,"output_text":"needle","_version":2}}"#,
                target[1].span_id.to_hex()
            ),
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{}","name":"b1t2s2","model":"other","start_ns":2,"end_ns":3,"_version":2,"is_deleted":1}}"#,
                target[2].span_id.to_hex()
            ),
        ];
        let stateless_srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        let local_srv = spawn_server(local.clone(), "127.0.0.1:0", 2).unwrap();
        for srv in [&stateless_srv, &local_srv] {
            clickhouse_http_insert_spans(&srv.addr, &lww_rows);
        }
        stateless_srv.stop();
        local_srv.stop();
        assert_eq!(db.stateless_s3().unwrap().list_active_segments().unwrap().len(), 5);

        let mut live: Vec<(u64, String, String)> = all
            .iter()
            .filter(|sp| sp.span_id != target[1].span_id && sp.span_id != target[2].span_id)
            .map(|sp| (sp.start_ns, sp.name.clone(), sp.model.clone()))
            .collect();
        live.push((1, "moved".into(), "gpt-4o".into()));
        live.sort_by_key(|row| row.0);
        let mut first_five = expected(&live, None, 0, false);
        first_five.truncate(5);
        let checks = [
            (
                "SELECT name FROM spans WHERE model = 'gpt-4o' ORDER BY start_ns DESC LIMIT 50",
                expected(&live, Some("gpt-4o"), 0, true),
            ),
            (
                "SELECT name FROM spans WHERE model = 'gpt-4o' AND start_ns >= 100 ORDER BY start_ns DESC LIMIT 50",
                expected(&live, Some("gpt-4o"), 100, true),
            ),
            (
                "SELECT name FROM spans WHERE model = 'other' ORDER BY start_ns LIMIT 50",
                expected(&live, Some("other"), 0, false),
            ),
            ("SELECT name FROM spans ORDER BY start_ns LIMIT 5", first_five),
            (trace_sql.as_str(), vec!["moved".to_string(), "b1t2s0".to_string()]),
        ];
        for (sql, want) in &checks {
            assert!(!want.iter().any(|n| n == "b1t2s1" || n == "b1t2s2"), "{sql}");
            assert_eq!(&names(db, sql), want, "stateless: {sql}");
            assert_eq!(&names(&local, sql), want, "local: {sql}");
        }
    });
    drop(local);
    let _ = fs::remove_dir_all(local_dir);
}

#[test]
fn version_and_delete_outside_time_window_suppress_older_hits() {
    run(0, 0, 0, |db, _| {
        let mut a = sample(10);
        let mut b = sample(20);
        let c = sample(30);
        let eng = db.stateless_s3().unwrap();
        eng.ingest(vec![a.clone(), b.clone(), c.clone()]).unwrap();
        a.start_ns = 1;
        a.name = "moved".into();
        a.attributes.insert("_version".into(), J::Int(2));
        b.start_ns = 2;
        b.attributes.insert("is_deleted".into(), J::Int(1));
        eng.ingest(vec![a.clone(), b]).unwrap();
        let names = |sql| {
            db.query(sql)
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("SELECT name FROM spans ORDER BY start_ns LIMIT 5"),
            ["moved", "s30"]
        );
        assert_eq!(
            names("SELECT name FROM spans WHERE start_ns>=10 ORDER BY start_ns DESC LIMIT 5"),
            ["s30"]
        );
        assert_eq!(
            names("SELECT name FROM spans WHERE name='s10' LIMIT 5"),
            Vec::<String>::new()
        );
        assert_eq!(
            names(&format!(
                "SELECT name FROM spans WHERE trace_id='{}'",
                a.trace_id.to_hex()
            )),
            ["moved"]
        );
    });
}

#[test]
fn inline_attributes_count_toward_budget_but_filtered_rows_release_it() {
    run(0, 0, 0, |db, _| {
        let eng = db.stateless_s3().unwrap();
        for i in 0..20 {
            let mut sp = sample(i);
            sp.attributes
                .insert("body".into(), J::String("x".repeat(160 * 1024)));
            eng.ingest(vec![sp]).unwrap();
        }
        let page=db.query("SELECT name, start_ns + 5 AS z FROM spans WHERE model='gpt-4o' ORDER BY z ASC LIMIT 2 OFFSET 2").unwrap();
        assert_eq!(
            page.rows
                .iter()
                .map(|r| r[0].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["s4", "s6"]
        );
        let err = db.query("SELECT name FROM spans").unwrap_err();
        assert!(err.to_string().contains("max_query_memory_bytes"), "{err}");
    });
}

#[test]
fn wildcard_limit_page_uses_full_span_catalog() {
    run(0, 0, 0, |db, _| {
        let parent = sample(1);
        let mut child = sample(2);
        child.trace_id = parent.trace_id;
        child.parent_span_id = Some(parent.span_id);
        db.stateless_s3()
            .unwrap()
            .ingest(vec![parent.clone(), child.clone()])
            .unwrap();
        let page = db
            .query("SELECT * FROM spans ORDER BY start_ns LIMIT 5")
            .unwrap();
        let col = |name: &str| {
            page.columns
                .iter()
                .position(|c| c == name)
                .unwrap_or_else(|| panic!("{name} missing from {:?}", page.columns))
        };
        let (span_id, parent_span_id, start_ns) = (col("span_id"), col("parent_span_id"), col("start_ns"));
        col("end_ns");
        let row = page
            .rows
            .iter()
            .find(|r| r[span_id] == J::String(child.span_id.to_hex()))
            .expect("child row");
        assert_eq!(row[parent_span_id], J::String(parent.span_id.to_hex()));
        assert_eq!(row[start_ns], J::Int(12));
        for name in [
            "trace_id",
            "span_id",
            "kind",
            "name",
            "user_id",
            "model",
            "tool_name",
            "status",
            "duration_ms",
            "input_tokens",
            "output_tokens",
            "cost_usd",
        ] {
            col(name);
        }
    });
}
