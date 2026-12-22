//! Exercise the real SQL executor with resident and flushed vectors. Set
//! TRAJECTDB_VECTOR_STRESS=1 to use the 50,100 x 1,536 allocation fixture (64 MiB query
//! budget, 128 MiB peak limit); without it the test uses 1,020 x 128 (3 MiB budget, 5 MiB peak
//! limit). Both sizes run every variant: no `.tivf`, RRF, the `project_id` filter, an RLS role,
//! a `.tivf` with a non-empty memtable, a newly flushed segment the `.tivf` does not cover, a
//! fully covering `.tivf`, LWW dedup after a versioned tombstone, a SQL `DELETE`, the
//! ingest-during-query lock check, `NULLS FIRST` with spans that have no embedding and, in a
//! second store, a fully covering `.tivf` plus n more spans flushed after the build (IndexFirst
//! uncovered scan). In the stress run each `.tivf` build holds 50,100 x 1,536 f32 item vectors
//! (about 294 MiB) plus the build buffers, outside the measured query peaks.
//!
//! Span i has `output_text` with `1 + i % 3` copies of `needle` out of 3 words, so every
//! document has the same length and the BM25 leg of RRF ranks by term frequency, not by ties.
use std::alloc::{GlobalAlloc, Layout, System};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use trajectdb::codec::json::JsonValue;
use trajectdb::query::executor::set_exact_linked_text_test_pause_ms;
use trajectdb::security::{RlsPolicy, RoleDef};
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

/// Copies of the BM25 term `needle` in span i (out of 3 words).
fn needles(i: usize) -> usize {
    1 + i % 3
}

#[test]
fn vector_and_rrf_topk_are_budgeted() {
    let stress = std::env::var_os("TRAJECTDB_VECTOR_STRESS").is_some();
    let (n, dim, hot, limit) = if stress {
        (50000usize, 1536usize, 100usize, 128usize << 20)
    } else {
        (1000, 128, 20, 5 << 20)
    };
    let budget = if stress { 64 << 20 } else { 3 << 20 };
    let open = |root: &std::path::Path, max_query_memory_bytes: usize| {
        let mut cfg = DbConfig::new(root);
        cfg.enable_query_cache = false;
        cfg.disable_inmem_secondary_indexes = true;
        cfg.vector_dim = dim;
        cfg.max_query_memory_bytes = max_query_memory_bytes;
        TrajectDb::open(cfg).unwrap()
    };
    let root = std::env::temp_dir().join(format!("tra237_{}", SpanId::new_random().to_hex()));
    let db = open(root.as_path(), budget);
    let make = |i: usize| {
        let mut emb = vec![0f32; dim];
        emb[0] = 1.;
        emb[1] = (i as f32 + 1.) / 100.;
        let words: Vec<&str> = (0..3)
            .map(|w| if w < needles(i) { "needle" } else { "filler" })
            .collect();
        let mut sp = Span {
            trace_id: TraceId(((i + 1) as u128).to_be_bytes()),
            span_id: SpanId(((i + 1) as u64).to_be_bytes()),
            name: "vector".into(),
            start_ns: 1760000000000000000 + i as u64,
            end_ns: 1760000000000120000,
            output_text: words.join(" "),
            embedding: Some(emb),
            ..Default::default()
        };
        sp.attributes.insert(
            "project_id".into(),
            JsonValue::String(if i.is_multiple_of(2) { "even" } else { "odd" }.into()),
        );
        sp
    };
    for i in (hot..n + hot).step_by(n / 5) {
        db.ingest_spans((i..i + n / 5).map(make).collect()).unwrap();
        db.flush().unwrap();
    }
    db.ingest_spans((0..hot).map(make).collect()).unwrap();
    db.create_role(RoleDef {
        role_name: "even_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        role_name: "even_reader".into(),
        policy_name: "only_even".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "even".into(),
        created_ns: 1,
    })
    .unwrap();
    let vector = format!("[1{}]", ",0".repeat(dim - 1));
    // `skip`: spans 0..skip are deleted. Expected rows come from an independent oracle over
    // the fixture spans 0..n + hot. The vector leg ranks by i (the distance grows with i).
    // The BM25 leg ranks by `needles(i)` descending, ties by the lower trace id (i), as
    // `fuse_hybrid_rrf` does; RRF adds 1 / (60 + rank) per leg and breaks ties by trace id.
    let check = |db: &TrajectDb, rrf: bool, role: Option<&str>, filtered: bool, skip: usize| {
        let clause = if filtered {
            "WHERE project_id='even'"
        } else {
            ""
        };
        let order = if rrf {
            format!("RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding, {vector})) DESC")
        } else {
            "d ASC".to_string()
        };
        let sql = format!(
            "SELECT span_id,COSINE_DISTANCE(embedding,{vector}) AS d FROM spans {clause} ORDER BY {order} LIMIT 10"
        );
        let even_only = filtered || role.is_some();
        let visible: Vec<usize> = (skip..n + hot)
            .filter(|i| !even_only || i.is_multiple_of(2))
            .collect();
        let expected: Vec<usize> = if rrf {
            let mut lexical = visible.clone();
            lexical.sort_by_key(|&i| (std::cmp::Reverse(needles(i)), i));
            let mut score = vec![0f64; n + hot];
            for leg in [&visible, &lexical] {
                for (rank, &i) in leg.iter().enumerate() {
                    score[i] += 1.0 / (60.0 + (rank + 1) as f64);
                }
            }
            let mut fused = visible.clone();
            fused.sort_by(|&a, &b| score[b].total_cmp(&score[a]).then(a.cmp(&b)));
            fused.truncate(10);
            fused
        } else {
            visible[..10].to_vec()
        };
        let base = LIVE.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let start = Instant::now();
        let rows = db.query_as_role(&sql, role).unwrap().rows;
        let elapsed = start.elapsed();
        let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
        println!(
            "dim={dim} n={} rrf={rrf} role={role:?} filtered={filtered} skip={skip} peak={peak} elapsed={elapsed:?}",
            n + hot
        );
        assert_eq!(rows.len(), 10);
        for (row, &i) in rows.iter().zip(&expected) {
            assert_eq!(
                row[0].as_str(),
                Some(format!("{:016x}", i + 1).as_str()),
                "rrf={rrf} role={role:?} filtered={filtered} skip={skip}: expected {expected:?}"
            );
            let x = (i + 1) as f64 / 100.;
            let want = 1. - 1. / (1. + x * x).sqrt();
            assert!((row[1].as_f64().unwrap() - want).abs() < 1e-5);
        }
        assert!(peak < limit, "retained too many rows: {peak} >= {limit}");
    };
    check(&db, false, None, false, 0);
    check(&db, true, None, false, 0);
    check(&db, false, None, true, 0);
    check(&db, false, Some("even_reader"), false, 0);
    check(&db, true, Some("even_reader"), false, 0);
    // The `.tivf` variants run at both sizes, so the stress run covers them at 50,000 x 1,536.
    use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
    let ivf_items = |rows: std::ops::Range<usize>| {
        rows.map(|i| {
            let sp = make(i);
            IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: sp.embedding.unwrap(),
                tenant_id: sp.attributes["project_id"].as_str().unwrap().into(),
            }
        })
        .collect::<Vec<_>>()
    };
    // One cluster of 50,100 x 1,536 floats would exceed the per-cluster exact block caps
    // (64M tensor elements, 256 MiB) and fall back to approximate SQ8 distances.
    let opts = IvfBuildConfig {
        dim,
        nlist: if stress { 256 } else { 1 },
        kmeans_iters: 1,
        ..Default::default()
    };
    db.build_ivf_vector_index(&ivf_items(hot..n + hot), &opts).unwrap();
    check(&db, false, None, false, 0); // Hot rows absent from IVF, memtable non-empty.
    db.flush().unwrap();
    check(&db, false, None, false, 0); // Newly flushed segment not covered.
    db.build_ivf_vector_index(&ivf_items(0..n + hot), &opts).unwrap();
    check(&db, false, None, false, 0); // Fully covered index.

    // A versioned tombstone for the nearest span makes read-time LWW dedup active.
    let mut tomb = make(0);
    tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    tomb.attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_span(tomb).unwrap();
    check(&db, false, None, false, 1);
    check(&db, true, None, false, 1);
    // SQL DELETE (acceptance 2) then removes the next-nearest span, after the tombstone above
    // switched read-time LWW dedup on.
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        make(1).trace_id.to_hex()
    ))
    .unwrap();
    check(&db, false, None, false, 2);
    check(&db, true, None, false, 2);

    // Lock check (acceptance 3) at both sizes. The column-less RRF query reads the linked
    // media / action / voice text after the DbInner guard is dropped, and the test hook pauses
    // it there for 3 s. A 1-span ingest started 500 ms into the query must return within
    // 500 ms while the query is still running. The stress run also streams the 50,000 x 1,536
    // vectors in that query.
    set_exact_linked_text_test_pause_ms(3_000);
    let reader = db.clone();
    let sql = format!(
        "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding, {vector})) DESC LIMIT 10"
    );
    let query_start = Instant::now();
    let task = std::thread::spawn(move || reader.query(&sql));
    std::thread::sleep(Duration::from_millis(500));
    let running_at_500ms = !task.is_finished();
    let started = Instant::now();
    let ingest = db.ingest_span(make(n + hot));
    let write = started.elapsed();
    let running_after_write = !task.is_finished();
    let joined = task.join();
    let query_elapsed = query_start.elapsed();
    set_exact_linked_text_test_pause_ms(0);
    ingest.unwrap();
    println!("ingest during query: {write:?}; query: {query_elapsed:?}");
    assert_eq!(joined.unwrap().unwrap().rows.len(), 10);
    assert!(running_at_500ms, "the query must still run 500 ms after it started");
    assert!(
        running_after_write,
        "the query must still be running when the concurrent ingest returns"
    );
    assert!(
        write < Duration::from_millis(500),
        "1-span ingest took {write:?} while the vector query was running"
    );
    assert!(
        query_elapsed >= Duration::from_secs(3),
        "the query never reached the paused off-lock linked-text read: {query_elapsed:?}"
    );

    // NULLS FIRST order: spans without an embedding come first, then the nearest live spans
    // (0 and 1 are deleted). These spans lack the BM25 term and are added after every RRF check.
    let no_embedding = [n + hot + 1, n + hot + 2];
    db.ingest_spans(
        no_embedding
            .iter()
            .map(|&i| {
                let mut sp = make(i);
                sp.embedding = None;
                sp.output_text = "plain plain plain".into();
                sp
            })
            .collect(),
    )
    .unwrap();
    let nf = db
        .query(&format!(
            "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding,{vector}) ASC NULLS FIRST LIMIT 10"
        ))
        .unwrap()
        .rows;
    assert_eq!(nf.len(), 10);
    let mut null_ids: Vec<String> = nf[..2]
        .iter()
        .map(|row| row[0].as_str().unwrap().to_string())
        .collect();
    null_ids.sort();
    let want_null_ids: Vec<String> = no_embedding
        .iter()
        .map(|i| format!("{:016x}", i + 1))
        .collect();
    assert_eq!(null_ids, want_null_ids, "NULLS FIRST must return the NULL distances first");
    for (row, i) in nf[2..].iter().zip(2usize..) {
        assert_eq!(
            row[0].as_str(),
            Some(format!("{:016x}", i + 1).as_str()),
            "NULLS FIRST: nearest live spans follow the NULL distances"
        );
    }
    if stress {
        // Natural-length variant of the lock check: the same query with no pause, on the
        // stress fixture.
        let reader = db.clone();
        let sql = format!(
            "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding, {vector})) DESC LIMIT 10"
        );
        let task = std::thread::spawn(move || reader.query(&sql));
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            !task.is_finished(),
            "increase the fixture to exercise overlap"
        );
        let started = Instant::now();
        db.ingest_span(make(n + hot + 3)).unwrap();
        let write = started.elapsed();
        println!("ingest during unpaused stress query: {write:?}");
        assert_eq!(task.join().unwrap().unwrap().rows.len(), 10);
        assert!(write < Duration::from_millis(500));
    }
    drop(db);
    // Retained winners must be charged even when the candidate set is small.
    let db = open(root.as_path(), 512);
    let err = db
        .query(&format!(
            "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding,{vector}) ASC LIMIT 10"
        ))
        .expect_err("tiny budget must reject vector materialization");
    assert!(err.to_string().contains("max_query_memory_bytes"), "{err}");
    let err_nf = db
        .query(&format!(
            "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding,{vector}) ASC NULLS FIRST LIMIT 10"
        ))
        .expect_err("tiny budget must also reject NULLS FIRST vector top-k");
    assert!(err_nf.to_string().contains("max_query_memory_bytes"), "{err_nf}");
    let err_rrf = db
        .query(&format!(
            "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding,{vector})) DESC LIMIT 10"
        ))
        .expect_err("tiny budget must also reject hybrid RRF top-k");
    assert!(err_rrf.to_string().contains("max_query_memory_bytes"), "{err_rrf}");
    let err_bm25 = db
        .query("SELECT span_id FROM spans ORDER BY BM25_SCORE('needle') DESC LIMIT 10")
        .expect_err("tiny budget must also reject BM25 top-k");
    assert!(err_bm25.to_string().contains("max_query_memory_bytes"), "{err_bm25}");
    drop(db);
    // A budget that fits the two RRF windows (~41 KiB) but is smaller than the unrelated-leg
    // second-read distinct-span count map must fail cleanly with a budget error rather than
    // exceeding max_query_memory_bytes.
    let db = open(root.as_path(), 48 << 10);
    let err_rrf_count = db
        .query(&format!(
            "SELECT span_id FROM spans ORDER BY RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding,{vector})) DESC LIMIT 10"
        ))
        .expect_err("budget below unrelated-leg RRF count map must fail cleanly");
    assert!(
        err_rrf_count.to_string().contains("max_query_memory_bytes"),
        "{err_rrf_count}"
    );
    drop(db);
    fs::remove_dir_all(root).unwrap();

    // IndexFirst uncovered scan, in its own store so that the LWW and RRF checks above never
    // hold these extra spans: a fully covering `.tivf`, then n more spans in 5 segments flushed
    // after the build, memtable empty. They lie far from the query, so the top 10 is unchanged.
    let root2 = std::env::temp_dir().join(format!("tra237_{}", SpanId::new_random().to_hex()));
    let db2 = open(root2.as_path(), budget);
    for i in (hot..n + hot).step_by(n / 5) {
        db2.ingest_spans((i..i + n / 5).map(make).collect()).unwrap();
        db2.flush().unwrap();
    }
    db2.ingest_spans((0..hot).map(make).collect()).unwrap();
    db2.flush().unwrap();
    db2.build_ivf_vector_index(&ivf_items(0..n + hot), &opts).unwrap();
    check(&db2, false, None, false, 0); // Fully covered index, memtable empty.
    let far = |i: usize| {
        let mut sp = make(i);
        sp.output_text = "haystack".into();
        sp
    };
    let extra = n + hot + 1;
    for i in (extra..extra + n).step_by(n / 5) {
        db2.ingest_spans((i..i + n / 5).map(far).collect()).unwrap();
        db2.flush().unwrap();
    }
    check(&db2, false, None, false, 0);
    drop(db2);
    fs::remove_dir_all(root2).unwrap();
}
