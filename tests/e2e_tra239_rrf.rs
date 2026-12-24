//! Generic and specialized hybrid search must use the same ranks.
use std::sync::Arc;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const RRF: &str = "RRF(BM25_SCORE('timeout'), COSINE_DISTANCE(embedding,[1,0,0,0]))";
fn spans() -> Vec<Span> {
    (1..=22u64)
        .map(|i| {
            let (text, embedding) = match i {
                1 => ("timeout timeout timeout".to_owned(), vec![0., 1., 0., 0.]),
                2 => (
                    format!("timeout {}", "lorem ".repeat(600)),
                    vec![1., 0., 0., 0.],
                ),
                _ => ("ok".to_owned(), vec![0.9, 0.1, 0., 0.]),
            };
            Span {
                trace_id: TraceId((i as u128).to_be_bytes()),
                span_id: SpanId(i.to_be_bytes()),
                name: format!("d{i}"),
                output_text: text,
                embedding: Some(embedding),
                start_ns: 1_750_000_000_000_000_000 + i,
                end_ns: 1_750_000_000_000_000_900 + i,
                ..Default::default()
            }
        })
        .collect()
}

fn assert_ranks(db: &TrajectDb, sql: &str, ordered: bool) {
    let result = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    let rows = result.rows;
    if ordered {
        assert_eq!(rows[0][0].as_str(), Some("d2"), "{sql}");
        assert_eq!(rows[1][0].as_str(), Some("d1"), "{sql}");
    }
    for (name, want) in [("d1", 1. / 61. + 1. / 82.), ("d2", 1. / 61. + 1. / 62.)] {
        let row = rows.iter().find(|r| r[0].as_str() == Some(name)).unwrap();
        let got = row[1].as_f64().unwrap();
        assert!(
            (got - want).abs() < 1e-9,
            "{sql}: {name} got {got}, expected {want}"
        );
    }
}
fn local(test: impl Fn(&TrajectDb)) {
    let path = std::env::temp_dir().join(format!("rrf_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(spans()).unwrap();
    test(&db);
    db.flush().unwrap();
    test(&db);
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn cbo_and_numeric_controls() {
    local(|db| {
        let score = db.query("SELECT RRF(1,2,60)").unwrap().rows[0][0]
            .as_f64()
            .unwrap();
        assert!((score - (1. / 61. + 1. / 62.)).abs() < 1e-9);
        assert_ranks(
            db,
            &format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC LIMIT 5"),
            true,
        );
    })
}
#[test]
fn alias() {
    local(|db| {
        assert_ranks(
            db,
            &format!("SELECT name,{RRF} AS h FROM spans AS s ORDER BY h DESC LIMIT 5"),
            true,
        )
    })
}
#[test]
fn second_key() {
    local(|db| {
        assert_ranks(
            db,
            &format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC, span_id LIMIT 5"),
            true,
        )
    })
}
#[test]
fn no_limit() {
    local(|db| {
        assert_ranks(
            db,
            &format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC"),
            true,
        )
    })
}
#[test]
fn ascending() {
    local(|db| {
        assert_ranks(
            db,
            &format!("SELECT name,{RRF} AS h FROM spans ORDER BY h ASC LIMIT 22"),
            false,
        )
    })
}
#[test]
fn projection_only_and_grouping() {
    local(|db| {
        for sql in [
            format!("SELECT name,{RRF} AS h FROM spans ORDER BY span_id LIMIT 2"),
            format!("SELECT DISTINCT name,{RRF} AS h FROM spans ORDER BY h DESC LIMIT 5"),
            format!("SELECT name,MAX({RRF}) AS h FROM spans GROUP BY name ORDER BY h DESC LIMIT 5"),
        ] {
            assert_ranks(db, &sql, !sql.ends_with("LIMIT 2"));
        }
    })
}
#[test]
fn where_before_rank_and_swapped_weights() {
    local(|db| {
        let rows=db.query("SELECT name, RRF(COSINE_DISTANCE(embedding,[1,0,0,0]),BM25_SCORE('timeout'),60,2,3) AS h FROM spans WHERE name IN ('d1','d2') ORDER BY name").unwrap().rows;
        assert_eq!(rows.len(), 2);
        for (r, expected) in rows.iter().zip([2. / 62. + 3. / 61., 2. / 61. + 3. / 62.]) {
            assert!((r[1].as_f64().unwrap() - expected).abs() < 1e-9, "{r:?}");
        }
    })
}
#[test]
fn stateless_manifest() {
    let dir = std::env::temp_dir().join(format!("rrf_s3_{}", SpanId::new_random().to_hex()));
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |name: &str| {
        TrajectDb::open_stateless_s3(
            Arc::clone(&store),
            StatelessS3Config::new("rank-corpus", dir.join(name))
                .with_durability(StatelessDurability::Sync)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap()
    };
    let db = open("writer");
    db.ingest_spans(spans()).unwrap();
    db.stateless_s3().unwrap().flush().unwrap();
    let reader = open("reader");
    assert_ranks(
        &reader,
        &format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC LIMIT 5"),
        true,
    );
    drop((reader, db));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn other_vector_column_and_independent_order_expression() {
    local(|db| {
        assert_ranks(
            db,
            "SELECT name,RRF(BM25_SCORE(output_text,'timeout'), COSINE_DISTANCE(v,[1,0,0,0])) AS h FROM (SELECT trace_id,span_id,name,output_text,embedding AS v FROM spans) AS docs ORDER BY h DESC LIMIT 5",
            true,
        );
        let sql = format!(
            "SELECT name,{RRF} AS h,RRF(BM25_SCORE('timeout'),DOT_PRODUCT(embedding,[0,1,0,0])) AS flipped FROM spans ORDER BY h DESC LIMIT 2"
        );
        assert_ranks(db, &sql, true);
        let rows = db.query(&sql).unwrap().rows;
        assert!((rows[1][2].as_f64().unwrap() - 2. / 61.).abs() < 1e-9);
        let ordered = db
            .query(&format!(
                "SELECT name FROM spans ORDER BY {RRF} DESC, name LIMIT 2"
            ))
            .unwrap()
            .rows;
        assert_eq!(ordered[0][0].as_str(), Some("d2"));
        assert_eq!(ordered[1][0].as_str(), Some("d1"));
    })
}

/// Lexical and vector ranks run in opposite directions, so the best fused
/// rows sit outside one leg's first max(64, 4 x LIMIT) hits. The top-k plan
/// must still return the rows and values of the generic ranker.
#[test]
fn ranks_beyond_the_top_k_candidate_cap() {
    let n = 100u64;
    let path = std::env::temp_dir().join(format!("rrf_cap_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(
        (0..n)
            .map(|i| {
                // Cosine distance to [1,0,0,0] falls as i rises, so r_i has
                // vector rank n - i. BM25 for 'timeout' falls as the text
                // grows with i, so r_i has BM25 rank i + 1; r98 and r99 do
                // not match. Names keep one length so only the text varies.
                let angle = (n - 1 - i) as f32 * 0.01;
                Span {
                    trace_id: TraceId(((i + 1) as u128).to_be_bytes()),
                    span_id: SpanId((i + 1).to_be_bytes()),
                    name: format!("r{i:02}"),
                    output_text: if i + 2 < n {
                        format!("timeout{}", " lorem".repeat(i as usize))
                    } else {
                        "ok".to_owned()
                    },
                    embedding: Some(vec![angle.cos(), angle.sin(), 0., 0.]),
                    start_ns: 1_750_000_000_000_000_000 + i,
                    end_ns: 1_750_000_000_000_000_900 + i,
                    ..Default::default()
                }
            })
            .collect(),
    )
    .unwrap();
    // r00: BM25 rank 1, vector rank 100. r01: BM25 rank 2, vector rank 99.
    let expected = [
        ("r00", 1. / 61. + 1. / 160.),
        ("r01", 1. / 62. + 1. / 159.),
    ];
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db.flush().unwrap();
        }
        for sql in [
            format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC LIMIT 2"),
            format!("SELECT name,{RRF} AS h FROM spans AS s ORDER BY h DESC LIMIT 2"),
            format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC, span_id LIMIT 2"),
            format!("SELECT name,{RRF} AS h FROM spans ORDER BY h DESC"),
        ] {
            let rows = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .rows;
            assert!(rows.len() >= 2, "{phase} {sql}: {rows:?}");
            for (row, (name, want)) in rows.iter().zip(expected) {
                assert_eq!(row[0].as_str(), Some(name), "{phase} {sql}: {rows:?}");
                let got = row[1].as_f64().unwrap();
                assert!(
                    (got - want).abs() < 1e-9,
                    "{phase} {sql}: {name} got {got}, expected {want}"
                );
            }
        }
    }
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn generic_rrf_ranks_only_visible_rows_and_omits_missing_legs() {
    use trajectdb::security::{RlsPolicy, RoleDef};
    let dir = std::env::temp_dir().join(format!("rrf_rls_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let mut rows = spans();
    for (i, s) in rows.iter_mut().enumerate() {
        s.user_id = if i < 3 { "one" } else { "two" }.into();
    }
    rows[0].embedding = None;
    db.ingest_spans(rows).unwrap();
    db.create_role(RoleDef {
        role_name: "reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        role_name: "reader".into(),
        policy_name: "visible".into(),
        table_name: "spans".into(),
        filter_column: "user_id".into(),
        filter_value: "one".into(),
        created_ns: 1,
    })
    .unwrap();
    let result = db
        .query_as_role(
            &format!("SELECT name,{RRF} AS h FROM spans ORDER BY name"),
            Some("reader"),
        )
        .unwrap();
    assert_eq!(result.rows.len(), 3);
    for (r, expected) in result
        .rows
        .iter()
        .zip([1. / 61., 1. / 62. + 1. / 61., 1. / 62.])
    {
        assert!((r[1].as_f64().unwrap() - expected).abs() < 1e-9, "{r:?}");
    }
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn streaming_and_generic_rrf_agree_beyond_64_row_cap() {
    let dir = std::env::temp_dir().join(format!("rrf_large_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    cfg.disable_inmem_secondary_indexes = true;
    let db = TrajectDb::open(cfg).unwrap();

    // Build 120 spans (> old 64-entry leg cap): one doc has BM25 rank 1 and vector rank ~100.
    let mut batch = Vec::with_capacity(120);
    for i in 0..120usize {
        let mut emb = vec![0.0f32; 4];
        if i == 100 {
            emb[0] = 0.01;
            emb[1] = 1.0;
        } else {
            let angle = (i as f32) * 0.005;
            emb[0] = angle.cos();
            emb[1] = angle.sin();
        }
        batch.push(Span {
            trace_id: TraceId([(i + 1) as u8; 16]),
            span_id: SpanId(((i + 1) as u64).to_be_bytes()),
            name: format!("d{i:03}"),
            output_text: if i == 100 {
                "targetneedle targetneedle".into()
            } else {
                format!("background filler {i}")
            },
            embedding: Some(emb),
            start_ns: 1_000 + i as u64,
            end_ns: 2_000 + i as u64,
            ..Span::default()
        });
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    let rrf_expr = "RRF(BM25_SCORE('targetneedle'), COSINE_DISTANCE(embedding, [1.0, 0.0, 0.0, 0.0]), 60)";
    let q1 = db
        .query(&format!(
            "SELECT name, {rrf_expr} AS h FROM spans ORDER BY {rrf_expr} DESC LIMIT 5"
        ))
        .unwrap();
    let q3 = db
        .query(&format!(
            "SELECT name, {rrf_expr} AS h FROM spans ORDER BY h DESC"
        ))
        .unwrap();
    assert_eq!(q1.rows.len(), 5);
    for i in 0..5 {
        assert_eq!(q1.rows[i][0], q3.rows[i][0], "rank {i} name mismatch");
        let h1 = q1.rows[i][1].as_f64().unwrap();
        let h3 = q3.rows[i][1].as_f64().unwrap();
        assert!(
            (h1 - h3).abs() < 1e-9,
            "rank {i} score mismatch: streaming={h1} generic={h3}"
        );
    }
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// Both rankers must read the same text for each span:
/// - s01 has the term in its output text. s02 has it in a string `input` attribute instead, so
///   both hold one term in two tokens, tie, and the lower id ranks first on the lexical leg.
/// - s03 has a string `input` attribute and the term only in an input message.
/// - s04 has the term only in linked media, computer-action and voice text.
/// - s05 has the term only in its non-hex raw parent span ID, which neither ranker reads.
///
/// The top-k plan (LIMIT, no alias) and the generic ranker must return the same rows and values,
/// hot and cold.
#[test]
fn input_attribute_messages_and_linked_text_rank_alike_on_both_paths() {
    use std::collections::BTreeMap;
    use trajectdb::ChatMessage;
    use trajectdb::codec::json::JsonValue;
    use trajectdb::model::ids::Hash256;
    use trajectdb::multimodal::{
        ComputerAction, ComputerActionType, MediaAsset, MediaModality, VoiceSpeaker, VoiceTurn,
    };

    const KW_RRF: &str = "RRF(BM25_SCORE('zebrakw'), COSINE_DISTANCE(embedding,[1,0,0,0]))";
    let n = 12u64;
    let path = std::env::temp_dir().join(format!("rrf_text_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).unwrap();
    let base_ns = 1_750_000_000_000_000_000u64;
    let ids = |i: u64| (TraceId((i as u128).to_be_bytes()), SpanId(i.to_be_bytes()));
    db.ingest_spans(
        (1..=n)
            .map(|i| {
                // Cosine distance to [1,0,0,0] rises with i, so s{i} has vector rank i.
                let angle = i as f32 * 0.1;
                let (trace_id, span_id) = ids(i);
                let mut sp = Span {
                    trace_id,
                    span_id,
                    name: format!("s{i:02}"),
                    output_text: "ok".to_owned(),
                    embedding: Some(vec![angle.cos(), angle.sin(), 0., 0.]),
                    start_ns: base_ns + i,
                    end_ns: base_ns + 900 + i,
                    ..Default::default()
                };
                match i {
                    1 => sp.output_text = "zebrakw".to_owned(),
                    2 => {
                        sp.output_text = String::new();
                        sp.attributes
                            .insert("input".into(), JsonValue::String("zebrakw".into()));
                    }
                    3 => {
                        sp.attributes
                            .insert("input".into(), JsonValue::String("hello".into()));
                        sp.input_messages = vec![ChatMessage::new("user", "zebrakw zebrakw")];
                    }
                    5 => sp.set_raw_ids(None, None, Some("zebrakw")),
                    _ => {}
                }
                sp
            })
            .collect(),
    )
    .unwrap();

    let (l_tid, l_sid) = ids(4);
    db.put_media_blob(
        b"fake-png-bytes",
        MediaAsset {
            asset_id: "asset_rrf".into(),
            trace_id: l_tid,
            span_id: Some(l_sid),
            user_id: "u1".into(),
            step_index: 1,
            timestamp_ns: base_ns + 10,
            modality: MediaModality::Screenshot,
            mime_type: "image/png".into(),
            blob_hash: Hash256::ZERO,
            byte_len: 0,
            width: Some(640),
            height: Some(480),
            duration_ms: None,
            sample_rate_hz: None,
            fps: None,
            codec: "png".into(),
            transcript: "zebrakw".into(),
            caption: "screenshot caption".into(),
            storage_tier: "HOT".into(),
            attributes: BTreeMap::new(),
            rls_stamp: None,
        },
    )
    .unwrap();
    db.put_computer_action(ComputerAction {
        action_id: "act_rrf".into(),
        trace_id: l_tid,
        span_id: Some(l_sid),
        user_id: "u1".into(),
        step_index: 2,
        timestamp_ns: base_ns + 20,
        action_type: ComputerActionType::Click,
        x: Some(10),
        y: Some(20),
        end_x: None,
        end_y: None,
        button: "left".into(),
        text_input: "zebrakw".into(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: "#btn".into(),
        app_name: "Browser".into(),
        window_title: "Page".into(),
        url: "https://example.test".into(),
        viewport_w: Some(1280),
        viewport_h: Some(720),
        before_media_id: None,
        after_media_id: None,
        audio_media_id: None,
        latency_ms: 0.0,
        succeeded: true,
        attributes: BTreeMap::new(),
        rls_stamp: None,
    })
    .unwrap();
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_rrf".into(),
        session_id: "sess_rrf".into(),
        trace_id: l_tid,
        span_id: Some(l_sid),
        user_id: "u1".into(),
        turn_index: 1,
        speaker: VoiceSpeaker::User,
        speech_start_ns: base_ns + 30,
        speech_end_ns: base_ns + 40,
        spoken_text: "zebrakw".into(),
        ..VoiceTurn::default()
    })
    .unwrap();

    let rows_of = |sql: &str| db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db.flush().unwrap();
        }
        // Generic BM25: every span holding the term scores, and s01 and s02 tie exactly.
        let hits =
            rows_of("SELECT name FROM spans WHERE BM25_SCORE('zebrakw') > 0 ORDER BY name");
        let hit_names: Vec<&str> = hits.iter().map(|r| r[0].as_str().unwrap()).collect();
        assert_eq!(hit_names, ["s01", "s02", "s03", "s04"], "{phase}");
        let pair = rows_of(
            "SELECT name, BM25_SCORE('zebrakw') AS s FROM spans WHERE name IN ('s01','s02') ORDER BY name",
        );
        let (s1, s2) = (pair[0][1].as_f64().unwrap(), pair[1][1].as_f64().unwrap());
        assert!(
            s1 > 0.0 && (s1 - s2).abs() < 1e-12,
            "{phase}: s01 {s1} vs s02 {s2}"
        );

        // Compare by name, so rows with equal h may come back in either order.
        let by_name = |rows: &[Vec<JsonValue>]| -> Vec<(String, f64)> {
            let named: BTreeMap<String, f64> = rows
                .iter()
                .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].as_f64().unwrap()))
                .collect();
            named.into_iter().collect()
        };
        let topk = rows_of(&format!(
            "SELECT name,{KW_RRF} AS h FROM spans ORDER BY h DESC LIMIT {n}"
        ));
        assert_eq!(topk.len(), n as usize, "{phase}: {topk:?}");
        let topk_named = by_name(&topk);
        for sql in [
            format!("SELECT name,{KW_RRF} AS h FROM spans ORDER BY h DESC"),
            format!("SELECT name,{KW_RRF} AS h FROM spans AS s ORDER BY h DESC, span_id LIMIT {n}"),
        ] {
            let generic = by_name(&rows_of(&sql));
            assert_eq!(generic.len(), topk_named.len(), "{phase} {sql}: {generic:?}");
            for (g, t) in generic.iter().zip(&topk_named) {
                assert_eq!(g.0, t.0, "{phase} {sql}: {generic:?} vs {topk_named:?}");
                assert!((g.1 - t.1).abs() < 1e-9, "{phase} {sql}: {g:?} vs {t:?}");
            }
        }

        // s01..s04 each add one lexical term 1/(60 + rank) with ranks 1..=4, s01 above s02.
        // Every other span has only its vector term 1/(60 + i).
        let mut lexical: Vec<(u64, u64)> = Vec::new();
        for row in &topk {
            let name = row[0].as_str().unwrap();
            let i: u64 = name[1..].parse().unwrap();
            let rest = row[1].as_f64().unwrap() - 1. / (60. + i as f64);
            if i <= 4 {
                let rank = 1. / rest - 60.;
                assert!(
                    (rank - rank.round()).abs() < 1e-6 && (1.0..=4.0).contains(&rank.round()),
                    "{phase}: {name} lexical rank {rank}"
                );
                lexical.push((rank.round() as u64, i));
            } else {
                assert!(rest.abs() < 1e-9, "{phase}: {name} has a lexical term {rest}");
            }
        }
        lexical.sort_unstable();
        let ranks: Vec<u64> = lexical.iter().map(|&(rank, _)| rank).collect();
        assert_eq!(ranks, [1, 2, 3, 4], "{phase}: {lexical:?}");
        let position = |i: u64| lexical.iter().position(|&(_, s)| s == i).unwrap();
        assert!(position(1) < position(2), "{phase}: {lexical:?}");
    }
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}

/// `RRF(...) ... LIMIT k` keeps a window of each leg (81 spans for the default weights, 25 for
/// weights 5 and 1) and, for a window span outside the other leg's window, counts the distinct
/// spans ranked ahead of it in that leg. With weights 5 and 1 the top 10 includes BM25 leaders
/// whose vector rank lies past the vector window, so their scores depend on those counts. The
/// top 10 must equal an independent rank oracle and the generic ranker's values. After spans
/// 20 to 250 are ingested a second time, it must still equal the oracle over distinct spans: a
/// span counts once in each leg however many rows it has.
///
/// The windows are used only when fusing the full legs could need more than half of the query
/// memory left, so the top-k query runs under a 512 KiB budget: about 0.9 KiB per stored row
/// for 400 rows is more than half of it, and the windows need far less. Under an ample budget
/// the same query fuses the full legs in one read and must return the same rows and values.
#[test]
fn windowed_rrf_counts_deep_ranks_and_repeated_rows_once() {
    const WINDOW_BUDGET: usize = 512 << 10;
    let n = 400usize;
    // Span i holds 1 + i % 3 copies of `needle` out of 3 words, so the BM25 leg orders by that
    // count and then by span ID. The cosine distance to [1,0,0,0] grows with i.
    let needles = |i: usize| 1 + i % 3;
    let make = |i: usize| {
        let words: Vec<&str> = (0..3)
            .map(|w| if w < needles(i) { "needle" } else { "filler" })
            .collect();
        Span {
            trace_id: TraceId(((i + 1) as u128).to_be_bytes()),
            span_id: SpanId(((i + 1) as u64).to_be_bytes()),
            name: format!("w{i:03}"),
            output_text: words.join(" "),
            embedding: Some(vec![1.0, (i as f32 + 1.0) / 100.0, 0.0, 0.0]),
            start_ns: 1_750_000_000_000_000_000 + i as u64,
            end_ns: 1_750_000_000_000_001_000 + i as u64,
            ..Default::default()
        }
    };
    let oracle = |wb: f64, wv: f64| -> Vec<(String, f64)> {
        let mut lexical: Vec<usize> = (0..n).collect();
        lexical.sort_by_key(|&i| (std::cmp::Reverse(needles(i)), i));
        let mut lexical_rank = vec![0usize; n];
        for (rank, &i) in lexical.iter().enumerate() {
            lexical_rank[i] = rank + 1;
        }
        let score: Vec<f64> = lexical_rank
            .iter()
            .enumerate()
            .map(|(i, &rb)| wb / (60.0 + rb as f64) + wv / (60.0 + (i + 1) as f64))
            .collect();
        let mut fused: Vec<usize> = (0..n).collect();
        fused.sort_by(|&a, &b| score[b].total_cmp(&score[a]).then(a.cmp(&b)));
        fused
            .into_iter()
            .take(10)
            .map(|i| (format!("w{i:03}"), score[i]))
            .collect()
    };
    let path = std::env::temp_dir().join(format!("rrf_window_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    cfg.vector_dim = 4;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans((0..n).map(make).collect()).unwrap();
    let check = |phase: &str, with_generic: bool| {
        for (wb, wv) in [(1.0, 1.0), (5.0, 1.0)] {
            let rrf = format!(
                "RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding,[1,0,0,0]), 60, {wb}, {wv})"
            );
            let sql = format!("SELECT name, {rrf} AS h FROM spans ORDER BY h DESC LIMIT 10");
            let (got, windowed) = run_budgeted(&db, &sql, WINDOW_BUDGET);
            assert_eq!(
                windowed, 1,
                "{phase} wb={wb}: the windows answer under {WINDOW_BUDGET} bytes"
            );
            let (full, windowed) = run_budgeted(&db, &sql, 1 << 30);
            assert_eq!(
                windowed, 0,
                "{phase} wb={wb}: an ample budget fuses the full legs in one read"
            );
            assert_eq!(got, full, "{phase} wb={wb}: windows and full legs");
            // The public query path, under the store's own budget, returns the same rows.
            let public: Vec<(String, f64)> = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("{sql}: {e}"))
                .rows
                .iter()
                .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].as_f64().unwrap()))
                .collect();
            assert_eq!(public, got, "{phase} wb={wb}: db.query and the windows");
            let want = oracle(wb, wv);
            assert_eq!(got.len(), 10, "{phase} wb={wb}: {got:?}");
            for ((name, h), (want_name, want_h)) in got.iter().zip(&want) {
                assert_eq!(name, want_name, "{phase} wb={wb}: {got:?} vs {want:?}");
                assert!(
                    (h - want_h).abs() < 1e-12,
                    "{phase} wb={wb}: {name} scored {h}, expected {want_h}"
                );
            }
            if with_generic {
                let sql = format!("SELECT name, {rrf} AS h FROM spans ORDER BY h DESC");
                let generic = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
                for (name, h) in &got {
                    let row = generic
                        .iter()
                        .find(|r| r[0].as_str() == Some(name.as_str()))
                        .unwrap_or_else(|| panic!("{phase}: {name} missing from {sql}"));
                    let g = row[1].as_f64().unwrap();
                    assert!((g - h).abs() < 1e-12, "{phase} wb={wb}: {name} {h} vs generic {g}");
                }
            }
        }
    };
    check("hot", true);
    db.flush().unwrap();
    check("cold", true);
    db.ingest_spans((20..=250).map(make).collect()).unwrap();
    check("repeated rows, hot", false);
    db.flush().unwrap();
    check("repeated rows, cold", false);
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}

/// Runs `sql` with its own query memory budget of `budget` bytes on the SQL vector top-k route.
/// Returns the `(name, h)` rows and the number of answers the per-leg `RRF` windows gave.
fn run_budgeted(db: &TrajectDb, sql: &str, budget: usize) -> (Vec<(String, f64)>, u64) {
    use trajectdb::query::executor::{QueryExecutionContext, execute_statement_with_ctx};
    use trajectdb::query::parser::parse_query;
    let qctx = QueryExecutionContext::new(None, budget, None);
    let stmt = parse_query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    let rows = execute_statement_with_ctx(db, stmt, None, "__default__", &qctx)
        .unwrap_or_else(|e| panic!("{sql} with a {budget}-byte budget: {e}"))
        .rows;
    assert_eq!(qctx.exec_stats.vector_topk_routes(), 1, "{sql}");
    let named = rows
        .iter()
        .map(|r| (r[0].as_str().unwrap().to_owned(), r[1].as_f64().unwrap()))
        .collect();
    (named, qctx.exec_stats.rrf_window_answers())
}

/// A flushed store of `n` spans with `dim`-dimension embeddings. Span i is named `prefix` plus
/// i, has trace and span ID i + 1, the output text `text(i)` and an embedding whose cosine
/// distance to `[1,0,...]` never decreases with i, so the vector leg ranks span i at i + 1.
fn ranked_store(
    prefix: &str,
    n: usize,
    dim: usize,
    text: impl Fn(usize) -> String,
) -> (std::path::PathBuf, TrajectDb) {
    let dir = format!("rrf_{prefix}_{}", SpanId::new_random().to_hex());
    let path = std::env::temp_dir().join(dir);
    let mut cfg = DbConfig::new(&path);
    cfg.enable_query_cache = false;
    cfg.disable_inmem_secondary_indexes = true;
    cfg.vector_dim = dim;
    let db = TrajectDb::open(cfg).unwrap();
    let make = |i: usize| {
        let mut embedding = vec![0f32; dim];
        embedding[0] = 1.0;
        embedding[1] = (i + 1) as f32 / n as f32;
        Span {
            trace_id: TraceId(((i + 1) as u128).to_be_bytes()),
            span_id: SpanId(((i + 1) as u64).to_be_bytes()),
            name: format!("{prefix}{i:05}"),
            output_text: text(i),
            embedding: Some(embedding),
            start_ns: 1_750_000_000_000_000_000 + i as u64,
            end_ns: 1_750_000_000_000_001_000 + i as u64,
            ..Default::default()
        }
    };
    for start in (0..n).step_by(10_000) {
        let end = (start + 10_000).min(n);
        db.ingest_spans((start..end).map(&make).collect()).unwrap();
        db.flush().unwrap();
    }
    (path, db)
}

/// Compares `got` with the oracle's `(name, h)` rows.
fn assert_top(what: &str, got: &[(String, f64)], want: &[(String, f64)]) {
    assert_eq!(got.len(), want.len(), "{what}: {got:?} vs {want:?}");
    for ((name, h), (want_name, want_h)) in got.iter().zip(want) {
        assert_eq!(name, want_name, "{what}: {got:?} vs {want:?}");
        assert!(
            (h - want_h).abs() < 1e-12,
            "{what}: {name} scored {h}, expected {want_h}"
        );
    }
}

/// Agreeing legs: every span has the same text, so every BM25 score ties and the BM25 leg ranks
/// span i at i + 1, as the vector leg does. Both windows hold spans 0 to 80, so no second read
/// is needed and the windows charge about 41 KB whatever the span count. Fusing the full legs of
/// 20,000 spans would charge about 18 MB, far above the 2 MiB budget, so the windows must
/// answer, with the oracle's rows and the same values as an ample budget. With
/// TRAJECTDB_VECTOR_STRESS=1 the store holds 50,100 spans with 1,536-dimension embeddings and the
/// budget is 64 MiB.
#[test]
fn windowed_rrf_fits_a_budget_the_full_legs_exceed() {
    let stress = std::env::var_os("TRAJECTDB_VECTOR_STRESS").is_some();
    let (n, dim, budget) = if stress {
        (50_100, 1_536, 64 << 20)
    } else {
        (20_000, 4, 2 << 20)
    };
    let (path, db) = ranked_store("a", n, dim, |_| "needle filler filler".to_owned());
    let query = format!("[1{}]", ",0".repeat(dim - 1));
    let sql = format!(
        "SELECT name, RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding,{query})) AS h \
         FROM spans ORDER BY h DESC LIMIT 10"
    );
    let want: Vec<(String, f64)> = (0..10usize)
        .map(|i| {
            let rank = (i + 1) as f64;
            (format!("a{i:05}"), 1.0 / (60.0 + rank) + 1.0 / (60.0 + rank))
        })
        .collect();
    let (got, windowed) = run_budgeted(&db, &sql, budget);
    assert_eq!(
        windowed, 1,
        "n={n}: the windows answer under {budget} bytes"
    );
    assert_top(&format!("n={n} windows"), &got, &want);
    let (full, windowed) = run_budgeted(&db, &sql, 1 << 30);
    assert_eq!(
        windowed, 0,
        "n={n}: an ample budget fuses the full legs in one read"
    );
    assert_eq!(got, full, "n={n}: windows and full legs");
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}

/// Unrelated legs: span i holds 1 + i % 3 copies of `needle` out of 3 words, so the BM25 leg
/// ranks every third span first, while the vector leg ranks span i at i + 1. The vector window's
/// spans then rank deep in the BM25 leg, and the second read keeps one 96-byte entry for each
/// span outside the BM25 window ranked ahead of the deepest of them: about two thirds of the
/// spans, about 1.3 MB for 20,000 spans. That memory grows with the span count, but stays
/// below fusing the full legs (about 0.9 KiB per span): under a 4 MiB budget the windows must
/// answer, with the oracle's rows and the same values as an ample budget. With
/// TRAJECTDB_VECTOR_STRESS=1 the store holds 50,100 spans with 1,536-dimension embeddings and the
/// budget is 64 MiB.
#[test]
fn windowed_rrf_with_unrelated_legs_counts_within_the_budget() {
    let stress = std::env::var_os("TRAJECTDB_VECTOR_STRESS").is_some();
    let (n, dim, budget) = if stress {
        (50_100, 1_536, 64 << 20)
    } else {
        (20_000, 4, 4 << 20)
    };
    let needles = |i: usize| 1 + i % 3;
    let (path, db) = ranked_store("u", n, dim, |i| {
        let words: Vec<&str> = (0..3)
            .map(|w| if w < needles(i) { "needle" } else { "filler" })
            .collect();
        words.join(" ")
    });
    let mut lexical: Vec<usize> = (0..n).collect();
    lexical.sort_by_key(|&i| (std::cmp::Reverse(needles(i)), i));
    let mut lexical_rank = vec![0usize; n];
    for (rank, &i) in lexical.iter().enumerate() {
        lexical_rank[i] = rank + 1;
    }
    let score: Vec<f64> = lexical_rank
        .iter()
        .enumerate()
        .map(|(i, &rb)| 1.0 / (60.0 + rb as f64) + 1.0 / (60.0 + (i + 1) as f64))
        .collect();
    let mut fused: Vec<usize> = (0..n).collect();
    fused.sort_by(|&a, &b| score[b].total_cmp(&score[a]).then(a.cmp(&b)));
    let want: Vec<(String, f64)> = fused
        .into_iter()
        .take(10)
        .map(|i| (format!("u{i:05}"), score[i]))
        .collect();
    let query = format!("[1{}]", ",0".repeat(dim - 1));
    let sql = format!(
        "SELECT name, RRF(BM25_SCORE('needle'), COSINE_DISTANCE(embedding,{query})) AS h \
         FROM spans ORDER BY h DESC LIMIT 10"
    );
    let (got, windowed) = run_budgeted(&db, &sql, budget);
    assert_eq!(
        windowed, 1,
        "n={n}: the windows answer under {budget} bytes"
    );
    assert_top(&format!("n={n} windows"), &got, &want);
    let (full, windowed) = run_budgeted(&db, &sql, 1 << 30);
    assert_eq!(
        windowed, 0,
        "n={n}: an ample budget fuses the full legs in one read"
    );
    assert_eq!(got, full, "n={n}: windows and full legs");
    drop(db);
    std::fs::remove_dir_all(path).unwrap();
}
