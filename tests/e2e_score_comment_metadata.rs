use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use trajectdb::cluster::multi_raft::MultiRaftCmd;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::TraceId;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra309_{tag}_{}",
            TraceId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn post_scores(db: &TrajectDb, body: &str) {
    let resp = handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/scores".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: body.as_bytes().to_vec(),
        },
    );
    assert_eq!(
        resp.status,
        201,
        "POST /api/v1/scores failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
}

#[test]
fn comment_preserves_project_id_and_lsm_key_across_flush_and_reopen() -> Result<()> {
    let dir = TempDir::new("regrade_flush_reopen");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0))?;
        post_scores(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2,"project_id":"acme"}"#,
        );
        post_scores(
            &db,
            r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9,"project_id":"acme","comment":"re-graded by reviewer"}"#,
        );

        let verify = |db: &TrajectDb, phase: &str| -> Result<()> {
            let rows = db
                .query("SELECT score_id, value_num, project_id, comment FROM scores WHERE score_id = 's1'")?
                .rows;
            assert_eq!(rows.len(), 1, "{phase}: expected 1 row, got {rows:?}");
            assert_eq!(rows[0][0], JsonValue::String("s1".into()), "{phase}");
            assert_eq!(rows[0][1], JsonValue::Float(0.9), "{phase}");
            assert_eq!(rows[0][2], JsonValue::String("acme".into()), "{phase}");
            assert_eq!(
                rows[0][3],
                JsonValue::String("re-graded by reviewer".into()),
                "{phase}"
            );

            let agg = db
                .query("SELECT count(), avg(value_num) FROM scores WHERE name = 'correctness'")?
                .rows;
            assert_eq!(agg.len(), 1, "{phase}");
            assert_eq!(agg[0][0], JsonValue::Int(1), "{phase}");
            assert!((agg[0][1].as_f64().unwrap() - 0.9).abs() < 1e-9, "{phase}");

            let proj = db
                .query("SELECT value_num FROM scores WHERE project_id = 'acme'")?
                .rows;
            assert_eq!(proj, vec![vec![JsonValue::Float(0.9)]], "{phase}");
            Ok(())
        };

        verify(&db, "memtable")?;
        db.flush()?;
        verify(&db, "after_flush")?;
    }

    let reopened = TrajectDb::open(DbConfig::new(&dir.0))?;
    let rows = reopened
        .query("SELECT score_id, value_num, project_id, comment FROM scores WHERE score_id = 's1'")?
        .rows;
    assert_eq!(rows.len(), 1, "after_reopen: expected 1 row, got {rows:?}");
    assert_eq!(rows[0][1], JsonValue::Float(0.9));
    assert_eq!(rows[0][2], JsonValue::String("acme".into()));
    assert_eq!(rows[0][3], JsonValue::String("re-graded by reviewer".into()));
    Ok(())
}

/// Checks 2 and 3 hold in the memtable, after a reopen that replays the WAL with no prior flush,
/// after a flush to SST and after a reopen from SST (check 5).
#[test]
fn reverse_order_all_rationale_aliases_and_dashed_uuid() -> Result<()> {
    const ALIASES: [&str; 5] = ["comment", "rationale", "reason", "eval_explanation", "notes"];
    let dir = TempDir::new("reverse_and_aliases");

    let check = |db: &TrajectDb, phase: &str| -> Result<()> {
        // Reverse order: the uncommented re-grade wins and keeps the project.
        let rev = db
            .query("SELECT value_num, project_id FROM scores WHERE score_id = 'rev1'")?
            .rows;
        assert_eq!(
            rev,
            vec![vec![JsonValue::Float(0.85), JsonValue::String("acme".into())]],
            "{phase}"
        );

        // Every rationale alias + dashed-UUID trace_id (non-canonical path in EvalScore::from_json).
        for (idx, field) in ALIASES.iter().enumerate() {
            let sid = format!("alias_{idx}");
            let rows = db
                .query(&format!(
                    "SELECT value_num, project_id, rationale FROM scores WHERE score_id = '{sid}'"
                ))?
                .rows;
            assert_eq!(rows.len(), 1, "{phase}: field={field}: got {rows:?}");
            assert_eq!(rows[0][0], JsonValue::Float(0.95), "{phase}: field={field}");
            assert_eq!(
                rows[0][1],
                JsonValue::String("acme".into()),
                "{phase}: field={field}"
            );
            assert_eq!(
                rows[0][2],
                JsonValue::String(format!("text via {field}")),
                "{phase}: field={field}"
            );
        }

        // Positive controls: multi-tenant isolation + JSON-object rationale.
        let iso_all = db
            .query("SELECT project_id, value_num FROM scores WHERE score_id = 'shared_id' ORDER BY project_id")?
            .rows;
        assert_eq!(iso_all.len(), 2, "{phase}");
        assert_eq!(
            db.query("SELECT value_num FROM scores WHERE score_id = 'shared_id' AND project_id = 'acme'")?
                .rows,
            vec![vec![JsonValue::Float(0.4)]],
            "{phase}"
        );
        assert_eq!(
            db.query("SELECT value_num FROM scores WHERE score_id = 'shared_id' AND project_id = 'globex'")?
                .rows,
            vec![vec![JsonValue::Float(0.8)]],
            "{phase}"
        );
        let jrows = db
            .query("SELECT project_id FROM scores WHERE score_id = 'json_rat_1'")?
            .rows;
        assert_eq!(jrows, vec![vec![JsonValue::String("acme".into())]], "{phase}");
        Ok(())
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0))?;

        // Reverse order: comment first, then uncommented re-grade.
        post_scores(
            &db,
            r#"{"score_id":"rev1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.3,"project_id":"acme","comment":"initial note"}"#,
        );
        post_scores(
            &db,
            r#"{"score_id":"rev1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.85,"project_id":"acme"}"#,
        );

        for (idx, field) in ALIASES.iter().enumerate() {
            let sid = format!("alias_{idx}");
            let tid = format!("4bf92f35-77b3-4da6-a3ce-929d0e0e473{idx}");
            let body1 = format!(
                r#"{{"score_id":"{sid}","trace_id":"{tid}","name":"metric_{idx}","value":0.1,"project_id":"acme"}}"#
            );
            let body2 = format!(
                r#"{{"score_id":"{sid}","trace_id":"{tid}","name":"metric_{idx}","value":0.95,"project_id":"acme","{field}":"text via {field}"}}"#
            );
            post_scores(&db, &body1);
            post_scores(&db, &body2);
        }

        post_scores(
            &db,
            r#"{"score_id":"shared_id","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"iso","value":0.4,"project_id":"acme"}"#,
        );
        post_scores(
            &db,
            r#"{"score_id":"shared_id","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"iso","value":0.8,"project_id":"globex"}"#,
        );
        let json_rat = json::parse(
            r#"{"score_id":"json_rat_1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"jrat","value":0.6,"rationale":"{\"project_id\":\"acme\",\"note\":\"x\"}"}"#,
        )?;
        db.ingest_score_json_as_role(&[json_rat], None)?;

        check(&db, "memtable")?;
        // Dropped without FLUSH, as after kill -9.
    }
    {
        // Every commented score above is rebuilt from the WAL alone.
        let db = TrajectDb::open(DbConfig::new(&dir.0))?;
        check(&db, "wal_replay")?;
        db.flush()?;
        check(&db, "after_flush")?;
    }
    check(&TrajectDb::open(DbConfig::new(&dir.0))?, "after_reopen")
}

#[test]
fn clickhouse_insert_tracer_eval_logger_v2_preserves_metadata_with_reason() -> Result<()> {
    let dir = TempDir::new("ch_eval_logger");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0))?;
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/".into(),
                query: "query=INSERT%20INTO%20tracer_eval_logger_v2%20FORMAT%20JSONEachRow".into(),
                headers: HashMap::new(),
                body: br#"{"id":"r1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","custom_eval_config_id":"cfg-1","tracer_project_id":"acme","annotator_id":"u7","output_float":0.7,"reason":"too verbose"}"#.to_vec(),
            },
        );
        assert_eq!(
            resp.status,
            200,
            "ClickHouse INSERT failed: {}",
            String::from_utf8_lossy(&resp.body)
        );

        let verify = |db: &TrajectDb, phase: &str| -> Result<()> {
            let rows = db
                .query("SELECT project_id, custom_eval_config_id, annotator_id, rationale FROM scores WHERE score_id = 'r1'")?
                .rows;
            assert_eq!(rows.len(), 1, "{phase}: {rows:?}");
            assert_eq!(rows[0][0], JsonValue::String("acme".into()), "{phase}");
            assert_eq!(rows[0][1], JsonValue::String("cfg-1".into()), "{phase}");
            assert_eq!(rows[0][2], JsonValue::String("u7".into()), "{phase}");
            assert_eq!(rows[0][3], JsonValue::String("too verbose".into()), "{phase}");

            let proj = db
                .query("SELECT score_id FROM scores WHERE project_id = 'acme'")?
                .rows;
            assert_eq!(proj, vec![vec![JsonValue::String("r1".into())]], "{phase}");

            let grp = db
                .query("SELECT custom_eval_config_id, count() FROM scores GROUP BY custom_eval_config_id")?
                .rows;
            assert_eq!(
                grp,
                vec![vec![JsonValue::String("cfg-1".into()), JsonValue::Int(1)]],
                "{phase}"
            );
            Ok(())
        };

        verify(&db, "memtable")?;
        db.flush()?;
        verify(&db, "after_flush")?;
    }

    let reopened = TrajectDb::open(DbConfig::new(&dir.0))?;
    let rows = reopened
        .query("SELECT project_id, custom_eval_config_id, annotator_id FROM scores WHERE score_id = 'r1'")?
        .rows;
    assert_eq!(
        rows,
        vec![vec![
            JsonValue::String("acme".into()),
            JsonValue::String("cfg-1".into()),
            JsonValue::String("u7".into()),
        ]]
    );
    Ok(())
}

fn score(raw: &str) -> Result<EvalScore> {
    EvalScore::from_json(&json::parse(raw)?)
}

fn replicate(items: &[(EvalScore, bool)]) -> Result<Vec<(EvalScore, bool)>> {
    let MultiRaftCmd::IngestScoreBatch { scores_json, .. } =
        MultiRaftCmd::from_scores_lww_scoped(1, items, None, None)
    else {
        panic!("expected IngestScoreBatch");
    };
    MultiRaftCmd::parse_scores_lww_json(&scores_json)
}

/// Multi-Raft score batches (and Raft snapshots / rebalance transfers, which use the same
/// encoder) must keep a commented score's project/config/annotator/session metadata, so every
/// replica stores it under the same scoped key as the leader.
#[test]
fn replicated_commented_score_keeps_scope_and_key() -> Result<()> {
    let commented = score(
        r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9,"version_ns":2,"project_id":"acme","session_id":"sess-1","custom_eval_config_id":"cfg-1","annotator_id":"u7","comment":"re-graded by reviewer"}"#,
    )?;
    let dashed = score(
        r#"{"score_id":"s2","trace_id":"4bf92f35-77b3-4da6-a3ce-929d0e0e4736","name":"correctness","value":0.1,"project_id":"acme","reason":"too verbose"}"#,
    )?;
    let plain = score(
        r#"{"score_id":"s3","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.5,"project_id":"acme"}"#,
    )?;
    let json_rationale = score(
        r#"{"score_id":"s4","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"jrat","value":0.6,"rationale":"{\"project_id\":\"acme\",\"note\":\"x\"}"}"#,
    )?;
    assert_eq!(commented.tenant_scope(), "acme");
    assert!(commented.lsm_key().contains(":t=acme:"), "{}", commented.lsm_key());

    let items = vec![
        (commented.clone(), false),
        (dashed.clone(), false),
        (plain.clone(), false),
        (json_rationale.clone(), false),
        (dashed.clone(), true),
    ];
    let parsed = replicate(&items)?;
    assert_eq!(parsed.len(), items.len());
    for ((orig, del), (got, got_del)) in items.iter().zip(&parsed) {
        let id = &orig.score_id;
        assert_eq!(got.lsm_key(), orig.lsm_key(), "{id}: replica key");
        assert_eq!(got.tenant_scope(), orig.tenant_scope(), "{id}: replica scope");
        assert_eq!(got.display_rationale(), orig.display_rationale(), "{id}: comment");
        assert_eq!(got.display_trace_id(), orig.display_trace_id(), "{id}: trace id");
        assert_eq!(got_del, del, "{id}: tombstone flag");
        if !*del {
            assert_eq!(
                got.parse_rationale_metadata(),
                orig.parse_rationale_metadata(),
                "{id}: metadata"
            );
            // A second hop (snapshot of a replica, rebalance of a replicated row) is stable.
            assert_eq!(
                got.to_replication_json().to_canonical_string(),
                orig.to_replication_json().to_canonical_string(),
                "{id}: re-encoding"
            );
        }
    }
    let meta = parsed[0].0.parse_rationale_metadata().expect("metadata kept");
    for (k, v) in [
        ("project_id", "acme"),
        ("session_id", "sess-1"),
        ("custom_eval_config_id", "cfg-1"),
        ("annotator_id", "u7"),
    ] {
        assert_eq!(meta.get(k), Some(&JsonValue::String(v.into())), "{k}");
    }
    // The public form still shows only the reviewer's text.
    assert_eq!(
        commented.to_json().get("rationale"),
        Some(&JsonValue::String("re-graded by reviewer".into()))
    );

    // Applying the replicated commands on a node: the commented re-grade replaces the earlier
    // uncommented score instead of adding a second, unscoped row.
    let dir = TempDir::new("replicated_regrade");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let first = score(
        r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2,"version_ns":1,"project_id":"acme"}"#,
    )?;
    db.put_scores_lww(replicate(&[(first, false)])?)?;
    db.put_scores_lww(replicate(&[(commented.clone(), false)])?)?;
    let rows = db
        .query("SELECT score_id, value_num, project_id, comment FROM scores WHERE score_id = 's1'")?
        .rows;
    assert_eq!(
        rows,
        vec![vec![
            JsonValue::String("s1".into()),
            JsonValue::Float(0.9),
            JsonValue::String("acme".into()),
            JsonValue::String("re-graded by reviewer".into()),
        ]]
    );

    // Rebalance export: the coordinator reads this exact column list from the source shard,
    // rebuilds each score with `from_json` and sends `to_replication_json` to the new shard.
    let export = db.query(
        "SELECT score_id, trace_id, span_id, name, value_num, value_bool, value_cat, source, evaluator_version, rationale, experiment_id, dataset_item_id, created_ns, version_ns, project_id, session_id, target_type, custom_eval_config_id, annotator_id FROM scores WHERE score_id = 's1'",
    )?;
    assert_eq!(export.rows.len(), 1);
    let row: BTreeMap<String, JsonValue> = export
        .columns
        .iter()
        .cloned()
        .zip(export.rows[0].iter().cloned())
        .collect();
    let exported = EvalScore::from_json(&JsonValue::Object(row))?;
    let transferred = EvalScore::from_json(&exported.to_replication_json())?;
    assert_eq!(transferred.lsm_key(), commented.lsm_key());
    assert_eq!(transferred.tenant_scope(), "acme");
    assert_eq!(transferred.display_rationale(), "re-graded by reviewer");
    Ok(())
}

/// Control (a): two uncommented posts of one score under one project leave one row. A human
/// score with a comment is listed by `GET /api/v1/annotations` with the comment text only, not
/// the stored `\n__meta__:{...}` suffix that keeps its project and annotator.
#[test]
fn uncommented_control_and_annotations_list_plain_comment() -> Result<()> {
    let dir = TempDir::new("control_a_annotations");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    post_scores(
        &db,
        r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.2,"project_id":"acme"}"#,
    );
    post_scores(
        &db,
        r#"{"score_id":"s1","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","name":"correctness","value":0.9,"project_id":"acme"}"#,
    );
    assert_eq!(
        db.query("SELECT value_num, project_id FROM scores WHERE score_id = 's1'")?
            .rows,
        vec![vec![JsonValue::Float(0.9), JsonValue::String("acme".into())]]
    );

    post_scores(
        &db,
        r#"{"score_id":"a1","trace_id":"5bf92f3577b34da6a3ce929d0e0e4736","name":"helpfulness","value":0.7,"project_id":"acme","annotator_id":"u7","comment":"looks right"}"#,
    );
    // The stored row keeps its scope, so its rationale carries the metadata suffix.
    assert_eq!(
        db.query("SELECT project_id, annotator_id FROM scores WHERE score_id = 'a1'")?
            .rows,
        vec![vec![
            JsonValue::String("acme".into()),
            JsonValue::String("u7".into()),
        ]]
    );
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/annotations".into(),
            query: "trace_id=5bf92f3577b34da6a3ce929d0e0e4736".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "GET /api/v1/annotations failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let list = json::parse(&String::from_utf8_lossy(&resp.body))?;
    let items = match &list {
        JsonValue::Array(items) => items,
        other => panic!("expected a JSON array, got {other:?}"),
    };
    let ann = items
        .iter()
        .find(|a| a.get("annotation_id").and_then(|v| v.as_str()) == Some("a1"))
        .expect("annotation a1 must be listed");
    assert_eq!(
        ann.get("comment"),
        Some(&JsonValue::String("looks right".into()))
    );
    Ok(())
}

/// Data written by earlier builds: a commented score lost its `project_id` and sits under an
/// unscoped key. Writing the same score again with its project retires that row, both for a
/// canonical span ID (the old key uses the span hex) and for a non-canonical one (the old key
/// uses the raw span ID). The first post of each pair writes exactly such an unscoped row.
#[test]
fn scoped_regrade_retires_unscoped_legacy_rows() -> Result<()> {
    let dir = TempDir::new("legacy_repair");
    let cases = [("hex1", "00f067aa0ba902b7"), ("raw1", "obs-legacy-1")];
    let check = |db: &TrajectDb, phase: &str| -> Result<()> {
        for (sid, _) in cases {
            let rows = db
                .query(&format!(
                    "SELECT value_num, project_id, comment FROM scores WHERE score_id = '{sid}'"
                ))?
                .rows;
            assert_eq!(
                rows,
                vec![vec![
                    JsonValue::Float(0.9),
                    JsonValue::String("acme".into()),
                    JsonValue::String("re-graded".into()),
                ]],
                "{phase}: {sid}"
            );
        }
        Ok(())
    };
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0))?;
        for (sid, span) in cases {
            post_scores(
                &db,
                &format!(
                    r#"{{"score_id":"{sid}","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"{span}","name":"correctness","value":0.2,"version_ns":1,"comment":"first pass"}}"#
                ),
            );
            post_scores(
                &db,
                &format!(
                    r#"{{"score_id":"{sid}","trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"{span}","name":"correctness","value":0.9,"version_ns":2,"project_id":"acme","comment":"re-graded"}}"#
                ),
            );
        }
        check(&db, "memtable")?;
        db.flush()?;
        check(&db, "after_flush")?;
    }
    check(&TrajectDb::open(DbConfig::new(&dir.0))?, "after_reopen")
}

/// A score materialized view reads the comment as `SELECT rationale FROM scores` shows it, not
/// the stored text with the `\n__meta__:{...}` suffix that keeps the score's scope. Two scores
/// with the same comment under different projects fall into one group.
#[test]
fn score_mv_over_rationale_sees_the_plain_comment() -> Result<()> {
    let dir = TempDir::new("mv_rationale");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    db.query(
        "CREATE MATERIALIZED VIEW rat_mv ENGINE = AggregatingMergeTree() ORDER BY rationale \
         AS SELECT rationale, countState() AS c FROM scores GROUP BY rationale",
    )?;
    post_scores(
        &db,
        r#"{"score_id":"m1","trace_id":"6bf92f3577b34da6a3ce929d0e0e4736","name":"helpfulness","value":0.7,"project_id":"acme","annotator_id":"u7","comment":"looks right"}"#,
    );
    post_scores(
        &db,
        r#"{"score_id":"m2","trace_id":"7bf92f3577b34da6a3ce929d0e0e4736","name":"helpfulness","value":0.4,"project_id":"globex","comment":"looks right"}"#,
    );
    // Control: the base table shows each comment without its scope suffix.
    assert_eq!(
        db.query("SELECT rationale FROM scores WHERE name = 'helpfulness' ORDER BY score_id")?
            .rows,
        vec![
            vec![JsonValue::String("looks right".into())],
            vec![JsonValue::String("looks right".into())],
        ]
    );
    let rows = db
        .query("SELECT rationale, countMerge(c) FROM rat_mv GROUP BY rationale")?
        .rows;
    assert_eq!(rows.len(), 1, "one group for one comment: {rows:?}");
    assert_eq!(rows[0][0], JsonValue::String("looks right".into()), "{rows:?}");
    assert_eq!(rows[0][1].as_i64(), Some(2), "{rows:?}");
    Ok(())
}

/// Every score `GET /api/v1/internal/shard/export_scores` returns, keyed by `score_id`.
fn export_scores(db: &TrajectDb) -> Result<BTreeMap<String, EvalScore>> {
    let resp = handle_request(
        db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/internal/shard/export_scores".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "GET /api/v1/internal/shard/export_scores failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let v = json::parse(&String::from_utf8_lossy(&resp.body))?;
    let rows = v
        .get("scores")
        .and_then(|x| x.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    assert_eq!(v.get("count").and_then(|x| x.as_u64()), Some(rows.len() as u64));
    let mut out = BTreeMap::new();
    for row in &rows {
        let sc = EvalScore::from_json(row)?;
        out.insert(sc.score_id.clone(), sc);
    }
    Ok(out)
}

/// A rebalance moves scores with the shard's internal score export, which returns each score in
/// its lossless replication form. A score scoped only by `tenant_id`, `org_id` or `workspace_id`
/// (none has a SQL column), or carrying a comment, a non-canonical span ID and other metadata,
/// keeps its key, scope, comment and metadata on the target shard after the coordinator imports
/// it through `POST /api/v1/scores`. The SQL export, which the coordinator still uses for a source
/// shard on an earlier release, loses such a scope.
#[test]
fn rebalance_score_export_keeps_scope_that_has_no_sql_column() -> Result<()> {
    let src_dir = TempDir::new("export_src");
    let dst_dir = TempDir::new("export_dst");
    let src = TrajectDb::open(DbConfig::new(&src_dir.0))?;
    let dst = TrajectDb::open(DbConfig::new(&dst_dir.0))?;
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let scopes = [("t1", "tenant_id", "tenant-a"), ("o1", "org_id", "org-a"), ("w1", "workspace_id", "ws-a")];
    for (id, key, value) in scopes {
        post_scores(
            &src,
            &format!(
                r#"{{"score_id":"{id}","trace_id":"{trace}","name":"correctness","value":0.9,"version_ns":5,"{key}":"{value}","comment":"checked by reviewer"}}"#
            ),
        );
    }
    post_scores(
        &src,
        &format!(
            r#"{{"score_id":"p1","trace_id":"{trace}","span_id":"obs-7","name":"helpfulness","value":0.7,"version_ns":5,"project_id":"acme","session_id":"sess-1","custom_eval_config_id":"cfg-1","annotator_id":"u7","target_type":"span","comment":"looks right"}}"#
        ),
    );

    let exported = export_scores(&src)?;
    assert_eq!(exported.len(), 4, "{exported:?}");
    for (id, _, value) in scopes {
        assert_eq!(exported[id].tenant_scope(), value, "{id}: exported scope");
    }

    // The coordinator rebuilds each exported score and sends its replication form to the target.
    let transfer: Vec<JsonValue> = exported.values().map(EvalScore::to_replication_json).collect();
    post_scores(&dst, &JsonValue::Array(transfer).to_canonical_string());

    let imported = export_scores(&dst)?;
    assert_eq!(
        imported.keys().collect::<Vec<_>>(),
        exported.keys().collect::<Vec<_>>()
    );
    for (id, orig) in &exported {
        let got = &imported[id];
        assert_eq!(got.lsm_key(), orig.lsm_key(), "{id}: key on the target shard");
        assert_eq!(got.tenant_scope(), orig.tenant_scope(), "{id}: scope");
        assert_eq!(got.display_rationale(), orig.display_rationale(), "{id}: comment");
        assert_eq!(got.display_span_id(), orig.display_span_id(), "{id}: span id");
        assert_eq!(
            got.parse_rationale_metadata(),
            orig.parse_rationale_metadata(),
            "{id}: metadata"
        );
        assert_eq!(got.value_num, orig.value_num, "{id}: value");
    }
    // One row per score on the target, under its scope.
    for (id, key, value) in scopes {
        let rows = dst
            .query(&format!("SELECT score_id FROM scores WHERE score_id = '{id}'"))?
            .rows;
        assert_eq!(rows.len(), 1, "{id} ({key}={value}): {rows:?}");
    }

    // Control: the SQL column list loses a scope that has no column, so the score would land
    // under an unscoped key.
    let sql = src.query(
        "SELECT score_id, trace_id, span_id, name, value_num, value_bool, value_cat, source, evaluator_version, rationale, experiment_id, dataset_item_id, created_ns, version_ns, project_id, session_id, target_type, custom_eval_config_id, annotator_id FROM scores WHERE score_id = 't1'",
    )?;
    assert_eq!(sql.rows.len(), 1);
    let row: BTreeMap<String, JsonValue> = sql
        .columns
        .iter()
        .cloned()
        .zip(sql.rows[0].iter().cloned())
        .collect();
    let via_sql = EvalScore::from_json(&JsonValue::Object(row))?;
    assert_ne!(via_sql.lsm_key(), exported["t1"].lsm_key());
    Ok(())
}

/// The internal score export is not filtered by row-level security, so it refuses with 403 an
/// admin role whose SQL reads a policy filters, instead of handing it every tenant's scores. A
/// superuser and an admin role that no policy binds are served.
#[test]
fn score_export_refuses_an_admin_role_bound_by_row_level_security() -> Result<()> {
    use trajectdb::security::{RlsPolicy, RoleDef};

    let dir = TempDir::new("export_rls");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    for (id, tenant) in [("a1", "tenant-a"), ("b1", "tenant-b")] {
        post_scores(
            &db,
            &format!(
                r#"{{"score_id":"{id}","trace_id":"{trace}","name":"correctness","value":0.9,"version_ns":5,"tenant_id":"{tenant}"}}"#
            ),
        );
    }
    let role = |name: &str, superuser: bool, key: &str| RoleDef {
        role_name: name.into(),
        is_superuser: superuser,
        can_write: true,
        can_admin: true,
        allowed_tables: std::collections::HashSet::from(["*".to_string()]),
        api_key: Some(key.into()),
        created_ns: 1,
    };
    db.create_role(role("tenant_a_admin", false, "k-tenant-a-admin"))?;
    db.create_policy(RlsPolicy {
        role_name: "tenant_a_admin".into(),
        policy_name: "tenant_a_only".into(),
        table_name: "*".into(),
        filter_column: "tenant_id".into(),
        filter_value: "tenant-a".into(),
        created_ns: 1,
    })?;
    db.create_role(role("unbound_admin", false, "k-unbound-admin"))?;
    db.create_role(role("root_admin", true, "k-root-admin"))?;

    let export_status = |key: &str| {
        handle_request(
            &db,
            &HttpRequest {
                method: "GET".into(),
                path: "/api/v1/internal/shard/export_scores".into(),
                query: String::new(),
                headers: HashMap::from([("x-api-key".to_string(), key.to_string())]),
                body: Vec::new(),
            },
        )
        .status
    };
    assert_eq!(export_status("k-tenant-a-admin"), 403, "an admin bound by a policy");
    assert_eq!(export_status("k-unbound-admin"), 200, "an admin without a policy");
    assert_eq!(export_status("k-root-admin"), 200, "a superuser");
    Ok(())
}
