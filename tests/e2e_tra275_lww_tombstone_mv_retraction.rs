use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use trajectdb::RetentionPolicy;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_repro_span(span_hex: &str, cost: f64, ver: i64, deleted: bool) -> Span {
    let tid = TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").unwrap();
    let sid = SpanId::from_hex(span_hex).unwrap();
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".into(), JsonValue::Int(ver));
    if deleted {
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: "gpt-4o".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_050_000_000,
        cost_usd: cost,
        attributes: attrs,
        ..Default::default()
    }
}

fn query_mv_count_sum(db: &TrajectDb) -> Vec<(String, i64, f64)> {
    let qr = db
        .query("SELECT model, countMerge(c), sumMerge(cost) FROM mv_cost GROUP BY model")
        .expect("query mv_cost");
    qr.rows
        .into_iter()
        .map(|r| {
            let m = r[0].as_str().unwrap_or("").to_string();
            let c = r[1].as_i64().unwrap_or(0);
            let s = r[2].as_f64().unwrap_or(0.0);
            (m, c, s)
        })
        .collect()
}

fn query_base_count_sum(db: &TrajectDb) -> Vec<(String, i64, f64)> {
    let qr = db
        .query("SELECT model, count(), sum(cost_usd) FROM spans GROUP BY model")
        .expect("query spans");
    qr.rows
        .into_iter()
        .map(|r| {
            let m = r[0].as_str().unwrap_or("").to_string();
            let c = r[1].as_i64().unwrap_or(0);
            let s = r[2].as_f64().unwrap_or(0.0);
            (m, c, s)
        })
        .collect()
}

#[test]
fn tra275_lww_tombstones_retract_span_mv_local_and_survive_restart() {
    let dir = TempDirGuard::new("tdb_tra275_local");
    let mv_ddl = "CREATE MATERIALIZED VIEW mv_cost ENGINE = AggregatingMergeTree() ORDER BY model \
                  AS SELECT model, countState() AS c, sumState(cost_usd) AS cost FROM spans GROUP BY model";

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(mv_ddl).expect("create mv");

        // 1. Positive control: v1 ingest of 2 spans.
        db.ingest_spans_dedup(vec![
            make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
            make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
        ])
        .expect("ingest v1");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);

        // 2. Tombstone b7 at v2 via ingest_spans_dedup (?dedup_span_id=1 / Kafka / NATS path).
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("tombstone b7");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: MV must retract tombstoned span b7"
        );
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        assert!(
            db.mv_catalog().is_span_coverage_valid(),
            "precise LWW tombstone retraction must keep coverage_valid=true"
        );

        // 7a. Identical tombstone retry changes nothing.
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("retry tombstone b7");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);

        // 7d. Higher-version live update on b8 (v3, cost 5.0) replaces prior contribution.
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b8", 5.0, 3, false)])
            .expect("update b8 to v3");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 5.0)]);

        // 7b. Stale tombstone (v1 after live v3) changes nothing.
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b8", 0.0, 1, true)])
            .expect("stale tombstone b8");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 5.0)]);
    }

    // 5. Restart and verify retracted state persists!
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 1");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 5.0)]);
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 5.0)]);

        // 4. Tombstone b8 at v4 via ingest_spans_lww_as_role (ClickHouse HTTP/TCP INSERT path).
        db.ingest_spans_lww_as_role(
            vec![make_repro_span("00f067aa0ba902b8", 0.0, 4, true)],
            None,
        )
        .expect("tombstone b8");
        assert!(
            query_mv_count_sum(&db).is_empty(),
            "TRA-275: gpt-4o group must disappear when all spans are tombstoned"
        );
        assert!(query_base_count_sum(&db).is_empty());
    }

    // Reopen again and verify empty MV persists!
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 2");
        assert!(query_mv_count_sum(&db).is_empty());
        assert!(query_base_count_sum(&db).is_empty());
    }
}

fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
    fs::create_dir_all(dst).expect("create copy destination");
    for entry in fs::read_dir(src).expect("read copy source") {
        let entry = entry.expect("dir entry");
        let to = dst.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            fs::copy(entry.path(), &to).expect("copy file");
        }
    }
}

/// TRA-275 closure item: a tombstone that is durable in the main WAL but whose MV
/// retraction never reached disk (crash between the WAL commit and the MV's own
/// write) must be replayed into the MV on open. Open-time replay used to skip
/// deleted spans, so the MV kept counting the deleted span forever.
#[test]
fn tra275_wal_tombstone_missed_by_mv_is_replayed_on_open() {
    let dir = TempDirGuard::new("tdb_tra275_replay");
    let bak = TempDirGuard::new("tdb_tra275_replay_bak");
    let mv_ddl = "CREATE MATERIALIZED VIEW mv_cost ENGINE = AggregatingMergeTree() ORDER BY model \
                  AS SELECT model, countState() AS c, sumState(cost_usd) AS cost FROM spans GROUP BY model";

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(mv_ddl).expect("create mv");
        db.ingest_spans(vec![
            make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
            make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
        ])
        .expect("ingest v1");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
        // Make the MV state and its watermark durable before the tombstone exists.
        db.flush().expect("flush");
    }

    let wm_name = "mv_watermark.lsn";
    copy_tree(&dir.0.join("mv_states"), &bak.0.join("mv_states"));
    fs::copy(dir.0.join("mv_catalog.json"), bak.0.join("mv_catalog.json"))
        .expect("back up mv_catalog.json");
    let had_wm = dir.0.join(wm_name).exists();
    if had_wm {
        fs::copy(dir.0.join(wm_name), bak.0.join(wm_name)).expect("back up mv watermark");
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 1");
        // The plain ingest path commits the tombstone to the main WAL.
        db.ingest_spans(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("tombstone b7");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        // No FLUSH: the tombstone stays in the WAL above the MV watermark.
    }

    // Roll the MV back to its pre-tombstone durable state, as if the process died after
    // the WAL commit and before the MV's retraction was written.
    fs::remove_dir_all(dir.0.join("mv_states")).expect("remove mv_states");
    copy_tree(&bak.0.join("mv_states"), &dir.0.join("mv_states"));
    fs::copy(bak.0.join("mv_catalog.json"), dir.0.join("mv_catalog.json"))
        .expect("restore mv_catalog.json");
    if had_wm {
        fs::copy(bak.0.join(wm_name), dir.0.join(wm_name)).expect("restore mv watermark");
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 2");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: open-time WAL replay must apply the tombstone the MV missed"
        );
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }

    // Replaying the same tombstone again on the next open changes nothing.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 3");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }
}

#[test]
fn tra275_lww_tombstones_retract_span_mv_stateless_s3_across_pods() {
    let pod_a_dir = TempDirGuard::new("tdb_tra275_s3_a");
    let pod_b_dir = TempDirGuard::new("tdb_tra275_s3_b");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("tra275-bucket", "tra275-prefix");

    let mv_ddl = "CREATE MATERIALIZED VIEW mv_cost ENGINE = AggregatingMergeTree() ORDER BY model \
                  AS SELECT model, countState() AS c, sumState(cost_usd) AS cost FROM spans GROUP BY model";

    {
        let cfg_a = DbConfig::new(&pod_a_dir.0).with_stateless_s3(Arc::clone(&store), s3_cfg.clone());
        let pod_a = TrajectDb::open(cfg_a).expect("open pod A");
        pod_a.query(mv_ddl).expect("create mv");
        pod_a
            .ingest_spans_lww(vec![
                make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
                make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
            ])
            .expect("ingest v1 s3");
        assert_eq!(query_mv_count_sum(&pod_a), vec![("gpt-4o".into(), 2, 3.0)]);
        assert_eq!(query_base_count_sum(&pod_a), vec![("gpt-4o".into(), 2, 3.0)]);

        pod_a
            .ingest_spans_lww(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("tombstone b7 s3");
        assert_eq!(
            query_mv_count_sum(&pod_a),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod A must retract b7"
        );
        assert_eq!(
            query_base_count_sum(&pod_a),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod A base table must match the MV after the b7 tombstone"
        );
    }

    // Open brand-new Pod B against the same S3 store and verify MV returns 1 / 2.0!
    {
        let cfg_b =
            DbConfig::new(&pod_b_dir.0).with_stateless_s3(Arc::clone(&store), s3_cfg.clone());
        let pod_b = TrajectDb::open(cfg_b).expect("open pod B");
        assert_eq!(
            query_mv_count_sum(&pod_b),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod B must see retracted MV state"
        );
        assert_eq!(
            query_base_count_sum(&pod_b),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod B base table must match the MV"
        );
    }

    // 5. Same-pod restart: Pod A reopens its own directory against the same bucket and still
    // sees the retraction. 4. It then tombstones b8, and the gpt-4o group must disappear.
    {
        let cfg_a =
            DbConfig::new(&pod_a_dir.0).with_stateless_s3(Arc::clone(&store), s3_cfg.clone());
        let pod_a = TrajectDb::open(cfg_a).expect("reopen pod A");
        assert_eq!(
            query_mv_count_sum(&pod_a),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod A must keep the b7 retraction across its own restart"
        );
        assert_eq!(
            query_base_count_sum(&pod_a),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275 stateless S3 Pod A base table must match the MV across its own restart"
        );
        pod_a
            .ingest_spans_lww(vec![make_repro_span("00f067aa0ba902b8", 0.0, 2, true)])
            .expect("tombstone b8 s3");
        assert!(
            query_mv_count_sum(&pod_a).is_empty(),
            "TRA-275 stateless S3: the gpt-4o group must disappear when b8 is tombstoned too"
        );
        assert!(
            query_base_count_sum(&pod_a).is_empty(),
            "TRA-275 stateless S3: the base gpt-4o group must disappear when b8 is tombstoned too"
        );
    }

    // Restart Pod A again, then open Pod B on the same bucket: both must see the empty MV.
    {
        let cfg_a =
            DbConfig::new(&pod_a_dir.0).with_stateless_s3(Arc::clone(&store), s3_cfg.clone());
        let pod_a = TrajectDb::open(cfg_a).expect("reopen pod A again");
        assert!(
            query_mv_count_sum(&pod_a).is_empty(),
            "TRA-275 stateless S3 Pod A must keep the empty MV across a restart"
        );
        assert!(
            query_base_count_sum(&pod_a).is_empty(),
            "TRA-275 stateless S3 Pod A base table must stay empty across a restart"
        );
    }
    {
        let cfg_b = DbConfig::new(&pod_b_dir.0).with_stateless_s3(Arc::clone(&store), s3_cfg);
        let pod_b = TrajectDb::open(cfg_b).expect("reopen pod B");
        assert!(
            query_mv_count_sum(&pod_b).is_empty(),
            "TRA-275 stateless S3 Pod B must see the empty MV written by Pod A"
        );
        assert!(
            query_base_count_sum(&pod_b).is_empty(),
            "TRA-275 stateless S3 Pod B must see the empty base table written by Pod A"
        );
    }
}

const MV_COST_DDL: &str = "CREATE MATERIALIZED VIEW mv_cost ENGINE = AggregatingMergeTree() \
                           ORDER BY model AS SELECT model, countState() AS c, \
                           sumState(cost_usd) AS cost FROM spans GROUP BY model";

/// One JSONEachRow line for the repro spans. A tombstone carries `"is_deleted":1` and no cost,
/// as a ClickHouse client sends it.
fn repro_json_row(span_hex: &str, cost: f64, ver: i64, deleted: bool) -> String {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    if deleted {
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{span_hex}","name":"llm","model":"gpt-4o","_version":{ver},"is_deleted":1}}"#
        )
    } else {
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{span_hex}","name":"llm","model":"gpt-4o","cost_usd":{cost:?},"_version":{ver}}}"#
        )
    }
}

/// `POST /?query=INSERT INTO spans FORMAT JSONEachRow` on a single-node server.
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

/// Acceptance 3, ClickHouse HTTP: on a fresh DB, a JSONEachRow tombstone row with
/// `"is_deleted":1` takes the LWW path (the rows carry `_version`) and must retract the MV
/// exactly as far as the base table drops.
#[test]
fn tra275_clickhouse_http_jsoneachrow_tombstone_retracts_span_mv() {
    let dir = TempDirGuard::new("tdb_tra275_ch_http");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query(MV_COST_DDL).expect("create mv");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.to_string();

    clickhouse_http_insert_spans(
        &addr,
        &[
            repro_json_row("00f067aa0ba902b7", 1.0, 1, false),
            repro_json_row("00f067aa0ba902b8", 2.0, 1, false),
        ],
    );
    assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
    assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);

    clickhouse_http_insert_spans(&addr, &[repro_json_row("00f067aa0ba902b7", 0.0, 2, true)]);
    assert_eq!(
        query_mv_count_sum(&db),
        vec![("gpt-4o".into(), 1, 2.0)],
        "TRA-275: ClickHouse HTTP is_deleted tombstone must retract b7 from the MV"
    );
    assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);

    clickhouse_http_insert_spans(&addr, &[repro_json_row("00f067aa0ba902b8", 0.0, 2, true)]);
    assert!(
        query_mv_count_sum(&db).is_empty(),
        "TRA-275: the gpt-4o group must disappear when b8 is tombstoned over ClickHouse HTTP"
    );
    assert!(query_base_count_sum(&db).is_empty());

    drop(srv);
}

/// Acceptance 3, ClickHouse TCP: the native server hands each decoded INSERT block to
/// `ClickHouseTcpHandler::execute_insert`. This drives that handler directly on a fresh DB
/// (the wire codec is not exercised here), so the rows take the same LWW entry point a native
/// `INSERT INTO spans` does.
#[test]
fn tra275_clickhouse_tcp_insert_tombstone_retracts_span_mv() {
    let dir = TempDirGuard::new("tdb_tra275_ch_tcp");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query(MV_COST_DDL).expect("create mv");
    let handler = LocalDbClickHouseHandler::new(db.clone());
    let principal = db
        .authenticate_http_bearer(None)
        .expect("anonymous principal on a DB with no API keys");
    let rows = |lines: &[String]| -> Vec<JsonValue> {
        lines
            .iter()
            .map(|l| json::parse(l).expect("parse row"))
            .collect()
    };

    handler
        .execute_insert(
            "spans",
            rows(&[
                repro_json_row("00f067aa0ba902b7", 1.0, 1, false),
                repro_json_row("00f067aa0ba902b8", 2.0, 1, false),
            ]),
            &principal,
        )
        .expect("native insert v1");
    assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
    assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);

    handler
        .execute_insert(
            "spans",
            rows(&[repro_json_row("00f067aa0ba902b7", 0.0, 2, true)]),
            &principal,
        )
        .expect("native insert tombstone b7");
    assert_eq!(
        query_mv_count_sum(&db),
        vec![("gpt-4o".into(), 1, 2.0)],
        "TRA-275: ClickHouse native tombstone must retract b7 from the MV"
    );
    assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);

    handler
        .execute_insert(
            "spans",
            rows(&[repro_json_row("00f067aa0ba902b8", 0.0, 2, true)]),
            &principal,
        )
        .expect("native insert tombstone b8");
    assert!(
        query_mv_count_sum(&db).is_empty(),
        "TRA-275: the gpt-4o group must disappear when b8 is tombstoned over ClickHouse TCP"
    );
    assert!(query_base_count_sum(&db).is_empty());
}

/// TRA-275 closure item: the LWW path (`ingest_spans_dedup`, used by `?dedup_span_id=1`)
/// appends each winning tombstone to the main WAL when span MVs exist. If the MV's own
/// retraction never reaches disk, open-time replay of that WAL record must retract it.
/// The MV files are rolled back to their pre-tombstone state to model that crash.
#[test]
fn tra275_lww_path_wal_tombstone_missed_by_mv_is_replayed_on_open() {
    let dir = TempDirGuard::new("tdb_tra275_lww_replay");
    let bak = TempDirGuard::new("tdb_tra275_lww_replay_bak");

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(MV_COST_DDL).expect("create mv");
        db.ingest_spans_dedup(vec![
            make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
            make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
        ])
        .expect("ingest v1");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
        // Make the v1 rows, the MV state and its watermark durable before the tombstone.
        db.flush().expect("flush");
    }

    let wm_name = "mv_watermark.lsn";
    copy_tree(&dir.0.join("mv_states"), &bak.0.join("mv_states"));
    fs::copy(dir.0.join("mv_catalog.json"), bak.0.join("mv_catalog.json"))
        .expect("back up mv_catalog.json");
    let had_wm = dir.0.join(wm_name).exists();
    if had_wm {
        fs::copy(dir.0.join(wm_name), bak.0.join(wm_name)).expect("back up mv watermark");
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 1");
        // b7 v1 sits in a flushed segment, so the LWW path deletes it and appends the
        // tombstone to the WAL for the MV.
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("tombstone b7");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        // No FLUSH: the tombstone stays in the WAL above the MV watermark.
    }

    // Roll the MV back to its pre-tombstone durable state, as if the process died after the
    // WAL append and before the MV's retraction was written.
    fs::remove_dir_all(dir.0.join("mv_states")).expect("remove mv_states");
    copy_tree(&bak.0.join("mv_states"), &dir.0.join("mv_states"));
    fs::copy(bak.0.join("mv_catalog.json"), dir.0.join("mv_catalog.json"))
        .expect("restore mv_catalog.json");
    if had_wm {
        fs::copy(bak.0.join(wm_name), dir.0.join(wm_name)).expect("restore mv watermark");
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 2");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: open-time replay must apply the LWW-path WAL tombstone the MV missed"
        );
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }

    // Replaying the same tombstone again on the next open changes nothing.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen 3");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }
}

/// Acceptance 6: tombstone a key whose only copy sits in a cold segment that is still pending
/// attach (the store is not configured on this open). The MV must retract it at once, keep the
/// retraction across a restart, and still match the base table after the cold segment mounts.
/// While the segment is detached the base table cannot see either span, so only the MV is
/// checked until the attach.
#[test]
fn tra275_tombstone_while_cold_segment_pending_retracts_mv_through_attach() {
    let dir = TempDirGuard::new("tdb_tra275_pending_cold");
    let cold = TempDirGuard::new("tdb_tra275_pending_cold_store");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold.0).expect("open cold store"));
    let cfg_with_cold = || {
        let mut c = DbConfig::new(&dir.0);
        c.cold_store = Some(Arc::clone(&store));
        c
    };
    let base_ns: u64 = 1_760_000_000_000_000_000;

    // Ingest both spans, flush them into one segment and tier that segment to cold storage.
    {
        let db = TrajectDb::open(cfg_with_cold()).expect("open with cold store");
        db.query(MV_COST_DDL).expect("create mv");
        db.ingest_spans_dedup(vec![
            make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
            make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
        ])
        .expect("ingest v1");
        db.flush().expect("flush");
        db.set_retention_policy(RetentionPolicy {
            policy_id: "tra275_cold_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3_600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: base_ns,
        })
        .expect("set retention policy");
        let ret = db
            .apply_retention(None, None, Some(base_ns + 7_200 * 1_000_000_000))
            .expect("apply retention");
        assert_eq!(
            ret.get("moved_cold").and_then(|v| v.as_i64()),
            Some(1),
            "the segment must move to cold storage: {ret:?}"
        );
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
    }

    // Reopen WITHOUT the cold store: both spans exist only in the pending cold segment.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open detached");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 2, 3.0)]);
        db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
            .expect("tombstone b7 while cold is pending");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: a tombstone for a pending-cold-only key must retract the MV"
        );
    }

    // Restart, still detached: the retraction survives, and a flush keeps the tombstone.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen detached");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: the pending-cold retraction must survive a restart"
        );
        db.flush().expect("flush while cold is pending");
    }

    // Attach the cold store: b8 becomes visible, b7 stays deleted, and the MV still matches.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen before attach");
        let mounted = db
            .attach_cold_object_store(Arc::clone(&store))
            .expect("attach cold store");
        assert_eq!(mounted, 1, "the cold segment must mount");
        assert_eq!(
            query_mv_count_sum(&db),
            vec![("gpt-4o".into(), 1, 2.0)],
            "TRA-275: attaching the cold segment must not bring b7 back into the MV"
        );
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }

    // Open with the cold store configured, so it attaches at open.
    {
        let db = TrajectDb::open(cfg_with_cold()).expect("open with cold store again");
        assert_eq!(query_mv_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
        assert_eq!(query_base_count_sum(&db), vec![("gpt-4o".into(), 1, 2.0)]);
    }
}

/// Create the MV, ingest b7 and b8 at v1, flush them into one segment and tier that segment to
/// `store`. A later open without `store` sees the segment as pending cold.
fn seed_pending_cold_segment(dir: &std::path::Path, store: &Arc<dyn ObjectStore>) {
    let base_ns: u64 = 1_760_000_000_000_000_000;
    let mut cfg = DbConfig::new(dir);
    cfg.cold_store = Some(Arc::clone(store));
    let db = TrajectDb::open(cfg).expect("open with cold store");
    db.query(MV_COST_DDL).expect("create mv");
    db.ingest_spans_dedup(vec![
        make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
        make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
    ])
    .expect("ingest v1");
    db.flush().expect("flush");
    db.set_retention_policy(RetentionPolicy {
        policy_id: "tra275_cold_crash".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3_600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: base_ns,
    })
    .expect("set retention policy");
    let ret = db
        .apply_retention(None, None, Some(base_ns + 7_200 * 1_000_000_000))
        .expect("apply retention");
    assert_eq!(
        ret.get("moved_cold").and_then(|v| v.as_i64()),
        Some(1),
        "the segment must move to cold storage: {ret:?}"
    );
}

/// With a cold segment pending, the LWW path logs each winning tombstone exactly once: the
/// memtable copies that keep the tombstones through flushes reuse the logged LSNs.
#[test]
fn tra275_pending_cold_tombstones_are_logged_once() {
    let dir = TempDirGuard::new("tdb_tra275_logged_once");
    let cold = TempDirGuard::new("tdb_tra275_logged_once_store");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold.0).expect("open cold store"));
    seed_pending_cold_segment(&dir.0, &store);

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open detached");
    let before = db.wal_last_lsn();
    db.ingest_spans_dedup(vec![
        make_repro_span("00f067aa0ba902b7", 0.0, 2, true),
        make_repro_span("00f067aa0ba902b8", 0.0, 2, true),
    ])
    .expect("tombstone b7 and b8 while cold is pending");
    assert_eq!(
        db.wal_last_lsn() - before,
        2,
        "two winning tombstones must add exactly two WAL records"
    );
    assert!(query_mv_count_sum(&db).is_empty());
}

const LWW_CRASH_CHILD_DIR_ENV: &str = "TDB_LWW_CRASH_CHILD_DIR";

/// Child process of [`tombstone_b7_until_crash`]: tombstones b7 at v2 through the LWW path with
/// one crash point armed. Run directly by the test harness, it does nothing.
#[test]
fn tra275_lww_crash_child() {
    let Some(dir) = std::env::var_os(LWW_CRASH_CHILD_DIR_ENV) else {
        return;
    };
    let db = TrajectDb::open(DbConfig::new(PathBuf::from(dir))).expect("open child db");
    db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)])
        .expect("tombstone b7");
    panic!("the armed crash point was not reached");
}

/// Tombstone b7 in a child process (opened without a cold store) that aborts at `point`.
fn tombstone_b7_until_crash(dir: &std::path::Path, point: &str) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::tra275_lww_crash_child"),
        None => "tra275_lww_crash_child".to_string(),
    };
    let out = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(LWW_CRASH_CHILD_DIR_ENV, dir)
        .env(trajectdb::fault_hooks::ABORT_AT_ENV, point)
        .output()
        .expect("run the crash child");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains(&format!("crash point '{point}' reached")),
        "the child must abort at '{point}'; status {:?}, stderr: {stderr}",
        out.status
    );
}

const LWW_CRASH_POINTS: [&str; 2] = ["lww_after_wal_before_delete", "lww_after_delete_before_feed"];

/// A process killed at either LWW crash point, with b7's live copy in the memtable or in a flushed
/// segment: every reopen shows the MV equal to the base table, with b7 retracted.
#[test]
fn tra275_crash_at_each_lww_point_keeps_mv_equal_to_base() {
    for point in LWW_CRASH_POINTS {
        for flushed in [false, true] {
            let dir = TempDirGuard::new("tdb_tra275_crash");
            {
                let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
                db.query(MV_COST_DDL).expect("create mv");
                db.ingest_spans_dedup(vec![
                    make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
                    make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
                ])
                .expect("ingest v1");
                if flushed {
                    db.flush().expect("flush");
                }
            }
            tombstone_b7_until_crash(&dir.0, point);
            for reopen in 0..3 {
                let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
                let mv = query_mv_count_sum(&db);
                assert_eq!(
                    mv,
                    query_base_count_sum(&db),
                    "MV must equal base after a crash at '{point}' (flushed={flushed}, reopen {reopen})"
                );
                assert_eq!(
                    mv,
                    vec![("gpt-4o".into(), 1, 2.0)],
                    "b7 must be retracted after a crash at '{point}' (flushed={flushed}, reopen {reopen})"
                );
            }
        }
    }
}

/// The same crashes while b7's only copy sits in a pending cold segment: the MV keeps the
/// retraction across reopens, and once the cold segment attaches the base table matches it.
#[test]
fn tra275_crash_at_each_lww_point_with_pending_cold_segment() {
    for point in LWW_CRASH_POINTS {
        let dir = TempDirGuard::new("tdb_tra275_crash_cold");
        let cold = TempDirGuard::new("tdb_tra275_crash_cold_store");
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold.0).expect("open cold store"));
        seed_pending_cold_segment(&dir.0, &store);
        tombstone_b7_until_crash(&dir.0, point);
        for reopen in 0..3 {
            let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen detached");
            assert_eq!(
                query_mv_count_sum(&db),
                vec![("gpt-4o".into(), 1, 2.0)],
                "b7 must stay retracted after a crash at '{point}' (reopen {reopen})"
            );
        }
        let mut cfg = DbConfig::new(&dir.0);
        cfg.cold_store = Some(Arc::clone(&store));
        let db = TrajectDb::open(cfg).expect("open with the cold store attached");
        let mv = query_mv_count_sum(&db);
        assert_eq!(mv, query_base_count_sum(&db), "MV must equal base after '{point}'");
        assert_eq!(mv, vec![("gpt-4o".into(), 1, 2.0)], "b7 must stay deleted after '{point}'");
    }
}

const LWW_FAIL_CHILD_DIR_ENV: &str = "TDB_LWW_FAIL_CHILD_DIR";
const LWW_FAIL_CHILD_COLD_ENV: &str = "TDB_LWW_FAIL_CHILD_COLD";

/// Child process of [`tombstone_b7_with_one_failure`]: tombstones b7 at v2 through the LWW path
/// while one fail point is armed, and checks the result in the same process. Run directly by
/// the test harness, it does nothing.
#[test]
fn lww_fail_child() {
    let Some(dir) = std::env::var_os(LWW_FAIL_CHILD_DIR_ENV) else {
        return;
    };
    let mut cfg = DbConfig::new(PathBuf::from(dir));
    if let Some(cold) = std::env::var_os(LWW_FAIL_CHILD_COLD_ENV) {
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(PathBuf::from(cold)).expect("open cold store"));
        cfg.cold_store = Some(store);
    }
    let db = TrajectDb::open(cfg).expect("open child db");
    let before = db.wal_last_lsn();
    // The failure is returned so the caller retries the physical delete (`[T0-3]`), but the
    // tombstone is already logged, so storage and the MV honour it either way.
    let res = db.ingest_spans_dedup(vec![make_repro_span("00f067aa0ba902b7", 0.0, 2, true)]);
    assert!(
        res.is_err(),
        "a delete that fails after its tombstone is logged must return the failure: {res:?}"
    );
    assert_eq!(
        db.wal_last_lsn() - before,
        1,
        "the one winning tombstone must add exactly one WAL record"
    );
    let base = query_base_count_sum(&db);
    assert_eq!(base, vec![("gpt-4o".into(), 1, 2.0)], "the base table must hide b7");
    assert_eq!(query_mv_count_sum(&db), base, "the MV must equal the base table");
}

/// Tombstone b7 in a child process with fail point `point` armed (and `cold` attached as the
/// cold store when given). The child must reach the fail point and pass its own checks.
fn tombstone_b7_with_one_failure(
    dir: &std::path::Path,
    cold: Option<&std::path::Path>,
    point: &str,
) {
    let exact = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::lww_fail_child"),
        None => "lww_fail_child".to_string(),
    };
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("current_exe"));
    cmd.args(["--exact", &exact, "--nocapture", "--test-threads=1"])
        .env(LWW_FAIL_CHILD_DIR_ENV, dir)
        .env(trajectdb::fault_hooks::FAIL_ONCE_AT_ENV, point);
    if let Some(cold) = cold {
        cmd.env(LWW_FAIL_CHILD_COLD_ENV, cold);
    }
    let out = cmd.output().expect("run the fail child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success()
            && stderr.contains(&format!("fail point '{point}' reached"))
            && stdout.contains("1 passed"),
        "the child must reach '{point}' and pass; status {:?}, stdout: {stdout}, stderr: {stderr}",
        out.status
    );
}

/// The physical delete of b7's flushed segment row fails once after the tombstone is logged.
/// The call returns the failure so the caller retries the delete, but the tombstone is
/// committed: the WAL grows by exactly one record, the base table hides b7 and the MV equals
/// it, and three reopens change nothing.
#[test]
fn failed_segment_delete_after_logging_still_commits_the_tombstone() {
    let dir = TempDirGuard::new("tdb_lww_fail_seg");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(MV_COST_DDL).expect("create mv");
        db.ingest_spans_dedup(vec![
            make_repro_span("00f067aa0ba902b7", 1.0, 1, false),
            make_repro_span("00f067aa0ba902b8", 2.0, 1, false),
        ])
        .expect("ingest v1");
        db.flush().expect("flush");
    }
    tombstone_b7_with_one_failure(&dir.0, None, "lww_segment_delete");
    for reopen in 0..3 {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
        let mv = query_mv_count_sum(&db);
        assert_eq!(mv, query_base_count_sum(&db), "MV must equal base (reopen {reopen})");
        assert_eq!(mv, vec![("gpt-4o".into(), 1, 2.0)], "b7 must stay deleted (reopen {reopen})");
    }
}

/// The purge of b7's row from an attached cold segment fails once after the tombstone is
/// logged: the same guarantees hold with the cold store attached on every open.
#[test]
fn failed_cold_purge_after_logging_still_commits_the_tombstone() {
    let dir = TempDirGuard::new("tdb_lww_fail_cold");
    let cold = TempDirGuard::new("tdb_lww_fail_cold_store");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold.0).expect("open cold store"));
    seed_pending_cold_segment(&dir.0, &store);
    tombstone_b7_with_one_failure(&dir.0, Some(cold.0.as_path()), "lww_cold_purge");
    for reopen in 0..3 {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.cold_store = Some(Arc::clone(&store));
        let db = TrajectDb::open(cfg).expect("reopen with the cold store attached");
        let mv = query_mv_count_sum(&db);
        assert_eq!(mv, query_base_count_sum(&db), "MV must equal base (reopen {reopen})");
        assert_eq!(mv, vec![("gpt-4o".into(), 1, 2.0)], "b7 must stay deleted (reopen {reopen})");
    }
}
