//! `Standalone E2E tests (only APIs & CLI flags that predate the fix) proving
//! `StatelessCompactor::compact_once` NEVER drops a winning LWW tombstone while ANY segment
//! outside `selected` remains in the manifest (another time bucket, a large segment
//! `>= target_segment_rows`, or a pinned segment), and NEVER drops RLS-stamped tombstones or live
//! spans during compaction:
//! - Test A: Old (>7 days behind newest segment) tombstone in Bucket 2 with uncompacted live v1 in
//!   Bucket 1 (Round 1 keeps v3 tombstone + keep1/keep2; Round 2 full compaction purges tombstone
//!   cleanly while retaining keep1/keep2/newer_8d).
//! - Test A-RLS: RLS-stamped (`__trajectdb_rls_scope="project_id=proj_tra38"`) variant of Test A
//!   verifying Round 1 keeps v3 tombstone + keep1/keep2 and Round 2 full compaction purges v3
//!   tombstone cleanly while retaining keep1/keep2/newer_8d.
//! - Test B: Large unselected segment (`row_count >= target_segment_rows`) holding live v1 alongside
//!   smaller segments holding tombstone v2 + filler.
//! - Test C: End-to-end `object_store_primary` DB flush + `StatelessCompactor::compact_once`
//!   (`input_segments == 2`) + positive controls + restart query returning 0 rows for deleted span R.
//! - Test D: Shipped `trajectdb serve --object-store-primary` + `POST /v1/traces` +
//!   `trajectdb compactor --once --gc-grace-secs 0` + restart, run for BOTH superuser and RLS-scoped keys.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::compactor::{ManifestCatalog, ManifestSegmentEntry, StatelessCompactor};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    s.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.write_all(body).map_err(|e| e.to_string())?;
    }
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_str))
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut f: F) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {desc}");
}

fn sql_query_count(addr: &str, auth: &str, sql: &str) -> i64 {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    let (code, resp) = http_req(
        addr,
        "POST",
        "/api/v1/query",
        &[("Authorization", auth), ("Content-Type", "application/json")],
        body.as_bytes(),
    )
    .expect("sql query");
    assert_eq!(code, 200, "SQL `{sql}` failed ({code}): {resp}");
    let v = json::parse(&resp).unwrap();
    let row0 = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .unwrap();
    match row0 {
        JsonValue::Array(cols) => cols.first().and_then(|c| c.as_i64()),
        JsonValue::Object(map) => map.values().next().and_then(|c| c.as_i64()),
        _ => None,
    }
    .unwrap()
}

fn publish_segment(
    store: &Arc<dyn ObjectStore>,
    catalog: &ManifestCatalog,
    tmp_dir: &Path,
    seg_id: u64,
    spans: &[Span],
) {
    let built =
        ColumnarSegment::write_with_keyring(tmp_dir, seg_id, seg_id, seg_id, spans, None).unwrap();
    let raw = fs::read(&built.path).unwrap();
    let _ = fs::remove_file(&built.path);
    let tidx = trajectdb::storage::fst_index::tidx_path_for_segment(&built.path);
    let _ = fs::remove_file(&tidx);
    let key = catalog.segment_key(seg_id);
    store.put(&key, &raw).unwrap();
    let entry = ManifestSegmentEntry {
        segment_id: seg_id,
        filename: format!("seg_{seg_id:08}.tseg"),
        object_key: key,
        file_size_bytes: raw.len() as u64,
        row_count: built.zonemap.row_count as u64,
        min_start_ns: built.zonemap.min_start_ns,
        max_start_ns: built.zonemap.max_start_ns,
        min_lsn: built.zonemap.min_lsn,
        max_lsn: built.zonemap.max_lsn,
    };
    catalog
        .append_segments_cas("test-writer", &[entry], seg_id, 4)
        .unwrap();
}

fn mk_lww_span(
    tid: TraceId,
    sid: SpanId,
    start_ns: u64,
    name: &str,
    ver: u64,
    del: bool,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("proj_tra38".into()));
    attrs.insert("_version".into(), JsonValue::Int(ver as i64));
    if del {
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: name.into(),
        kind: SpanKind::Llm,
        start_ns,
        end_ns: start_ns + 1_000,
        status: SpanStatus::Ok,
        output_text: format!("payload_{name}"),
        attributes: attrs,
        ..Default::default()
    }
}

fn mk_lww_span_rls(
    tid: TraceId,
    sid: SpanId,
    start_ns: u64,
    name: &str,
    ver: u64,
    del: bool,
    rls_scope: Option<&str>,
) -> Span {
    let mut sp = mk_lww_span(tid, sid, start_ns, name, ver, del);
    if let Some(scope) = rls_scope {
        sp.attributes.insert(
            "__trajectdb_rls_scope".into(),
            JsonValue::String(scope.into()),
        );
    }
    sp
}

fn read_all_manifest_spans(
    store: &Arc<dyn ObjectStore>,
    catalog: &ManifestCatalog,
    scratch: &Path,
    label: &str,
) -> Vec<Span> {
    let latest = catalog.load_latest().unwrap().expect("latest manifest");
    let segs = latest.all_segments(store.as_ref()).unwrap();
    let mut out = Vec::new();
    for (i, seg) in segs.iter().enumerate() {
        let local = scratch.join(format!("verify_{label}_{i}_{}.tseg", seg.segment_id));
        let opened = ColumnarSegment::open_remote(
            local,
            seg.object_key.clone(),
            seg.file_size_bytes,
            store.clone(),
            None,
        )
        .unwrap();
        out.extend(opened.read_all_spans().unwrap());
    }
    out
}

fn assert_victim_highest_version_deleted_or_absent(
    store: &Arc<dyn ObjectStore>,
    catalog: &ManifestCatalog,
    scratch: &Path,
    victim_sid: SpanId,
    expected_live_names: &[&str],
    require_absent: bool,
    label: &str,
) {
    let all_spans = read_all_manifest_spans(store, catalog, scratch, label);
    let mut best: Option<(u64, bool)> = None;
    let mut live_names: HashSet<String> = HashSet::new();
    for sp in &all_spans {
        if sp.span_id == victim_sid {
            let v = sp.lww_version();
            let d = sp.is_lww_deleted();
            best = match best {
                None => Some((v, d)),
                Some((bv, bd)) if v > bv || (v == bv && d && !bd) => Some((v, d)),
                other => other,
            };
        } else if !sp.is_lww_deleted() {
            live_names.insert(sp.name.clone());
        }
    }
    if require_absent {
        assert!(
            best.is_none(),
            "{label}: expected victim span completely purged after full compaction, found {best:?}"
        );
    } else if let Some((v, d)) = best {
        assert!(
            d,
            "{label}: victim span resurrected! highest version v{v} is LIVE instead of is_deleted"
        );
    }
    for &name in expected_live_names {
        assert!(
            live_names.contains(name),
            "{label}: expected live span '{name}' missing from compacted manifest! present={live_names:?}"
        );
    }
}

fn run_test_a_layout(rls_scope: Option<&str>, suffix: &str) {
    let tmp = DirGuard::new(&format!("tra38_test_a_{suffix}"));
    let obj_dir = tmp.0.join("obj");
    let seg_dir = tmp.0.join("segs");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = format!("trajectdb/tra38_a_{suffix}");
    let catalog = ManifestCatalog::new(store.clone(), &prefix);
    let hour_ns: u64 = 3_600_000_000_000;
    let base_ns = 1_780_300_000_000_000_000u64;

    let tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();

    // Seg 1 (hour 0): older live v1 of victim_sid
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        1,
        &[mk_lww_span_rls(tid, victim_sid, base_ns, "v1_live", 1, false, rls_scope)],
    );
    // Seg 2 & 3 (hour 2): v2 live + v3 tombstone + keep1/keep2
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        2,
        &[
            mk_lww_span_rls(tid, victim_sid, base_ns + 2 * hour_ns, "v2_live", 2, false, rls_scope),
            mk_lww_span_rls(
                tid,
                SpanId::new_random(),
                base_ns + 2 * hour_ns + 10,
                "keep1",
                1,
                false,
                rls_scope,
            ),
        ],
    );
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        3,
        &[
            mk_lww_span_rls(
                tid,
                victim_sid,
                base_ns + 2 * hour_ns + 20,
                "v3_del",
                3,
                true,
                rls_scope,
            ),
            mk_lww_span_rls(
                tid,
                SpanId::new_random(),
                base_ns + 2 * hour_ns + 30,
                "keep2",
                1,
                false,
                rls_scope,
            ),
        ],
    );
    // Seg 4 (+192h = 8 days newer) raises catalog_max_start_ns well past 7 days
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        4,
        &[mk_lww_span_rls(
            tid,
            SpanId::new_random(),
            base_ns + 192 * hour_ns,
            "newer_8d",
            1,
            false,
            rls_scope,
        )],
    );

    let mut compactor = StatelessCompactor::new(
        format!("worker-tra38-a-{suffix}"),
        store.clone(),
        &prefix,
        &scratch_dir,
        None,
    )
    .unwrap();

    // Round 1: compact ONLY Bucket 2 (seg 2 + seg 3) while seg 1 (v1_live) and seg 4 remain uncompacted.
    let rep1 = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep1.committed);
    assert_eq!(rep1.input_segments, 2);

    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["keep1", "keep2", "newer_8d"],
        false,
        &format!("test_a_{suffix}_after_compact1"),
    );
    let _ = compactor.gc_retired_segments(0).unwrap();
    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["keep1", "keep2", "newer_8d"],
        false,
        &format!("test_a_{suffix}_after_gc1"),
    );

    // Round 2: widen bucket so ALL remaining segments (seg 1 live v1, seg 5 compact v3 tombstone +
    // keep1 + keep2, seg 4 newer_8d) compact together (`has_uncompacted_segments == false`):
    // victim_sid MUST be completely purged without resurrecting, while keep1/keep2/newer_8d survive!
    compactor.time_bucket_ns = u64::MAX;
    let rep2 = compactor.compact_once(16, 100_000).unwrap();
    assert!(rep2.committed, "Round 2 full compaction must commit");
    assert_eq!(
        rep2.input_segments, 3,
        "Round 2 must compact all 3 remaining segments together"
    );
    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["keep1", "keep2", "newer_8d"],
        true,
        &format!("test_a_{suffix}_after_round2_compact"),
    );
    let _ = compactor.gc_retired_segments(0).unwrap();
    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["keep1", "keep2", "newer_8d"],
        true,
        &format!("test_a_{suffix}_after_round2_gc"),
    );
}

#[test]
fn test_a_old_tombstone_beyond_7d_ttl_retained_across_buckets() {
    run_test_a_layout(None, "plain");
}

#[test]
fn test_a_rls_stamped_tombstone_and_live_spans_survive_compaction() {
    run_test_a_layout(Some("project_id=proj_tra38"), "rls");
}

#[test]
fn test_b_large_unselected_segment_never_resurrects_deleted_span() {
    let tmp = DirGuard::new("tra38_test_b");
    let obj_dir = tmp.0.join("obj");
    let seg_dir = tmp.0.join("segs");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/tra38_b";
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let hour_ns: u64 = 3_600_000_000_000;
    let base_ns = 1_780_300_000_000_000_000u64;

    let tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();

    // Seg 1: 3 rows (>= target_segment_rows=2 -> NEVER selected by compactor!) including live v1 + +192h filler
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        1,
        &[
            mk_lww_span(tid, victim_sid, base_ns, "victim_v1_large_seg", 1, false),
            mk_lww_span(tid, SpanId::new_random(), base_ns + 1, "filler_1", 1, false),
            mk_lww_span(
                tid,
                SpanId::new_random(),
                base_ns + 192 * hour_ns,
                "filler_192h",
                1,
                false,
            ),
        ],
    );
    // Seg 2: victim tombstone v2 (1 row < target_segment_rows=2)
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        2,
        &[mk_lww_span(tid, victim_sid, base_ns + 10, "victim_v2_del", 2, true)],
    );
    // Seg 3: small filler in same hour bucket (1 row < target_segment_rows=2)
    publish_segment(
        &store,
        &catalog,
        &seg_dir,
        3,
        &[mk_lww_span(tid, SpanId::new_random(), base_ns + 20, "filler_2", 1, false)],
    );

    let mut compactor =
        StatelessCompactor::new("worker-tra38-b", store.clone(), prefix, &scratch_dir, None)
            .unwrap();
    compactor.target_segment_rows = 2;
    let rep = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep.committed);
    assert_eq!(rep.input_segments, 2);

    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["filler_1", "filler_2", "filler_192h"],
        false,
        "test_b_after_compact",
    );
    let _ = compactor.gc_retired_segments(0).unwrap();
    assert_victim_highest_version_deleted_or_absent(
        &store,
        &catalog,
        &scratch_dir,
        victim_sid,
        &["filler_1", "filler_2", "filler_192h"],
        false,
        "test_b_after_gc",
    );
}

#[test]
fn test_c_e2e_object_store_primary_30d_old_deleted_span_stays_deleted_after_compaction_and_restart()
{
    let tmp = DirGuard::new("tra38_test_c");
    let obj_dir = tmp.0.join("obj");
    let db_dir = tmp.0.join("db");
    let scratch_dir = tmp.0.join("scratch");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/tra38_e2e";

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let day_ns: u64 = 86_400 * 1_000_000_000;
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let old_ns = now_ns - 30 * day_ns;

    let tid = TraceId::new_random();
    let victim_sid = SpanId::new_random();

    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.into();
        let db = TrajectDb::open(cfg).unwrap();

        // 1. Live v1 at now - 30d -> flush (seg 1)
        db.ingest_spans(vec![mk_lww_span(tid, victim_sid, old_ns, "victim_r", 1, false)])
            .unwrap();
        db.flush().unwrap();

        // 2. Delete tombstone v2 at now - 30d + 2h -> flush (seg 2)
        db.ingest_spans(vec![mk_lww_span(
            tid,
            victim_sid,
            old_ns + 2 * hour_ns,
            "victim_r_del",
            2,
            true,
        )])
        .unwrap();
        db.flush().unwrap();

        // 3. Second small segment in the same hour bucket (old_ns + 2h) -> flush (seg 3)
        db.ingest_spans(vec![mk_lww_span(
            tid,
            SpanId::new_random(),
            old_ns + 2 * hour_ns + 50,
            "peer_in_del_bucket",
            1,
            false,
        )])
        .unwrap();
        db.flush().unwrap();

        // 4. Current-time span at now -> raises catalog_max_start_ns > 7d past old_ns -> flush (seg 4)
        db.ingest_spans(vec![mk_lww_span(
            tid,
            SpanId::new_random(),
            now_ns,
            "recent_now",
            1,
            false,
        )])
        .unwrap();
        db.flush().unwrap();
    }

    // Run StatelessCompactor::compact_once + GC
    let compactor =
        StatelessCompactor::new("worker-tra38-e2e", store.clone(), prefix, &scratch_dir, None)
            .unwrap();
    let rep = compactor.compact_once(4, 100_000).unwrap();
    assert!(rep.committed, "compactor must compact the 2 small segments in old_ns+2h bucket");
    assert_eq!(
        rep.input_segments, 2,
        "compactor must have compacted exactly the 2 segments in old_ns+2h bucket"
    );
    let _ = compactor.gc_retired_segments(0).unwrap();

    // Restart DB mounting the compacted object-store primary manifest:
    // - deleted victim span R MUST return 0 rows
    // - positive controls (`peer_in_del_bucket` and `recent_now`) MUST return 1 row each!
    {
        let restart_dir = tmp.0.join("db_restarted");
        let mut cfg = DbConfig::new(&restart_dir);
        cfg.cold_store = Some(store.clone());
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.into();
        let db = TrajectDb::open(cfg).unwrap();
        let sid_hex = victim_sid.to_hex();
        let res = db
            .query(&format!("SELECT span_id, name FROM spans WHERE span_id = '{sid_hex}'"))
            .unwrap();
        assert_eq!(
            res.rows.len(),
            0,
            "deleted 30d-old span R MUST stay deleted after compaction + restart, got: {:?}",
            res.rows
        );
        let peer_cnt = db
            .query("SELECT count() FROM spans WHERE name = 'peer_in_del_bucket'")
            .unwrap();
        assert_eq!(
            peer_cnt.rows[0][0],
            JsonValue::Int(1),
            "positive control 'peer_in_del_bucket' MUST survive compaction + restart"
        );
        let recent_cnt = db
            .query("SELECT count() FROM spans WHERE name = 'recent_now'")
            .unwrap();
        assert_eq!(
            recent_cnt.rows[0][0],
            JsonValue::Int(1),
            "positive control 'recent_now' MUST survive compaction + restart"
        );
    }
}

#[test]
fn test_d_shipped_serve_and_cli_compactor_superuser_and_rls() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    for use_rls in [false, true] {
        let mode = if use_rls { "rls" } else { "superuser" };
        let tmp = DirGuard::new(&format!("tra38_cli_{mode}"));
        let obj_dir = tmp.0.join("obj");
        let data_dir1 = tmp.0.join("data1");
        let data_dir2 = tmp.0.join("data2");
        let keys_file = tmp.0.join("keys.txt");
        fs::create_dir_all(&obj_dir).unwrap();

        let admin_key = "tra38_admin_key";
        let writer_key = "tra38_writer_key";
        fs::write(
            &keys_file,
            format!("admin:{admin_key}\nwriter:{writer_key}\n"),
        )
        .unwrap();

        let prefix = format!("tra38_cli_{mode}");
        let obj_uri = format!("file://{}", obj_dir.display());
        let port1 = free_port();
        let addr1 = format!("127.0.0.1:{port1}");

        let spawn_serve = |addr: &str, data_dir: &Path| -> ChildGuard {
            let child = Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    data_dir.to_str().unwrap(),
                    "--bind",
                    addr,
                    "--api-keys-file",
                    keys_file.to_str().unwrap(),
                    "--object-store",
                    &obj_uri,
                    "--object-store-primary",
                    "--object-store-prefix",
                    &prefix,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn serve");
            ChildGuard::new(child)
        };

        let mut srv1 = spawn_serve(&addr1, &data_dir1);
        wait_until(Duration::from_secs(10), "serve1 healthy", || {
            http_req(&addr1, "GET", "/health", &[], &[]).is_ok_and(|(c, _)| c == 200)
        });

        let admin_auth = format!("Bearer {admin_key}");
        let writer_auth = if use_rls {
            format!("Bearer {writer_key}")
        } else {
            admin_auth.clone()
        };

        if use_rls {
            let mut m = BTreeMap::new();
            m.insert(
                "query".into(),
                JsonValue::String(
                    "CREATE POLICY p_tra38 ON spans FOR writer USING (project_id = 'proj_tra38')"
                        .into(),
                ),
            );
            let (st, resp) = http_req(
                &addr1,
                "POST",
                "/api/v1/query",
                &[("Authorization", &admin_auth), ("Content-Type", "application/json")],
                JsonValue::Object(m).to_canonical_string().as_bytes(),
            )
            .expect("create policy");
            assert_eq!(st, 200, "CREATE POLICY failed: {resp}");
        }

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let day_ns: u64 = 86_400 * 1_000_000_000;
        let hour_ns: u64 = 3_600 * 1_000_000_000;
        let old_ns = now_ns - 30 * day_ns;

        let tid_hex = "00000000000000000000000000003801";
        let victim_sid_hex = "0000000000003801";

        let post_otlp = |sid_hex: &str, name: &str, start_ns: u64, ver: u64, del: bool| {
            let del_attr = if del {
                r#",{"key":"is_deleted","value":{"boolValue":true}}"#
            } else {
                ""
            };
            let body = format!(
                r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid_hex}","spanId":"{sid_hex}","name":"{name}","startTimeUnixNano":"{start_ns}","endTimeUnixNano":"{}","attributes":[{{"key":"project_id","value":{{"stringValue":"proj_tra38"}}}},{{"key":"_version","value":{{"intValue":"{ver}"}}}}{del_attr}]}}]}}]}}]}}"#,
                start_ns + 1_000
            );
            let (st, resp) = http_req(
                &addr1,
                "POST",
                "/v1/traces",
                &[
                    ("Authorization", &writer_auth),
                    ("Content-Type", "application/json"),
                ],
                body.as_bytes(),
            )
            .expect("POST /v1/traces");
            assert!(st == 200 || st == 201, "POST /v1/traces ({name}) failed ({st}): {resp}");

            let (fst, fresp) = http_req(
                &addr1,
                "POST",
                "/api/v1/admin/flush",
                &[("Authorization", &admin_auth)],
                &[],
            )
            .expect("POST /api/v1/admin/flush");
            assert_eq!(fst, 200, "POST /api/v1/admin/flush failed ({fst}): {fresp}");
        };

        // 4 flushed segments matching the exact reproduction layout:
        post_otlp(victim_sid_hex, "victim_r", old_ns, 1, false);
        post_otlp(victim_sid_hex, "victim_r_del", old_ns + 2 * hour_ns, 2, true);
        post_otlp("0000000000003802", "peer_in_del_bucket", old_ns + 2 * hour_ns + 50, 1, false);
        post_otlp("0000000000003803", "recent_now", now_ns, 1, false);

        let total_before = sql_query_count(&addr1, &writer_auth, "SELECT count() FROM spans");
        assert_eq!(
            total_before, 2,
            "TRA-38 ({mode}): expected 2 live rows before compaction, got {total_before}"
        );
        let victim_before = sql_query_count(
            &addr1,
            &writer_auth,
            &format!("SELECT count() FROM spans WHERE span_id = '{victim_sid_hex}'"),
        );
        assert_eq!(victim_before, 0, "TRA-38 ({mode}): victim R must be 0 before compaction");

        srv1.stop();

        // Run the real shipped CLI `trajectdb compactor --once --gc-grace-secs 0`!
        let out = Command::new(bin)
            .args([
                "compactor",
                "--once",
                "--gc-grace-secs",
                "0",
                "--object-store",
                &obj_uri,
                "--object-store-prefix",
                &prefix,
            ])
            .output()
            .expect("run trajectdb compactor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "trajectdb compactor --once failed ({:?}): stdout={stdout} stderr={stderr}",
            out.status,
        );
        assert!(
            stdout.contains("merged_segments=2"),
            "TRA-38 ({mode}): compactor --once MUST actually merge 2 segments; stdout={stdout} stderr={stderr}"
        );

        // Restart fresh `trajectdb serve` mounting the compacted manifest!
        let port2 = free_port();
        let addr2 = format!("127.0.0.1:{port2}");
        let _srv2 = spawn_serve(&addr2, &data_dir2);
        wait_until(Duration::from_secs(10), "serve2 healthy", || {
            http_req(&addr2, "GET", "/health", &[], &[]).is_ok_and(|(c, _)| c == 200)
        });

        let victim_after = sql_query_count(
            &addr2,
            &writer_auth,
            &format!("SELECT count() FROM spans WHERE span_id = '{victim_sid_hex}'"),
        );
        assert_eq!(
            victim_after, 0,
            "TRA-38 ({mode}): deleted 30d-old span R resurrected after CLI compactor + restart!"
        );
        let total_after = sql_query_count(&addr2, &writer_auth, "SELECT count() FROM spans");
        assert_eq!(
            total_after, total_before,
            "TRA-38 ({mode}): live row count changed across compaction! before={total_before}, after={total_after}"
        );
    }
}
