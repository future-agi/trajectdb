//! Comprehensive Red-Team 2 Track-2 Adversarial Regression Suite (v1.12.0).
//!
//! Verifies permanent fixes for EVERY Track-2 Red-Team 2 finding:
//! - `[RT2-P0-1]` Read-only guard on `DictionaryStore` (`set_read_only(true)` blocks all mutations)
//! - `[RT2-P0-2]` Multi-shard reader routing (`x-trajectdb-target-shard` 400/404 & misrouted
//!   `x-trajectdb-served-shard` fail-closed / fallback)
//! - `[RT2-P0-3]` Nonce-suffixed `CATV3`/`CATL3` keys preventing concurrent CAS overwrites +
//!   `prune_manifests()` parsing both legacy and nonce-suffixed keys
//! - `[RT2-P0-4]` `replace_segments_cas` updating `CatalogV3`, propagating `CatalogV3::open`
//!   errors (no `.ok()` swallowing), and conservative unknown-Bloom inclusion (`0%` FN)
//! - `[RT2-P0-6]` `X-TrajectDB-Trace-Id` header strictly HRW hint (NEVER collapses scatter-gather
//!   on arbitrary `SELECT` queries; only AST `WHERE trace_id = '...'` prunes to 1 shard)
//! - `[RT2-P0-7]` Multi-Raft `X-TrajectDB-Raft-Peer-Token` constant-time auth + hardened
//!   `handle_timeout_now` (leader_id / known-peer / exact-term / 500ms cooldown guards)
//! - `[RT2-P0-8]` `CoordinatorClickHouseHandler::verified_bearer_credential` forwarding
//!   `Authorization: Bearer <jwt>` and enforcing `exp` expiry
//! - `[RT2-P0-9]` TLS/mTLS SNI preservation (`ReaderEndpoint.tls_server_name`) for IP-resolved
//!   headless DNS reader pods against Service DNS SAN certs
//! - `[RT2-P1-11]` `broadcast_dimension_tables` single-shard shuffle JOIN (no `S×` multiplication),
//!   non-constant SQL `INSERT`/`UPDATE`/`DELETE` fanout + partial-failure reporting, & Multi-Raft
//!   RBAC fail-closed / HTTP credential forwarding
//! - `[RT2-P1-12]` Multi-shard `GET /api/v1/admin/{migrations,doctor}` admin auth + fail-closed
//!   HTTP status codes (502/503 on shard error/invalid JSON, 401/403 propagation, 500 on
//!   integrity failure, 409 on drift with `?strict=true`)
//! - `[RT2-P1-13]` Graceful Multi-Raft leadership transfer catch-up + deadline enforcement +
//!   `stop()` draining `apply_committed()` before clearing groups
//! - `[RT2-P1-15]` Reader DNS SSRF IP filter (`is_allowed_reader_dns_ip`), sustained empty DNS
//!   pool clearing, & `ReadRoutingPolicy::{ReadersOnly,WritersOnly}` header guards
//! - `[RT2-P1-16]` `prune_manifests()` protecting `custom_tables/_latest` target manifest

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};

use trajectdb::cluster::coordinator::{
    is_allowed_reader_dns_ip, spawn_coordinator_with_config, CoordinatorApiKeyPolicy,
    CoordinatorConfig, ReadRoutingPolicy, ReaderEndpoint,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::catalog_v3::{
    CatalogQueryPred, CatalogV3, LeafTraceFilter, SegmentCatalogInput, DEFAULT_MAX_CACHED_LEAVES,
};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::compactor::{
    ManifestCatalog, ManifestSegmentEntry, ObjectStoreManifest, StatelessCompactor,
};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::dictionaries::{
    DictKey, DictValue, DictionaryAttrDef, DictionaryAttrType, DictionaryDef, DictionaryLayout,
    DictionarySource, DictionaryStore,
};
use trajectdb::storage::migrations::MigrationRecord;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let n = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_rt2_t2_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn make_span(trace_id: TraceId, span_id: SpanId, model: &str, idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    Span {
        trace_id,
        span_id,
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: model.to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.002,
        user_id: format!("user_{idx}"),
        session_id: format!("sess_{idx}"),
        ..Span::default()
    }
}

fn json_first_row_i64(v: &json::JsonValue, col: &str) -> Option<i64> {
    v.get("rows")?
        .as_array()?
        .first()?
        .get(col)?
        .as_i64()
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body.as_bytes()).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for: {desc}");
}

struct MockHttpServer {
    addr: String,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &HashMap<String, String>, &str) -> (u16, Vec<(String, String)>, String)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let handler = Arc::new(handler);
        let join = thread::spawn(move || {
            while !stop_c.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let h = handler.clone();
                        thread::spawn(move || {
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            let mut req_line = String::new();
                            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                                return;
                            }
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("GET").to_string();
                            let path = parts.next().unwrap_or("/").to_string();
                            let mut hdrs = HashMap::new();
                            let mut cl = 0usize;
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                    break;
                                }
                                let t = line.trim();
                                if t.is_empty() {
                                    break;
                                }
                                if let Some((k, v)) = t.split_once(':') {
                                    let kl = k.trim().to_ascii_lowercase();
                                    let vv = v.trim().to_string();
                                    if kl == "content-length" {
                                        cl = vv.parse().unwrap_or(0);
                                    }
                                    hdrs.insert(kl, vv);
                                }
                            }
                            let mut body_buf = vec![0u8; cl];
                            if cl > 0 {
                                let _ = reader.read_exact(&mut body_buf);
                            }
                            let body_str = String::from_utf8_lossy(&body_buf).to_string();
                            let (code, extra_hdrs, resp_body) =
                                h(&method, &path, &hdrs, &body_str);
                            let mut resp = format!(
                                "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                                resp_body.len()
                            );
                            for (k, v) in extra_hdrs {
                                resp.push_str(&format!("{k}: {v}\r\n"));
                            }
                            resp.push_str("\r\n");
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.write_all(resp_body.as_bytes());
                            let _ = stream.flush();
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            join: Some(join),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

// ── [RT2-P0-1] Read-Only Guard on DictionaryStore ───────────────────────────────────────────────

#[test]
fn rt2_p0_1_dictionary_store_read_only_guard() {
    let dir = unique_temp_dir("dict_ro");
    let store = DictionaryStore::open(&dir).expect("open DictionaryStore");
    let ct_store = CustomTableStore::open(&dir).expect("open CustomTableStore");
    ct_store
        .create_table(
            CustomTableSchema::new(
                "src_tbl",
                vec![
                    CustomColDef::new("id", CustomColType::String),
                    CustomColDef::new("tier", CustomColType::String),
                ],
                CustomTableEngine::ReplacingMergeTree {
                    version_col: None,
                    is_deleted_col: None,
                },
                vec!["id".into()],
            ),
            false,
        )
        .unwrap();

    let def = DictionaryDef::new(
        "users_dict",
        DictionaryLayout::Hashed,
        vec!["id".into()],
        vec![DictionaryAttrDef::new(
            "tier",
            DictionaryAttrType::String,
            DictValue::String("free".into()),
        )],
        DictionarySource::Table("src_tbl".into()),
        60,
    );
    store.create_dictionary(def.clone(), false).unwrap();

    let mut row = BTreeMap::new();
    row.insert("id".into(), DictValue::String("u1".into()));
    row.insert("tier".into(), DictValue::String("enterprise".into()));
    store.upsert_rows("users_dict", vec![row.clone()]).unwrap();
    let exported = store.export_state_bytes().unwrap();

    // Flip to read-only mode
    store.set_read_only(true);
    assert!(store.is_read_only());

    // Reads MUST continue succeeding
    assert_eq!(
        store
            .dict_get("users_dict", "tier", &DictKey::single("u1"))
            .unwrap(),
        Some(DictValue::String("enterprise".into()))
    );
    assert!(store.dict_has("users_dict", &DictKey::single("u1")).unwrap());
    assert_eq!(store.list_dictionaries().unwrap().len(), 1);
    assert_eq!(store.entry_count("users_dict").unwrap(), 1);

    // EVERY mutating method MUST fail closed with PermissionDenied
    let def2 = DictionaryDef::new(
        "other_dict",
        DictionaryLayout::Hashed,
        vec!["id".into()],
        vec![DictionaryAttrDef::new(
            "v",
            DictionaryAttrType::String,
            DictValue::String(String::new()),
        )],
        DictionarySource::Inline,
        0,
    );
    for (name, res) in [
        ("create_dictionary", store.create_dictionary(def2.clone(), false).map(|_| ())),
        (
            "create_dictionary_checked",
            store
                .create_dictionary_checked(def2, false, None, true, None)
                .map(|_| ()),
        ),
        ("upsert_rows", store.upsert_rows("users_dict", vec![row]).map(|_| ())),
        ("drop_dictionary", store.drop_dictionary("users_dict").map(|_| ())),
        (
            "drop_dictionary_checked",
            store
                .drop_dictionary_checked("users_dict", None, true, None)
                .map(|_| ()),
        ),
        ("reload_dictionary", store.reload_dictionary("users_dict").map(|_| ())),
        (
            "reload_dictionary_from_table",
            store
                .reload_dictionary_from_table("users_dict", &ct_store)
                .map(|_| ()),
        ),
        ("import_state_bytes", store.import_state_bytes(&exported)),
    ] {
        match res {
            Err(DbError::PermissionDenied(msg)) => {
                assert!(
                    msg.contains("read-only replica"),
                    "{name} expected read-only message, got: {msg}"
                );
            }
            other => panic!("{name} must fail with PermissionDenied in read-only mode, got: {other:?}"),
        }
    }

    // Dictionary must still be intact!
    assert!(store.get_dictionary("users_dict").unwrap().is_some());
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P0-3] Concurrent CAS Nonce Isolation & Legacy+Nonce Pruning ────────────────────────────

#[test]
fn rt2_p0_3_catalog_v3_nonce_isolation_and_prune_both_formats() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog = ManifestCatalog::new(store.clone(), "prod");

    // Seed epoch 1
    let seg1 = ManifestSegmentEntry {
        segment_id: 1,
        filename: "seg_00000001.tseg".into(),
        object_key: "prod/segments/seg_1.tseg".into(),
        file_size_bytes: 1024,
        row_count: 10,
        min_start_ns: 100,
        max_start_ns: 200,
        min_lsn: 1,
        max_lsn: 10,
    };
    let cat_in_1 = SegmentCatalogInput {
        segment_id: 1,
        object_key: seg1.object_key.clone(),
        min_start_ns: 100,
        max_start_ns: 200,
        row_count: 10,
        byte_size: 1024,
        tenants: vec!["t1".into()],
        projects: vec!["p1".into()],
        models: vec!["gpt-4o".into()],
        trace_ids: vec!["trace_epoch1".into()],
    };
    store.put(&seg1.object_key, b"dummy").unwrap();
    let m1 = catalog
        .append_entries_cas_with_catalog_v3("w1", &[seg1], &[cat_in_1], &[], 10, None, 4)
        .expect("commit epoch 1");
    let rk1 = m1.catalog_v3_root_key.clone().expect("epoch 1 catv3");
    assert!(
        CatalogV3::parse_root_epoch_and_nonce_from_key(&rk1)
            .is_some_and(|(ep, n)| ep == 1 && n.is_some()),
        "epoch 1 root key must be nonce-suffixed: {rk1}"
    );
    let prior = CatalogV3::open(store.clone(), &rk1, None, DEFAULT_MAX_CACHED_LEAVES).unwrap();

    // Simulate TWO concurrent CAS writers racing for epoch 2 with distinct nonces!
    let nonce_winner = 0x1111_2222_3333_4444u64;
    let nonce_loser = 0xAAAA_BBBB_CCCC_DDDDu64;
    let empty_removed = HashSet::new();

    let winner_in = SegmentCatalogInput {
        segment_id: 2,
        object_key: "prod/segments/seg_winner.tseg".into(),
        min_start_ns: 300,
        max_start_ns: 400,
        row_count: 20,
        byte_size: 2048,
        tenants: vec!["tenant_winner".into()],
        projects: vec!["proj_winner".into()],
        models: vec!["claude-4".into()],
        trace_ids: vec!["trace_winner".into()],
    };
    let loser_in = SegmentCatalogInput {
        segment_id: 3,
        object_key: "prod/segments/seg_loser.tseg".into(),
        min_start_ns: 500,
        max_start_ns: 600,
        row_count: 30,
        byte_size: 3072,
        tenants: vec!["tenant_loser".into()],
        projects: vec!["proj_loser".into()],
        models: vec!["evil-model".into()],
        trace_ids: vec!["trace_loser".into()],
    };

    let cat_winner = CatalogV3::append_or_rebuild_epoch_with_nonce(
        store.clone(),
        "prod",
        2,
        nonce_winner,
        Some(&prior),
        &[winner_in],
        &empty_removed,
        None,
        DEFAULT_MAX_CACHED_LEAVES,
        false,
    )
    .unwrap();
    let cat_loser = CatalogV3::append_or_rebuild_epoch_with_nonce(
        store.clone(),
        "prod",
        2,
        nonce_loser,
        Some(&prior),
        &[loser_in],
        &empty_removed,
        None,
        DEFAULT_MAX_CACHED_LEAVES,
        false,
    )
    .unwrap();

    assert_ne!(cat_winner.root_key(), cat_loser.root_key());
    assert_ne!(
        cat_winner.referenced_leaf_keys(),
        cat_loser.referenced_leaf_keys()
    );

    // Loser cleans up ONLY its own nonce-tagged artifacts -> winner's root & leaves MUST remain intact!
    cat_loser.delete_attempt_artifacts(2, nonce_loser);
    assert!(!store.exists(cat_loser.root_key()).unwrap());
    assert!(store.exists(cat_winner.root_key()).unwrap());

    let reopened = CatalogV3::open(
        store.clone(),
        cat_winner.root_key(),
        None,
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("winner CatalogV3 must remain intact after loser cleanup");
    let res = reopened
        .prune_for_query(&CatalogQueryPred {
            trace_id: Some("trace_winner".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(res.matched_segments.len(), 1);
    assert_eq!(res.matched_segments[0].object_key, "prod/segments/seg_winner.tseg");

    // Multi-threaded concurrent CAS race: 4 writers each appending a distinct segment!
    let mut handles = Vec::new();
    for i in 0..4u64 {
        let st = store.clone();
        handles.push(thread::spawn(move || {
            let seg = ManifestSegmentEntry {
                segment_id: 100 + i,
                filename: format!("seg_race_{i}.tseg"),
                object_key: format!("prod/segments/seg_race_{i}.tseg"),
                file_size_bytes: 512,
                row_count: 5,
                min_start_ns: 1000 + i * 10,
                max_start_ns: 1005 + i * 10,
                min_lsn: 100 + i,
                max_lsn: 100 + i,
            };
            st.put(&seg.object_key, b"dummy").unwrap();
            let cat = ManifestCatalog::new(st, "prod");
            let cin = SegmentCatalogInput {
                segment_id: seg.segment_id,
                object_key: seg.object_key.clone(),
                min_start_ns: seg.min_start_ns,
                max_start_ns: seg.max_start_ns,
                row_count: seg.row_count,
                byte_size: seg.file_size_bytes,
                tenants: vec![format!("tr_{i}")],
                projects: vec![format!("pr_{i}")],
                models: vec!["gpt-4o".into()],
                trace_ids: vec![format!("race_trace_{i}")],
            };
            cat.append_entries_cas_with_catalog_v3(
                &format!("writer_{i}"),
                &[seg],
                &[cin],
                &[],
                100 + i,
                None,
                32,
            )
            .expect("concurrent CAS append must eventually succeed")
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let latest = catalog.load_latest().unwrap().unwrap();
    let final_cat = CatalogV3::open(
        store.clone(),
        latest.catalog_v3_root_key.as_deref().unwrap(),
        None,
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("final CatalogV3 after 4-way CAS race must open cleanly");
    for i in 0..4u64 {
        let pr = final_cat
            .prune_for_query(&CatalogQueryPred {
                trace_id: Some(format!("race_trace_{i}")),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            pr.matched_segments.len(),
            1,
            "race_trace_{i} missing from final CatalogV3"
        );
    }

    // Verify `prune_manifests()` parses & prunes BOTH legacy AND nonce-suffixed old CATV3/CATL3 keys!
    let legacy_old_root = CatalogV3::root_key_for_epoch("prod", 1);
    let legacy_old_leaf = CatalogV3::leaf_key_for_epoch("prod", 1, 99);
    let nonce_old_root = CatalogV3::root_key_for_epoch_with_nonce("prod", 1, 0xdeadbeefcafebabe);
    let nonce_old_leaf = CatalogV3::leaf_key_for_epoch_with_nonce("prod", 1, 0xdeadbeefcafebabe, 99);
    store.put(&legacy_old_root, b"orphan_legacy_root").unwrap();
    store.put(&legacy_old_leaf, b"orphan_legacy_leaf").unwrap();
    store.put(&nonce_old_root, b"orphan_nonce_root").unwrap();
    store.put(&nonce_old_leaf, b"orphan_nonce_leaf").unwrap();

    let pruned = catalog.prune_manifests(1, 0).expect("prune_manifests");
    assert!(pruned >= 4);
    assert!(!store.exists(&legacy_old_root).unwrap(), "legacy old root must be pruned");
    assert!(!store.exists(&legacy_old_leaf).unwrap(), "legacy old leaf must be pruned");
    assert!(!store.exists(&nonce_old_root).unwrap(), "nonce old root must be pruned");
    assert!(!store.exists(&nonce_old_leaf).unwrap(), "nonce old leaf must be pruned");
    assert!(
        store
            .exists(latest.catalog_v3_root_key.as_deref().unwrap())
            .unwrap(),
        "live latest root must survive pruning"
    );
}

// ── [RT2-P0-4] replace_segments_cas Updates CatalogV3 + Unknown-Bloom Conservative Include ──────

#[test]
fn rt2_p0_4_replace_segments_updates_catalog_v3_and_unknown_blooms_zero_fn() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let kr = KeyRing::new(1, [0x42u8; 32]);
    let catalog = ManifestCatalog::new(store.clone(), "gdpr").with_key_ring(Some(kr.clone()));

    let seg_a = ManifestSegmentEntry {
        segment_id: 1,
        filename: "seg_a.tseg".into(),
        object_key: "gdpr/segments/seg_a.tseg".into(),
        file_size_bytes: 1024,
        row_count: 10,
        min_start_ns: 1_000,
        max_start_ns: 2_000,
        min_lsn: 1,
        max_lsn: 10,
    };
    let cin_a = SegmentCatalogInput {
        segment_id: 1,
        object_key: seg_a.object_key.clone(),
        min_start_ns: 1_000,
        max_start_ns: 2_000,
        row_count: 10,
        byte_size: 1024,
        tenants: vec!["tenant_a".into()],
        projects: vec!["proj_a".into()],
        models: vec!["claude-4".into()],
        trace_ids: vec!["trace_deleted_gdpr".into()],
    };
    store.put(&seg_a.object_key, b"dummy").unwrap();
    let m1 = catalog
        .append_entries_cas_with_catalog_v3(
            "writer-1",
            std::slice::from_ref(&seg_a),
            &[cin_a],
            &[],
            10,
            Some(kr.clone()),
            4,
        )
        .unwrap();
    let rk1 = m1.catalog_v3_root_key.clone().unwrap();

    // Error propagation check: missing/wrong KMS KeyRing MUST return Err (NOT swallow via `.ok()`!)
    store.put("gdpr/segments/seg_99.tseg", b"dummy").unwrap();
    let bad_catalog = ManifestCatalog::new(store.clone(), "gdpr"); // no KeyRing!
    let err_append = bad_catalog.append_entries_cas_with_catalog_v3(
        "writer-1",
        &[ManifestSegmentEntry {
            segment_id: 99,
            filename: "seg_99.tseg".into(),
            object_key: "gdpr/segments/seg_99.tseg".into(),
            file_size_bytes: 100,
            row_count: 1,
            min_start_ns: 10,
            max_start_ns: 20,
            min_lsn: 11,
            max_lsn: 11,
        }],
        &[],
        &[],
        11,
        None,
        2,
    );
    assert!(
        matches!(err_append, Err(DbError::PermissionDenied(_))),
        "expected PermissionDenied when opening encrypted CatalogV3 without KeyRing, got: {err_append:?}"
    );
    let err_replace = bad_catalog.replace_segments_cas(None, std::slice::from_ref(&seg_a.object_key), &[], 12, 2);
    assert!(
        matches!(err_replace, Err(DbError::PermissionDenied(_))),
        "expected PermissionDenied from replace_segments_cas without KeyRing, got: {err_replace:?}"
    );

    // Now perform GDPR rewrite via `replace_segments_cas` (manifest-only `seg_b`, no hydrated Blooms!)
    let seg_b = ManifestSegmentEntry {
        segment_id: 2,
        filename: "seg_b_rewritten.tseg".into(),
        object_key: "gdpr/segments/seg_b_rewritten.tseg".into(),
        file_size_bytes: 900,
        row_count: 8,
        min_start_ns: 1_000,
        max_start_ns: 2_000,
        min_lsn: 1,
        max_lsn: 10,
    };
    store.put(&seg_b.object_key, b"dummy").unwrap();
    let m2 = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&seg_a.object_key),
            std::slice::from_ref(&seg_b),
            10,
            4,
        )
        .expect("replace_segments_cas must succeed with KeyRing");
    let rk2 = m2.catalog_v3_root_key.clone().expect("m2 must have updated catalog_v3_root_key");
    assert_ne!(
        rk1, rk2,
        "replace_segments_cas MUST publish a new CatalogV3 root instead of copying stale rk1!"
    );

    let cat2 = CatalogV3::open(store.clone(), &rk2, Some(kr.clone()), DEFAULT_MAX_CACHED_LEAVES).unwrap();
    // 1. Deleted segment A MUST be gone!
    let all_in_window = cat2
        .prune_for_query(&CatalogQueryPred {
            min_start_ns: Some(1_000),
            max_start_ns: Some(2_000),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(all_in_window.matched_segments.len(), 1);
    assert_eq!(
        all_in_window.matched_segments[0].object_key,
        "gdpr/segments/seg_b_rewritten.tseg"
    );
    assert_eq!(
        all_in_window.matched_segments[0].trace_filter,
        LeafTraceFilter::Unknown,
        "unhydrated manifest-only rewritten segment must carry LeafTraceFilter::Unknown"
    );

    // 2. Unknown-Bloom conservative inclusion: ANY tenant/project/model/trace predicate MUST include seg_b (0% FN!)
    let by_pred = cat2
        .prune_for_query(&CatalogQueryPred {
            tenant_id: Some("any_tenant_xyz".into()),
            project_id: Some("any_proj_xyz".into()),
            model: Some("any_model_xyz".into()),
            trace_id: Some("any_trace_xyz".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        by_pred.matched_segments.len(),
        1,
        "unknown-Bloom segment must NEVER be falsely pruned!"
    );
    assert_eq!(by_pred.matched_segments[0].object_key, seg_b.object_key);

    // 3. Time-range pruning MUST still work accurately on unknown-Bloom segments!
    let out_of_window = cat2
        .prune_for_query(&CatalogQueryPred {
            min_start_ns: Some(5_000),
            max_start_ns: Some(6_000),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out_of_window.matched_segments.len(), 0);

    // Also verify `StatelessCompactor::compact_once` propagates `CatalogV3::open` errors (no `.ok()` swallowing!)
    // Write 2 real plaintext `.tseg` segments while sealing `CatalogV3` with `kr`, then compact WITHOUT `kr`!
    let comp_dir = unique_temp_dir("comp_err");
    let seg_dir = comp_dir.join("segs");
    fs::create_dir_all(&seg_dir).unwrap();
    let sp1 = make_span(TraceId::new_random(), SpanId::new_random(), "gpt-4o", 1);
    let sp2 = make_span(TraceId::new_random(), SpanId::new_random(), "gpt-4o", 2);
    let cs1 = ColumnarSegment::write(&seg_dir, 1, 1, 1, std::slice::from_ref(&sp1)).unwrap();
    let cs2 = ColumnarSegment::write(&seg_dir, 2, 2, 2, std::slice::from_ref(&sp2)).unwrap();
    let b1 = fs::read(&cs1.path).unwrap();
    let b2 = fs::read(&cs2.path).unwrap();
    let k1 = "comp_enc/segments/seg_0000000000000001.tseg".to_string();
    let k2 = "comp_enc/segments/seg_0000000000000002.tseg".to_string();
    store.put(&k1, &b1).unwrap();
    store.put(&k2, &b2).unwrap();

    let e1 = ManifestSegmentEntry {
        segment_id: 1,
        filename: "seg_0000000000000001.tseg".into(),
        object_key: k1.clone(),
        row_count: 1,
        file_size_bytes: b1.len() as u64,
        min_lsn: 1,
        max_lsn: 1,
        min_start_ns: sp1.start_ns,
        max_start_ns: sp1.start_ns,
    };
    let e2 = ManifestSegmentEntry {
        segment_id: 2,
        filename: "seg_0000000000000002.tseg".into(),
        object_key: k2.clone(),
        row_count: 1,
        file_size_bytes: b2.len() as u64,
        min_lsn: 2,
        max_lsn: 2,
        min_start_ns: sp2.start_ns,
        max_start_ns: sp2.start_ns,
    };
    let cat_enc_kr = ManifestCatalog::new(store.clone(), "comp_enc").with_key_ring(Some(kr.clone()));
    cat_enc_kr
        .append_entries_cas_with_catalog_v3(
            "writer-1",
            &[e1, e2],
            &[
                SegmentCatalogInput {
                    segment_id: 1,
                    object_key: k1,
                    row_count: 1,
                    byte_size: b1.len() as u64,
                    min_start_ns: sp1.start_ns,
                    max_start_ns: sp1.start_ns,
                    tenants: vec!["t1".into()],
                    projects: vec!["p1".into()],
                    models: vec!["gpt-4o".into()],
                    trace_ids: vec![sp1.trace_id.to_hex()],
                },
                SegmentCatalogInput {
                    segment_id: 2,
                    object_key: k2,
                    row_count: 1,
                    byte_size: b2.len() as u64,
                    min_start_ns: sp2.start_ns,
                    max_start_ns: sp2.start_ns,
                    tenants: vec!["t1".into()],
                    projects: vec!["p1".into()],
                    models: vec!["gpt-4o".into()],
                    trace_ids: vec![sp2.trace_id.to_hex()],
                },
            ],
            &[],
            4,
            Some(kr),
            10,
        )
        .unwrap();

    let compactor = StatelessCompactor::new("comp-1", store, "comp_enc", comp_dir.join("work"), None)
        .expect("init compactor"); // NO KeyRing!
    let err_comp = compactor.compact_once(2, 10_000);
    assert!(
        err_comp.is_err(),
        "compact_once MUST propagate CatalogV3::open error when KeyRing is missing (not swallow .ok()!): {err_comp:?}"
    );
    let _ = fs::remove_dir_all(&comp_dir);
}

// ── [RT2-P1-16] prune_manifests Protects custom_tables/_latest ──────────────────────────────────

#[test]
fn rt2_p1_16_prune_manifests_protects_custom_tables_latest() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog = ManifestCatalog::new(store.clone(), "prod");

    let live_ct = "prod/custom_tables/manifest_e0000000000000001.json";
    let orphan_ct = "prod/custom_tables/manifest_e0000000000000002.json";
    store.put(live_ct, b"{\"epoch\":1}").unwrap();
    store.put(orphan_ct, b"{\"epoch\":2}").unwrap();
    store
        .put("prod/custom_tables/_latest", live_ct.as_bytes())
        .unwrap();

    // Commit epochs 1..=6 WITHOUT setting `custom_tables_manifest_key` on main manifests
    for ep in 1..=6u64 {
        let mut m = ObjectStoreManifest::empty("w1");
        m.epoch = ep;
        m.parent_epoch = ep - 1;
        m.commit_nonce = format!("nonce_{ep}");
        assert!(catalog.try_commit(&m).unwrap());
    }

    let pruned = catalog.prune_manifests(2, 0).expect("prune_manifests");
    assert!(pruned >= 4);
    assert!(
        store.exists(live_ct).unwrap(),
        "custom_tables/_latest target MUST be protected from prune_manifests!"
    );
    assert!(
        !store.exists(orphan_ct).unwrap(),
        "unreferenced old custom_tables manifest should still be pruned"
    );
}

// ── [RT2-P0-2] + [RT2-P0-6] + [RT2-P1-15] Multi-Shard Reader Miss/Misroute, Trace-Id Header & Policy Guard ─

#[test]
fn guarded_writer_checks_group_ownership_before_applying_a_batch() {
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let dir = unique_temp_dir("reader_writer_owner");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&dir)).unwrap());
    let open = |id| {
        ShardRaftGroup::open(ShardRaftConfig::new(
            id, 1, "127.0.0.1:7201", HashMap::from([(2, "127.0.0.1:7202".into())]),
            dir.clone(), Arc::clone(&db),
        )).unwrap()
    };
    // A shared embedded DB can have groups open before the replica guard is enabled.
    let other = open(1);
    db.set_multi_raft_replica_guard(true);
    let owner = open(0);
    let tid = TraceId::new_random();
    let span = make_span(tid, SpanId::new_random(), "test", 1);
    let append = AppendEntriesReq {
        term: 1, leader_id: 2, prev_log_index: 0, prev_log_term: 0, leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1, term: 1, command: MultiRaftCmd::from_spans(1, &[span]).to_bytes(),
        }],
    };
    assert!(other.handle_append_entries(&append).unwrap().success);
    assert!(other.apply_committed().is_err());
    assert_eq!(other.last_applied_index(), 0);
    assert!(db.get_trace_spans(&tid).unwrap().is_empty());
    assert!(owner.handle_append_entries(&append).unwrap().success);
    assert_eq!(owner.last_applied_index(), 1);
    assert_eq!(db.get_trace_spans(&tid).unwrap().len(), 1);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn reader_rejects_invalid_checkpoint_successors_until_a_valid_refresh() {
    use trajectdb::server::http::{handle_request_with_shards, HttpRequest};

    let dir = unique_temp_dir("reader_successors");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog = ManifestCatalog::new(Arc::clone(&store), "replica");
    // Write the on-disk format directly to simulate a legacy writer or a bad replacement.
    let publish = |epoch: u64, fields: &str| {
        let manifest = format!(r#"{{"epoch":{epoch},{fields}"segments":[]}}"#);
        store.put(&catalog.manifest_key(epoch), manifest.as_bytes()).unwrap();
        store.put(&catalog.latest_hint_key(), epoch.to_string().as_bytes()).unwrap();
    };
    publish(1, "");
    let mut cfg = DbConfig::new(&dir).with_read_only(true);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_prefix = "replica".into();
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let mounts = HashMap::from([(0, Arc::clone(&db))]);
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers: HashMap::from([("x-trajectdb-target-shard".into(), "0".into())]),
        body: br#"{"query":"SELECT count(*) FROM spans"}"#.to_vec(),
    };
    let query = || handle_request_with_shards(&db, Some(&mounts), &req);
    assert_eq!(query().status, 200, "ordinary untagged mount");
    let good = r#""raft_shard_id":0,"raft_applied_index":"5","#;
    publish(2, good);
    assert_eq!(db.refresh_object_store_manifest().unwrap(), 2);
    let upgraded = query();
    assert_eq!(upgraded.status, 200);
    assert!(upgraded.extra_headers.iter().any(|(k, v)| k == "X-TrajectDB-Raft-Index" && v == "5"));
    assert!(catalog.append_segments_cas("legacy", &[], 0, 1).is_err());
    for (epoch, fields) in [
        (3, ""),
        (5, r#""raft_shard_id":1,"raft_applied_index":"6","#),
        (7, r#""raft_shard_id":0,"raft_applied_index":"4","#),
        (9, r#""raft_shard_id":0,"#),
    ] {
        publish(epoch, fields);
        assert!(db.refresh_object_store_manifest().is_err());
        assert_eq!(db.reader_manifest_epoch(), epoch - 1);
        assert_eq!(query().status, 404, "must not keep serving epoch {}", epoch - 1);
        publish(epoch + 1, good);
        assert_eq!(db.refresh_object_store_manifest().unwrap(), epoch + 1);
        assert_eq!(query().status, 200, "same-shard, non-regressing recovery");
    }
    let _ = fs::remove_dir_all(dir);
}

/// The reader section of the deployment guide states the checkpoint keys, that a tag is one-way
/// and that a storage node's database belongs to one Raft group, as the two tests above show.
#[test]
fn reader_docs_state_checkpoint_fields_one_way_tags_and_group_ownership() {
    let doc = include_str!("../docs/operations/production-deployment.md");
    for needle in [
        "**Checkpoint fields.**",
        "`raft_shard_id`, a JSON number, and `raft_applied_index`, a decimal string",
        "A manifest carries both keys or neither.",
        "copy the checkpoint of the manifest they replace without changing it",
        "**Tags are one-way.**",
        "A writer cannot re-tag a prefix.",
        "**Group ownership on a storage node.**",
        "applies no entry and records no result for any entry",
    ] {
        assert!(doc.contains(needle), "production-deployment.md must state: {needle}");
    }
    // Re-publishing from the writer is not a way to change a tag.
    assert!(!doc.contains("re-tagging means re-publishing"));
}

/// The freshness time in a manifest checkpoint (`raft_checkpoint_ns`) round-trips, is ignored by
/// checkpoint equality, and reaches clients as `X-TrajectDB-Checkpoint-Age-Ms`. A manifest from an
/// earlier writer has no time, and the reader then sends no age.
#[test]
fn reader_reports_checkpoint_age_from_the_published_capture_time() {
    use trajectdb::server::http::{handle_request_with_shards, HttpRequest};
    use trajectdb::storage::compactor::RaftCheckpoint;

    let now_ns = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    let mut manifest = ObjectStoreManifest::empty("writer");
    manifest.epoch = 1;
    manifest.raft_checkpoint =
        Some(RaftCheckpoint { shard_id: 0, applied_index: 5, captured_ns: 1_234_567 });
    let decoded = ObjectStoreManifest::from_json_bytes(&manifest.to_json_bytes()).unwrap();
    assert_eq!(decoded.raft_checkpoint.map(|cp| cp.captured_ns), Some(1_234_567));
    let untimed = RaftCheckpoint { shard_id: 0, applied_index: 5, captured_ns: 0 };
    assert_eq!(decoded.raft_checkpoint, Some(untimed), "equality ignores the time");
    manifest.raft_checkpoint = Some(untimed);
    assert!(!String::from_utf8(manifest.to_json_bytes()).unwrap().contains("raft_checkpoint_ns"));

    let dir = unique_temp_dir("reader_checkpoint_age");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let catalog = ManifestCatalog::new(Arc::clone(&store), "replica");
    let publish = |epoch: u64, fields: &str| {
        let manifest = format!(r#"{{"epoch":{epoch},{fields}"segments":[]}}"#);
        store.put(&catalog.manifest_key(epoch), manifest.as_bytes()).unwrap();
        store.put(&catalog.latest_hint_key(), epoch.to_string().as_bytes()).unwrap();
    };
    let two_seconds_ago = now_ns() - 2_000_000_000;
    publish(
        1,
        &format!(r#""raft_shard_id":0,"raft_applied_index":"5","raft_checkpoint_ns":"{two_seconds_ago}","#),
    );
    let mut cfg = DbConfig::new(&dir).with_read_only(true);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_prefix = "replica".into();
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let mounts = HashMap::from([(0, Arc::clone(&db))]);
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        headers: HashMap::from([("x-trajectdb-target-shard".into(), "0".into())]),
        body: br#"{"query":"SELECT count(*) FROM spans"}"#.to_vec(),
    };
    let age_header = || {
        let resp = handle_request_with_shards(&db, Some(&mounts), &req);
        assert_eq!(resp.status, 200);
        resp.extra_headers
            .iter()
            .find(|(k, _)| k == "X-TrajectDB-Checkpoint-Age-Ms")
            .map(|(_, v)| v.parse::<u64>().unwrap())
    };
    let age = age_header().expect("a timed checkpoint reports its age");
    assert!((2_000..120_000).contains(&age), "age {age} ms");
    // A later manifest from a writer that recorded no time: the reader sends no age.
    publish(2, r#""raft_shard_id":0,"raft_applied_index":"6","#);
    assert_eq!(db.refresh_object_store_manifest().unwrap(), 2);
    assert_eq!(age_header(), None);
    let _ = fs::remove_dir_all(dir);
}

/// A storage node's flush publishes, with its checkpoint, the time it received the leader's
/// commit index that its apply pass has since reached.
#[test]
fn guarded_writer_publishes_the_time_it_caught_up_with_its_checkpoint() {
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let dir = unique_temp_dir("writer_checkpoint_time");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = DbConfig::new(dir.join("db"));
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "pod-0".into();
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    db.set_multi_raft_replica_guard(true);
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0, 1, "127.0.0.1:7301", HashMap::from([(2, "127.0.0.1:7302".into())]),
        dir.join("raft"), Arc::clone(&db),
    ))
    .unwrap();
    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    let span = make_span(TraceId::new_random(), SpanId::new_random(), "test", 1);
    let append = AppendEntriesReq {
        term: 1, leader_id: 2, prev_log_index: 0, prev_log_term: 0, leader_commit: 1,
        entries: vec![RaftLogEntry {
            index: 1, term: 1, command: MultiRaftCmd::from_spans(1, &[span]).to_bytes(),
        }],
    };
    assert!(group.handle_append_entries(&append).unwrap().success);
    assert_eq!(group.last_applied_index(), 1);
    db.flush().unwrap();
    let published = ManifestCatalog::new(Arc::clone(&store), "pod-0")
        .load_latest()
        .unwrap()
        .and_then(|m| m.raft_checkpoint)
        .expect("the flush publishes a checkpoint");
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    assert_eq!((published.shard_id, published.applied_index), (0, 1));
    assert!(
        (before..=after).contains(&published.captured_ns),
        "captured {} not within [{before}, {after}]",
        published.captured_ns
    );
    drop(group);
    let _ = fs::remove_dir_all(dir);
}

/// A storage node that flushes while it is still catching up with its leader publishes its
/// checkpoint without a time, so a reader of that prefix reports no age instead of a fresh one.
/// The time appears once the node has applied the leader's commit index.
#[test]
fn guarded_writer_flushing_during_catch_up_publishes_no_fresh_time() {
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};

    let dir = unique_temp_dir("writer_checkpoint_catch_up");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut cfg = DbConfig::new(dir.join("db"));
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "pod-1".into();
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    db.set_multi_raft_replica_guard(true);
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0, 1, "127.0.0.1:7303", HashMap::from([(2, "127.0.0.1:7304".into())]),
        dir.join("raft"), Arc::clone(&db),
    ))
    .unwrap();
    let entry = |index: u64| RaftLogEntry {
        index,
        term: 1,
        command: MultiRaftCmd::from_spans(
            1,
            &[make_span(TraceId::new_random(), SpanId::new_random(), "test", index)],
        )
        .to_bytes(),
    };
    let published = || {
        ManifestCatalog::new(Arc::clone(&store), "pod-1")
            .load_latest()
            .unwrap()
            .and_then(|m| m.raft_checkpoint)
            .expect("the flush publishes a checkpoint")
    };

    // The leader has committed 8 entries; the first batch carries 1..3.
    let append = AppendEntriesReq {
        term: 1, leader_id: 2, prev_log_index: 0, prev_log_term: 0, leader_commit: 8,
        entries: (1..=3).map(entry).collect(),
    };
    assert!(group.handle_append_entries(&append).unwrap().success);
    assert_eq!(group.last_applied_index(), 3);
    db.flush().unwrap();
    let during = published();
    assert_eq!((during.shard_id, during.applied_index), (0, 3));
    assert_eq!(during.captured_ns, 0, "a flush during catch-up publishes no time");

    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    let append = AppendEntriesReq {
        term: 1, leader_id: 2, prev_log_index: 3, prev_log_term: 1, leader_commit: 8,
        entries: (4..=8).map(entry).collect(),
    };
    assert!(group.handle_append_entries(&append).unwrap().success);
    let after = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    assert_eq!(group.last_applied_index(), 8);
    db.flush().unwrap();
    let caught_up = published();
    assert_eq!(caught_up.applied_index, 8);
    assert!(
        (before..=after).contains(&caught_up.captured_ns),
        "captured {} not within [{before}, {after}]",
        caught_up.captured_ns
    );
    drop(group);
    let _ = fs::remove_dir_all(dir);
}

/// Under a staleness bound a Multi-Raft coordinator discards a reader reply that is older than
/// the bound, or carries no age, when the shard leader's commit index cannot confirm it: it
/// falls back to the writer under `prefer_readers` and answers 503 under `readers_only`. A reply
/// at Raft index 0 is discarded whatever its age, a reply within the bound is served by the
/// reader, and both outcomes are recorded in the checkpoint-age histogram. The request header
/// tightens the bound and a malformed one is refused.
#[test]
fn coordinator_discards_reader_replies_older_than_the_staleness_bound() {
    let dir = unique_temp_dir("reader_staleness_bound");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let (tid, sid) = (TraceId::new_random(), SpanId::new_random());
    db0.ingest_spans(vec![make_span(tid, sid, "gpt-4o", 0)]).unwrap();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let writer = format!("http://{}", srv0.addr);
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![writer.clone()]);
    // Nothing listens on the Raft address, so no leader commit index can exempt a reply.
    let topology = HashMap::from([(
        0u32,
        vec![ShardReplicaEndpoint::new(1, 0, writer.clone(), "127.0.0.1:1".to_string())],
    )]);

    // `None` sends no age header, as a reader whose writer runs an earlier release.
    let reader_age_ms: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(Some(60_000)));
    let reader_index = Arc::new(AtomicU64::new(3));
    let (age_c, index_c) = (reader_age_ms.clone(), reader_index.clone());
    let mock_reader = MockHttpServer::spawn(move |_method, path, _hdrs, _body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        let mut headers = vec![
            ("X-TrajectDB-Served-Shard".to_string(), "0".to_string()),
            ("X-TrajectDB-Raft-Index".to_string(), index_c.load(Ordering::Relaxed).to_string()),
        ];
        if let Some(age) = *age_c.lock().unwrap() {
            headers.push(("X-TrajectDB-Checkpoint-Age-Ms".to_string(), age.to_string()));
        }
        let body = r#"{"columns":["trace_id","span_id"],"rows":[{"trace_id":"from-reader","span_id":"from-reader"}],"row_count":1}"#;
        (200, headers, body.into())
    });

    let coordinator = |policy: ReadRoutingPolicy, bound_ms: u64| {
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy)
            .with_reader_pool(vec![format!("http://{}", mock_reader.addr)])
            .with_multi_raft_router(Arc::new(ShardLeaderRouter::with_replicas(
                topology.clone(),
                None,
                "localhost",
            )))
            .with_reader_max_staleness_ms(bound_ms);
        spawn_coordinator_with_config(ring.clone(), cfg).unwrap()
    };
    const QUERY: &str = r#"{"query":"SELECT trace_id, span_id FROM spans"}"#;
    let query = |addr: &str, extra: &[(&str, &str)]| {
        let mut headers = vec![("Content-Type", "application/json")];
        headers.extend_from_slice(extra);
        http_req(addr, "POST", "/api/v1/query", &headers, QUERY)
    };
    let assert_writer_rows = |body: &str| {
        let result = json::parse(body).unwrap();
        let rows = result.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 1, "{body}");
        assert_eq!(rows[0].get("trace_id").unwrap().as_str(), Some(tid.to_hex().as_str()));
        assert_eq!(rows[0].get("span_id").unwrap().as_str(), Some(sid.to_hex().as_str()));
    };

    // prefer_readers with a 1 s bound: a 60 s old reply is discarded and the writer answers.
    let coord = coordinator(ReadRoutingPolicy::PreferReaders, 1_000);
    let (code, body) = query(&coord.addr, &[]);
    assert_eq!(code, 200, "{body}");
    assert_writer_rows(&body);
    let state = coord.state();
    assert_eq!(state.reader_stale_replies.load(Ordering::Relaxed), 1);
    assert_eq!(state.reader_fallback_queries.load(Ordering::Relaxed), 1);
    assert_eq!(state.reader_routed_queries.load(Ordering::Relaxed), 0);
    // A reply with no age (an earlier release) and index zero is not served either.
    *reader_age_ms.lock().unwrap() = None;
    reader_index.store(0, Ordering::Relaxed);
    let (code, body) = query(&coord.addr, &[]);
    assert_eq!(code, 200, "{body}");
    assert_writer_rows(&body);
    assert_eq!(state.reader_stale_replies.load(Ordering::Relaxed), 2);
    assert_eq!(state.reader_fallback_queries.load(Ordering::Relaxed), 2);
    let (code, _) = query(&coord.addr, &[("X-TrajectDB-Max-Staleness", "soon")]);
    assert_eq!(code, 400, "a malformed bound header is refused");
    // A fresh age at Raft index 0 is not served either: index 0 shows no applied entry.
    *reader_age_ms.lock().unwrap() = Some(10);
    reader_index.store(0, Ordering::Relaxed);
    let (code, body) = query(&coord.addr, &[]);
    assert_eq!(code, 200, "{body}");
    assert_writer_rows(&body);
    assert_eq!(state.reader_stale_replies.load(Ordering::Relaxed), 3);
    assert_eq!(state.reader_fallback_queries.load(Ordering::Relaxed), 3);
    // A reply within the bound at a nonzero index is served by the reader.
    *reader_age_ms.lock().unwrap() = Some(200);
    reader_index.store(3, Ordering::Relaxed);
    let (code, body) = query(&coord.addr, &[]);
    assert_eq!(code, 200, "{body}");
    assert!(!body.contains(tid.to_hex().as_str()), "the reader, not the writer, must answer: {body}");
    assert_eq!(state.reader_routed_queries.load(Ordering::Relaxed), 1);
    assert_eq!(state.reader_stale_replies.load(Ordering::Relaxed), 3);
    assert_eq!(state.reader_fallback_queries.load(Ordering::Relaxed), 3);
    // The age histogram: served 200 ms; discarded 60 s and 10 ms (the reply with no age is not
    // observed).
    let metrics = http_req(&coord.addr, "GET", "/metrics", &[], "").1;
    for line in [
        "trajectdb_reader_checkpoint_age_seconds_count{outcome=\"served\"} 1",
        "trajectdb_reader_checkpoint_age_seconds_bucket{outcome=\"served\",le=\"0.1\"} 0",
        "trajectdb_reader_checkpoint_age_seconds_bucket{outcome=\"served\",le=\"0.5\"} 1",
        "trajectdb_reader_checkpoint_age_seconds_count{outcome=\"discarded\"} 2",
        "trajectdb_reader_checkpoint_age_seconds_bucket{outcome=\"discarded\",le=\"0.1\"} 1",
        "trajectdb_reader_checkpoint_age_seconds_bucket{outcome=\"discarded\",le=\"30\"} 1",
        "trajectdb_reader_checkpoint_age_seconds_bucket{outcome=\"discarded\",le=\"60\"} 2",
    ] {
        assert!(metrics.contains(line), "missing `{line}` in:\n{metrics}");
    }
    coord.stop();

    // readers_only: the stale reply is refused with 503 instead of a writer fallback.
    *reader_age_ms.lock().unwrap() = Some(60_000);
    reader_index.store(3, Ordering::Relaxed);
    let coord = coordinator(ReadRoutingPolicy::ReadersOnly, 1_000);
    let (code, body) = query(&coord.addr, &[]);
    assert_eq!(code, 503, "{body}");
    assert!(body.contains("staleness bound"), "{body}");
    assert_eq!(coord.state().reader_fallback_queries.load(Ordering::Relaxed), 0);
    coord.stop();

    // No coordinator bound: the request header sets one, which the same reply exceeds.
    let coord = coordinator(ReadRoutingPolicy::PreferReaders, 0);
    let (code, body) = query(&coord.addr, &[("X-TrajectDB-Max-Staleness", "1000")]);
    assert_eq!(code, 200, "{body}");
    assert_writer_rows(&body);
    assert_eq!(coord.state().reader_stale_replies.load(Ordering::Relaxed), 1);
    let metrics = http_req(&coord.addr, "GET", "/metrics", &[], "").1;
    assert!(metrics.contains("trajectdb_reader_stale_replies_total 1"), "{metrics}");
    coord.stop();

    mock_reader.stop();
    srv0.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn singleton_reader_keeps_public_ui_and_authenticates_routing_errors() {
    use trajectdb::server::http::start_multi_shard_reader;

    let dir = unique_temp_dir("reader_singleton");
    let mut cfg = DbConfig::new(&dir).with_read_only(true);
    cfg.api_keys = vec!["reader-test-key".into()];
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let server = start_multi_shard_reader(HashMap::from([(0, db)]), "127.0.0.1:0", 2).unwrap();
    for path in ["/", "/ui", "/index.html"] {
        assert_eq!(http_req(&server.addr, "GET", path, &[], "").0, 200, "{path}");
    }
    assert_ne!(http_req(&server.addr, "GET", "/favicon.ico", &[], "").0, 401);
    let sql = "/?query=SELECT%201";
    for target in ["0", "1", "invalid"] {
        let headers = [("X-TrajectDB-Target-Shard", target)];
        assert_eq!(http_req(&server.addr, "GET", sql, &headers, "").0, 401);
    }
    let headers = [("X-TrajectDB-Target-Shard", "1"), ("X-API-Key", "reader-test-key")];
    assert_eq!(http_req(&server.addr, "GET", sql, &headers, "").0, 404);
    server.stop();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn cold_reader_routes_logical_groups_not_pod_ordinals() {
    use std::process::{Child, Command, Stdio};
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};
    use trajectdb::storage::object_store::LocalFsObjectStore;

    struct Reader(Child);
    impl Drop for Reader {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = unique_temp_dir("reader_groups");
    let objects = dir.join("objects");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&objects).unwrap());
    let mut servers = Vec::new();
    let mut topology = HashMap::new();
    let mut expected = Vec::new();
    let mut late_publisher = None;
    for shard in 0..2u32 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        expected.push((tid.to_hex(), sid.to_hex()));
        let span = make_span(tid, sid, "test", 1);
        // Positive control: independent writers use ordinary, untagged prefixes.
        let mut plain = DbConfig::new(dir.join(format!("plain-{shard}")));
        plain.cold_store = Some(Arc::clone(&store));
        plain.object_store_primary = true;
        plain.object_store_prefix = format!("plain-{shard}");
        let plain = TrajectDb::open(plain).unwrap();
        plain.ingest_span(span.clone()).unwrap();
        plain.flush().unwrap();
        let entry = RaftLogEntry {
            index: 1,
            term: 1,
            command: MultiRaftCmd::from_spans(1, &[span]).to_bytes(),
        };
        let start = u64::from(shard) * 3;
        let peers: HashMap<_, _> = (start + 1..=start + 3)
            .map(|id| (id, format!("127.0.0.1:{}", 7200 + id)))
            .collect();
        let mut endpoints = Vec::new();
        for pod in start..start + 3 {
            let path = dir.join(format!("writer-{pod}"));
            let mut cfg = DbConfig::new(&path);
            cfg.cold_store = Some(Arc::clone(&store));
            cfg.object_store_primary = true;
            cfg.object_store_prefix = format!("pod-{pod}");
            let db = Arc::new(TrajectDb::open(cfg).unwrap());
            db.set_multi_raft_replica_guard(true);
            let node = pod + 1;
            let mut others = peers.clone();
            let local = others.remove(&node).unwrap();
            // Exercise each replica as a follower receiving the same committed log from a peer.
            let leader_id = *others.keys().min().unwrap();
            let group = ShardRaftGroup::open(ShardRaftConfig::new(
                shard, node, local, others, path, Arc::clone(&db),
            )).unwrap();
            // Group 1's first and last replicas have only published the empty checkpoint.
            // All writers have applied B, but only the middle prefix has published it.
            let behind = shard == 1 && pod != 4;
            if behind {
                db.flush().unwrap();
            }
            let resp = group.handle_append_entries(&AppendEntriesReq {
                term: 1, leader_id, prev_log_index: 0, prev_log_term: 0,
                entries: vec![entry.clone()], leader_commit: 1,
            }).unwrap();
            assert!(resp.success);
            assert_eq!(group.last_applied_index(), 1);
            if pod == 4 {
                late_publisher = Some(Arc::clone(&db));
            } else if !behind {
                db.flush().unwrap();
            }
            let mut http = HttpServerConfig::new("127.0.0.1:0");
            http.workers = 2;
            let srv = spawn_server_with_config((*db).clone(), http).unwrap();
            endpoints.push(ShardReplicaEndpoint::new(
                node, shard, format!("http://{}", srv.addr), peers[&node].clone(),
            ));
            servers.push(srv);
        }
        topology.insert(shard, endpoints);
    }

    const QUERY: &str = r#"{"query":"SELECT trace_id, span_id FROM spans"}"#;
    for (case, prefixes, count, raft) in [
        ("positional", "plain-0,plain-1", 2, false),
        ("one", "0=pod-0,0=pod-1,0=pod-2", 1, true),
        ("two", "0=pod-0,0=pod-1,0=pod-2,1=pod-3,1=pod-4,1=pod-5", 2, true),
        ("wrong-owner", "0=pod-0,1=pod-1", 2, true),
        ("unpublished", "0=pod-0,1=empty-a,1=empty-b", 2, true),
        ("partial", "0=pod-0,1=plain-1", 2, true),
        ("untagged", "plain-0,plain-1", 2, true),
    ] {
        let misses = match case {
            "wrong-owner" | "unpublished" | "partial" => 1,
            "untagged" => 2,
            _ => 0,
        };
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.args(["reader", "--bind", "127.0.0.1:0", "--workers", "2", "--manifest-poll-ms", "100", "--object-store-dir"])
            .arg(&objects).arg("--data-dir").arg(dir.join(case));
        if case == "one" {
            cmd.env("TRAJECTDB_OBJECT_STORE_PREFIXES", prefixes);
        } else {
            cmd.args(["--object-store-prefixes", prefixes]);
        }
        // Let the reader bind port zero rather than racing another test for a released port.
        let mut reader = Reader(cmd.stdout(Stdio::piped()).spawn().unwrap());
        let stdout = reader.0.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let output = thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some((_, rest)) = line.split_once(" listening on http://")
                    && let Some(addr) = rest.split_whitespace().next()
                {
                    let _ = tx.send(addr.to_string());
                    break;
                }
            }
        });
        let addr = rx.recv_timeout(Duration::from_secs(15)).expect("reader bind");
        output.join().unwrap();
        if misses == 1 {
            let (code, body) = http_req(&addr, "POST", "/api/v1/query", &[
                ("X-TrajectDB-Target-Shard", "1"),
            ], QUERY);
            assert_eq!(code, 404, "{case}: a shard miss must not eject the reader: {body}");
        }
        if case == "two" {
            // Publish B only after the reader has opened all six prefixes. The two stale
            // manifests and the new one have the same physical epoch but different Raft indexes.
            late_publisher.take().unwrap().flush().unwrap();
            wait_until(Duration::from_secs(10), "reader checkpoint refresh", || {
                let (code, body) = http_req(
                    &addr,
                    "POST",
                    "/api/v1/query",
                    &[("Content-Type", "application/json"), ("X-TrajectDB-Target-Shard", "1")],
                    QUERY,
                );
                code == 200 && body.contains(&expected[1].0)
            });
        }
        let mut ring = ConsistentHashRing::new(16);
        for shard in 0..count {
            ring.add_shard(shard, topology[&shard].iter().map(|ep| ep.http_addr.clone()).collect());
        }
        let mut wanted = expected[..count as usize].to_vec();
        wanted.sort();
        for policy in [ReadRoutingPolicy::ReadersOnly, ReadRoutingPolicy::PreferReaders] {
            let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
                .with_read_routing_policy(policy)
                .with_reader_pool(vec![format!("http://{addr}")]);
            if raft {
                cfg = cfg.with_multi_raft_router(Arc::new(ShardLeaderRouter::with_replicas(
                    topology.clone(), None, "localhost",
                )));
            }
            let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();
            // The second scatter must still reach the healthy group on this same reader.
            let reads = if misses == 1 { 2 } else { 1 };
            for pref in std::iter::repeat_n("readers", reads).chain(["primary"]) {
                if pref == "primary" && policy == ReadRoutingPolicy::ReadersOnly {
                    continue;
                }
                let (code, body) = http_req(&coord.addr, "POST", "/api/v1/query", &[
                    ("Content-Type", "application/json"), ("X-TrajectDB-Read-Preference", pref),
                ], QUERY);
                if misses > 0 && policy == ReadRoutingPolicy::ReadersOnly {
                    assert_eq!(code, 503, "{case}: readers_only requires every shard");
                    continue;
                }
                assert_eq!(code, 200, "{case} {pref}: {body}");
                let result = json::parse(&body).unwrap();
                let mut pairs: Vec<_> = result.get("rows").unwrap().as_array().unwrap().iter()
                    .map(|row| (
                        row.get("trace_id").unwrap().as_str().unwrap().to_owned(),
                        row.get("span_id").unwrap().as_str().unwrap().to_owned(),
                    )).collect();
                pairs.sort();
                assert_eq!(pairs, wanted, "{case} {pref}");
            }
            let hits = coord.state().reader_routed_queries.load(Ordering::Relaxed);
            let fallbacks = coord.state().reader_fallback_queries.load(Ordering::Relaxed);
            assert_eq!(hits, (u64::from(count) - misses) * reads as u64, "{case} {policy:?}");
            let expected_fallbacks = if policy == ReadRoutingPolicy::PreferReaders {
                misses * reads as u64
            } else {
                0
            };
            assert_eq!(fallbacks, expected_fallbacks, "{case} {policy:?}");
            coord.stop();
        }
        let (code, _) = http_req(&addr, "POST", "/api/v1/query", &[
            ("X-TrajectDB-Target-Shard", &count.to_string()),
        ], QUERY);
        assert_eq!(code, 404, "{case}: a physical ordinal is not a logical target");
    }
    for srv in servers {
        srv.stop();
    }
    let _ = fs::remove_dir_all(dir);
}

/// TRA-196: a reader reply the coordinator discards (here one whose `X-TrajectDB-Served-Shard`
/// names another shard) must give its bytes back to the shared fan-in budget before the writer
/// fallback. The two discarded replies together fill the 1 MiB cap but for 8 bytes, so if their
/// bytes stayed reserved the writer replies would push the query over the cap and it would fail
/// with 413 instead of falling back.
#[test]
fn discarded_reader_replies_release_fanin_bytes_before_writer_fallback() {
    // The coordinator's minimum fan-in cap, which is also the per-reply cap.
    const FANIN_CAP: usize = 1024 * 1024;
    const DISCARDED_REPLY_BYTES: usize = (FANIN_CAP - 8) / 2;

    let dir = unique_temp_dir("fanin_release");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let mut expected = Vec::new();
    for (idx, db) in [&db0, &db1].into_iter().enumerate() {
        let (tid, sid) = (TraceId::new_random(), SpanId::new_random());
        expected.push((tid.to_hex(), sid.to_hex()));
        db.ingest_spans(vec![make_span(tid, sid, "gpt-4o", idx as u64)]).unwrap();
    }
    expected.sort();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 = spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    let reader_queries = Arc::new(AtomicUsize::new(0));
    let reader_queries_c = reader_queries.clone();
    let mock_reader = MockHttpServer::spawn(move |_method, path, _hdrs, _body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        reader_queries_c.fetch_add(1, Ordering::Relaxed);
        (
            200,
            vec![("X-TrajectDB-Served-Shard".into(), "9".into())],
            "x".repeat(DISCARDED_REPLY_BYTES),
        )
    });

    let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{}", mock_reader.addr)]);
    cfg.max_fanin_bytes = FANIN_CAP;
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
    let (code, body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT trace_id, span_id FROM spans"}"#,
    );
    assert_eq!(
        code, 200,
        "discarded reader replies must not count against the fan-in cap: {body}"
    );
    let result = json::parse(&body).unwrap();
    let mut pairs: Vec<_> = result
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.get("trace_id").unwrap().as_str().unwrap().to_owned(),
                row.get("span_id").unwrap().as_str().unwrap().to_owned(),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(pairs, expected);
    assert!(
        reader_queries.load(Ordering::Relaxed) >= 2,
        "each shard must try the reader before falling back"
    );
    assert_eq!(coord.state().reader_routed_queries.load(Ordering::Relaxed), 0);
    assert_eq!(coord.state().reader_fallback_queries.load(Ordering::Relaxed), 2);

    coord.stop();
    mock_reader.stop();
    srv0.stop();
    srv1.stop();
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-196: a reader that fails in the middle of its body must give back the fan-in bytes the
/// coordinator reserved for that body. The mock reader declares a `Content-Length` just under
/// half the 1 MiB cap, sends 16 bytes and closes. If the two partial reservations stayed
/// charged, the writer replies would push the query over the cap and it would fail with 413
/// instead of falling back.
#[test]
fn reader_failing_mid_body_releases_fanin_bytes_before_writer_fallback() {
    // The coordinator's minimum fan-in cap, which is also the per-reply cap.
    const FANIN_CAP: usize = 1024 * 1024;
    const DECLARED_REPLY_BYTES: usize = (FANIN_CAP - 8) / 2;

    let dir = unique_temp_dir("fanin_mid_body");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let mut expected = Vec::new();
    for (idx, db) in [&db0, &db1].into_iter().enumerate() {
        let (tid, sid) = (TraceId::new_random(), SpanId::new_random());
        expected.push((tid.to_hex(), sid.to_hex()));
        db.ingest_spans(vec![make_span(tid, sid, "gpt-4o", idx as u64)]).unwrap();
    }
    expected.sort();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 = spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    // A raw reader: `MockHttpServer` always sends a complete body.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind truncating reader");
    let reader_addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let reader_queries = Arc::new(AtomicUsize::new(0));
    let (stop_c, reader_queries_c) = (stop.clone(), reader_queries.clone());
    let reader = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            // Read the whole request first, so closing the socket sends FIN, not RST.
            let mut request = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if request.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                if request.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_length];
            let _ = request.read_exact(&mut body);
            let reply = if request_line.contains("/readyz") {
                let ready = r#"{"ready":true}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ready}",
                    ready.len()
                )
            } else {
                reader_queries_c.fetch_add(1, Ordering::Relaxed);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {DECLARED_REPLY_BYTES}\r\nConnection: close\r\n\r\n{}",
                    "x".repeat(16)
                )
            };
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    });

    let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{reader_addr}")]);
    cfg.max_fanin_bytes = FANIN_CAP;
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
    let (code, body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT trace_id, span_id FROM spans"}"#,
    );
    assert_eq!(
        code, 200,
        "a reader body that failed part way must not count against the fan-in cap: {body}"
    );
    let result = json::parse(&body).unwrap();
    let mut pairs: Vec<_> = result
        .get("rows")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row.get("trace_id").unwrap().as_str().unwrap().to_owned(),
                row.get("span_id").unwrap().as_str().unwrap().to_owned(),
            )
        })
        .collect();
    pairs.sort();
    assert_eq!(pairs, expected);
    assert!(
        reader_queries.load(Ordering::Relaxed) >= 2,
        "each shard must try the reader before falling back"
    );
    assert_eq!(coord.state().reader_routed_queries.load(Ordering::Relaxed), 0);
    assert_eq!(coord.state().reader_fallback_queries.load(Ordering::Relaxed), 2);

    coord.stop();
    stop.store(true, Ordering::Release);
    let _ = reader.join();
    srv0.stop();
    srv1.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rt2_p0_2_p0_6_p1_15_reader_target_shard_trace_header_and_policy_guards() {
    let dir = unique_temp_dir("coord_readers_p0");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 = spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    // Pick 3 traces on shard 0 and 5 traces on shard 1
    let mut s0_tid = TraceId::new_random();
    let mut s0_cnt = 0usize;
    let mut s1_cnt = 0usize;
    while s0_cnt < 3 || s1_cnt < 5 {
        let tid = TraceId::new_random();
        let owner = ring.route(&tid.to_hex()).unwrap().shard_id;
        if owner == 0 && s0_cnt < 3 {
            s0_tid = tid;
            db0.ingest_spans(vec![make_span(tid, SpanId::new_random(), "gpt-4o", s0_cnt as u64)])
                .unwrap();
            s0_cnt += 1;
        } else if owner == 1 && s1_cnt < 5 {
            db1.ingest_spans(vec![make_span(tid, SpanId::new_random(), "claude-4", s1_cnt as u64)])
                .unwrap();
            s1_cnt += 1;
        }
    }

    // Mock reader that serves shard 0 properly (`X-TrajectDB-Served-Shard: 0`),
    // returns 404 for shard 1 (when misroute_mode=false) or returns misrouted shard 0 data
    // with `X-TrajectDB-Served-Shard: 0` (when misroute_mode=true)!
    let misroute_mode = Arc::new(AtomicBool::new(false));
    let reader_hits = Arc::new(AtomicUsize::new(0));
    let misroute_c = misroute_mode.clone();
    let hits_c = reader_hits.clone();
    let srv0_addr = srv0.addr.clone();
    let mock_reader = MockHttpServer::spawn(move |_method, path, hdrs, body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        hits_c.fetch_add(1, Ordering::Relaxed);
        let target = hdrs
            .get("x-trajectdb-target-shard")
            .map(String::as_str)
            .unwrap_or("0");
        if target != "0" {
            if misroute_c.load(Ordering::Acquire) {
                // Misrouted: serves shard 0 with Served-Shard: 0 header!
                let (c, b) = http_req(&srv0_addr, "POST", "/api/v1/query", &[], body);
                return (c, vec![("X-TrajectDB-Served-Shard".into(), "0".into())], b);
            }
            return (
                404,
                vec![],
                r#"{"error":"target shard not mounted on this reader"}"#.into(),
            );
        }
        let (c, b) = http_req(&srv0_addr, "POST", "/api/v1/query", &[], body);
        (c, vec![("X-TrajectDB-Served-Shard".into(), "0".into())], b)
    });

    // 1. PreferReaders: 404 on shard 1 falls back cleanly to shard 1 writer -> total COUNT = 8!
    let cfg_prefer = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{}", mock_reader.addr)]);
    let coord_prefer = spawn_coordinator_with_config(ring.clone(), cfg_prefer).unwrap();

    let (code, body) = http_req(
        &coord_prefer.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(code, 200, "PreferReaders must fall back to shard 1 writer on reader 404: {body}");
    let v = json::parse(&body).unwrap();
    assert_eq!(json_first_row_i64(&v, "cnt"), Some(8));

    // Also test misrouted `X-TrajectDB-Served-Shard: 0` on target shard 1 -> rejected & falls back to shard 1 writer!
    misroute_mode.store(true, Ordering::Release);
    let (code_m, body_m) = http_req(
        &coord_prefer.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(code_m, 200, "PreferReaders must reject misrouted served-shard and fall back: {body_m}");
    assert_eq!(
        json_first_row_i64(&json::parse(&body_m).unwrap(), "cnt"),
        Some(8),
        "must NOT double-count shard 0 (6); must return exact 8!"
    );
    misroute_mode.store(false, Ordering::Release);

    // 2. [RT2-P0-6] X-TrajectDB-Trace-Id header MUST NOT collapse scatter-gather on arbitrary SELECT!
    let (code_hdr, body_hdr) = http_req(
        &coord_prefer.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Trace-Id", &s0_tid.to_hex()),
        ],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(code_hdr, 200, "query with X-TrajectDB-Trace-Id failed: {body_hdr}");
    let vh = json::parse(&body_hdr).unwrap();
    assert_eq!(
        json_first_row_i64(&vh, "cnt"),
        Some(8),
        "X-TrajectDB-Trace-Id header MUST NOT drop shard 1 rows (got {body_hdr})"
    );
    assert_eq!(
        vh.get("shards_queried").and_then(|x| x.as_i64()),
        Some(2),
        "arbitrary SELECT with X-TrajectDB-Trace-Id must still scatter-gather all 2 shards!"
    );

    // Meanwhile, SQL AST `WHERE trace_id = '...'` MUST still prune to 1 shard!
    let (code_ast, body_ast) = http_req(
        &coord_prefer.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        &format!(
            r#"{{"query":"SELECT COUNT(*) AS cnt FROM spans WHERE trace_id = '{}'"}}"#,
            s0_tid.to_hex()
        ),
    );
    assert_eq!(code_ast, 200, "{body_ast}");
    let va = json::parse(&body_ast).unwrap();
    assert_eq!(json_first_row_i64(&va, "cnt"), Some(1));
    assert_eq!(va.get("shards_queried").and_then(|x| x.as_i64()), Some(1));

    coord_prefer.stop();

    // 3. [RT2-P0-2 + RT2-P1-15] ReadersOnly: 404/misroute fails closed with 503, AND
    //    `X-TrajectDB-Read-Preference: primary` MUST NOT weaken operator-enforced ReadersOnly!
    let cfg_ro = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
        .with_reader_pool(vec![format!("http://{}", mock_reader.addr)]);
    let coord_ro = spawn_coordinator_with_config(ring.clone(), cfg_ro).unwrap();

    let (code_ro, body_ro) = http_req(
        &coord_ro.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(
        code_ro, 503,
        "ReadersOnly must fail closed with 503 when reader returns 404 on shard 1: {body_ro}"
    );

    let (code_ro_bypass, body_ro_bypass) = http_req(
        &coord_ro.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Read-Preference", "primary"),
        ],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(
        code_ro_bypass, 503,
        "client X-TrajectDB-Read-Preference: primary MUST NOT bypass operator ReadersOnly: {body_ro_bypass}"
    );
    coord_ro.stop();

    // 4. [RT2-P1-15] WritersOnly + `X-TrajectDB-Read-Preference: readers` MUST NOT cause 503 DoS!
    let cfg_wo = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::WritersOnly);
    let coord_wo = spawn_coordinator_with_config(ring.clone(), cfg_wo).unwrap();
    let (code_wo, body_wo) = http_req(
        &coord_wo.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Read-Preference", "readers"),
        ],
        r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#,
    );
    assert_eq!(
        code_wo, 200,
        "WritersOnly + X-TrajectDB-Read-Preference: readers must stay 200 on writers: {body_wo}"
    );
    assert_eq!(json_first_row_i64(&json::parse(&body_wo).unwrap(), "cnt"), Some(8));
    coord_wo.stop();

    mock_reader.stop();
    srv0.stop();
    srv1.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P0-7] + [RT2-P1-13] Multi-Raft Peer Auth, TimeoutNow Guards, Catch-Up & stop() Drain ───

#[test]
fn rt2_p0_7_p1_13_multiraft_auth_timeout_now_and_graceful_drain() {
    let dir = unique_temp_dir("multiraft_rt2");
    let token = "rt2_super_secret_raft_peer_token_99";

    let mut nodes = Vec::new();
    for nid in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")))
            .with_peer_auth_token(token);
        cfg.heartbeat_ms = 40;
        cfg.election_timeout_ms = 600;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn multiraft node"));
    }

    let mut dbs = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let mut db_cfg = DbConfig::new(dir.join(format!("db_{nid}")));
        db_cfg.node_id = format!("mr-node-{nid}");
        db_cfg.auto_sketch_embeddings = false;
        db_cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
        dbs.push(Arc::clone(&db));
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|p| p.node_id() != nid)
            .map(|p| (p.node_id(), p.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let find_leader = |ns: &[Arc<MultiRaftClusterNode>]| -> Option<(usize, u64, u64)> {
        let mut best: Option<(usize, u64, u64)> = None;
        for (i, n) in ns.iter().enumerate() {
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && st.commit_index >= 1
                && best.is_none_or(|(_, _, prev_t)| st.current_term > prev_t)
            {
                best = Some((i, n.node_id(), st.current_term));
            }
        }
        best
    };
    wait_until(Duration::from_secs(6), "initial leader elected", || {
        find_leader(&nodes).is_some()
    });
    let (leader_idx, leader_id, leader_term) = find_leader(&nodes).unwrap();
    let follower_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let other_follower_id = nodes[(0..3)
        .find(|&i| i != leader_idx && i != follower_idx)
        .unwrap()]
    .node_id();
    let follower = &nodes[follower_idx];

    // 1. Unauthenticated / wrong-token Raft RPC MUST return HTTP 401!
    let (unauth_code, _) = http_req(
        follower.addr(),
        "POST",
        "/raft/group/0/timeout_now",
        &[("Content-Type", "application/json")],
        &format!(r#"{{"term":{leader_term},"from_leader_id":{leader_id}}}"#),
    );
    assert_eq!(unauth_code, 401, "missing peer token must be rejected with 401");

    let (wrong_tok_code, _) = http_req(
        follower.addr(),
        "POST",
        "/raft/group/0/timeout_now",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Raft-Peer-Token", "wrong_token"),
        ],
        &format!(r#"{{"term":{leader_term},"from_leader_id":{leader_id}}}"#),
    );
    assert_eq!(wrong_tok_code, 401, "wrong peer token must be rejected with 401");

    // 2. Authenticated forged TimeoutNow triggers MUST be rejected (`accepted: false`)!
    let follower_group = follower.shard_group(0).unwrap();
    // Wait briefly so follower has recorded current leader_id & term
    wait_until(Duration::from_secs(3), "follower knows leader", || {
        follower
            .shard_status(0)
            .is_ok_and(|st| st.leader_id == Some(leader_id) && st.current_term == leader_term)
    });

    // 2a. from_leader_id = 0
    assert!(!follower_group.handle_timeout_now(leader_term, 0).unwrap().0);
    // 2b. unknown peer id = 999
    assert!(!follower_group.handle_timeout_now(leader_term, 999).unwrap().0);
    // 2c. non-leader known peer
    assert!(
        !follower_group
            .handle_timeout_now(leader_term, other_follower_id)
            .unwrap()
            .0
    );
    // 2d. stale term AND future term (!= current_term)
    assert!(
        !follower_group
            .handle_timeout_now(leader_term.saturating_sub(1), leader_id)
            .unwrap()
            .0
    );
    assert!(
        !follower_group
            .handle_timeout_now(leader_term + 5, leader_id)
            .unwrap()
            .0
    );

    // Confirm term did NOT advance from any forged trigger!
    assert_eq!(follower.shard_status(0).unwrap().current_term, leader_term);

    // 3. Propose spans & verify deadline=0 transfers 0 immediately without stepping down
    for i in 0..4u64 {
        nodes[leader_idx]
            .propose_span_batch_quorum(
                0,
                vec![make_span(TraceId::new_random(), SpanId::new_random(), "gpt-4o", i)],
                Duration::from_secs(5),
            )
            .expect("propose span");
    }
    let zero_tr = nodes[leader_idx].transfer_all_leaderships_gracefully(Duration::from_millis(0));
    assert_eq!(zero_tr, 0, "0ms deadline must NOT transfer leadership");
    assert_eq!(
        nodes[leader_idx].shard_status(0).unwrap().role,
        RaftRole::Leader,
        "expired deadline must not step down unnecessarily"
    );

    // 4. Legitimate graceful leadership transfer succeeds with peer_auth_token + catch-up!
    let tr = nodes[leader_idx].transfer_all_leaderships_gracefully(Duration::from_millis(3000));
    assert_eq!(tr, 1, "legitimate graceful transfer with peer token must succeed");
    wait_until(Duration::from_secs(4), "new distinct leader elected", || {
        let leaders = nodes
            .iter()
            .filter(|n| n.shard_status(0).is_ok_and(|st| st.role == RaftRole::Leader))
            .count();
        leaders == 1
            && find_leader(&nodes)
                .is_some_and(|(_, nid, term)| nid != leader_id && term > leader_term)
    });

    // 5. Cooldown test: a follower that just accepted TimeoutNow must reject a second one within 500ms!
    let (new_l_idx, new_l_id, new_term) = find_leader(&nodes).unwrap();
    let f2_idx = (0..3).find(|&i| i != new_l_idx).unwrap();
    let f2_grp = nodes[f2_idx].shard_group(0).unwrap();
    wait_until(Duration::from_secs(4), "f2 knows new leader", || {
        nodes[f2_idx]
            .shard_status(0)
            .is_ok_and(|st| st.leader_id == Some(new_l_id) && st.current_term == new_term)
    });
    let (acc1, t1, _) = f2_grp.handle_timeout_now(new_term, new_l_id).unwrap();
    assert!(acc1, "first legitimate TimeoutNow should be accepted");
    // Immediately attempting another TimeoutNow within <500ms must be rate-limited!
    let (acc2, _, _) = f2_grp.handle_timeout_now(t1, new_l_id).unwrap();
    assert!(!acc2, "rapid second TimeoutNow within 500ms cooldown MUST be rejected");

    // 6. Propose one more span and verify `stop()` drains `apply_committed()` cleanly!
    // Step 5 invoked `f2_grp.handle_timeout_now(new_term, new_l_id)`, which started an election
    // for term `t1 > new_term`. Wait until all nodes observe term >= `t1` and converge on a
    // single leader at term >= `t1` so the superseded `new_term` leader cannot race our proposal.
    wait_until(
        Duration::from_secs(6),
        "stable converged leader at term >= t1 after cooldown test",
        || {
            let mut leaders = 0usize;
            let mut all_at_t1 = true;
            for n in &nodes {
                let Ok(st) = n.shard_status(0) else {
                    return false;
                };
                if st.current_term < t1 {
                    all_at_t1 = false;
                }
                if st.role == RaftRole::Leader {
                    leaders += 1;
                }
            }
            all_at_t1
                && leaders == 1
                && find_leader(&nodes).is_some_and(|(_, _, term)| term >= t1)
        },
    );
    let (final_l_idx, _, _) = find_leader(&nodes).unwrap();
    nodes[final_l_idx]
        .propose_span_batch_quorum(
            0,
            vec![make_span(TraceId::new_random(), SpanId::new_random(), "gpt-4o", 99)],
            Duration::from_secs(5),
        )
        .expect("propose final span");
    let leader_db = Arc::clone(&dbs[final_l_idx]);
    nodes[final_l_idx].stop();
    assert!(
        leader_db.stats().unwrap().total_spans >= 5,
        "stop() must drain apply_committed() so all 5 committed spans are applied!"
    );

    for (i, n) in nodes.into_iter().enumerate() {
        if i != final_l_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P0-8] OIDC Bearer JWT Forwarding & `exp` Enforcement on CoordinatorClickHouseHandler ─

#[test]
fn rt2_p0_8_coordinator_clickhouse_handler_bearer_token_and_exp() {
    let seen_headers: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen_headers.clone();
    let mock_shard = MockHttpServer::spawn(move |_method, path, hdrs, _body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        seen_c.lock().unwrap().push(hdrs.clone());
        (
            200,
            vec![],
            r#"{"columns":["ok"],"rows":[{"ok":1}],"row_count":1}"#.into(),
        )
    });

    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec![format!("http://{}", mock_shard.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let (handler, cancel_flag) = coord.clickhouse_tcp_handler_with_cancel();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let alice = AuthenticatedPrincipal {
        actor: "oidc:alice".into(),
        resolved_role: Some("analyst".into()),
        is_admin: false,
        is_superuser: false,
        can_write: false,
        tenant_scopes: vec![],
        unscoped_single_tenant: false,
        auth_method: "oidc_jwt",
        forwarding_credential: Some(handler.verified_bearer_credential(
            "eyJhbGciOiJSUzI1NiJ9.valid.sig",
            now_secs + 3600,
        )),
    };
    let qr = handler
        .execute_query_cancellable("SELECT 1 AS ok", &alice, &cancel_flag)
        .expect("valid bearer token must execute query");
    assert_eq!(qr.rows.len(), 1);
    {
        let log = seen_headers.lock().unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(
            log[0].get("authorization").map(String::as_str),
            Some("Bearer eyJhbGciOiJSUzI1NiJ9.valid.sig"),
            "must forward Authorization: Bearer <jwt>"
        );
        assert!(
            !log[0].contains_key("x-api-key"),
            "must NOT send OIDC bearer JWT via X-Api-Key"
        );
    }

    // Expired bearer JWT MUST be rejected locally with PermissionDenied (401) without contacting shard!
    let bob = AuthenticatedPrincipal {
        actor: "oidc:bob".into(),
        resolved_role: Some("analyst".into()),
        is_admin: false,
        is_superuser: false,
        can_write: false,
        tenant_scopes: vec![],
        unscoped_single_tenant: false,
        auth_method: "oidc_jwt",
        forwarding_credential: Some(handler.verified_bearer_credential(
            "eyJhbGciOiJSUzI1NiJ9.expired.sig",
            now_secs.saturating_sub(10),
        )),
    };
    let err = handler
        .execute_query_cancellable("SELECT 1 AS ok", &bob, &cancel_flag)
        .expect_err("expired bearer JWT must be rejected");
    assert!(
        matches!(err, DbError::PermissionDenied(_)),
        "expected PermissionDenied for expired bearer token, got: {err:?}"
    );
    assert_eq!(
        seen_headers.lock().unwrap().len(),
        1,
        "expired bearer token must fail closed without hitting shard"
    );

    coord.stop();
    mock_shard.stop();
}

// ── [RT2-P0-9] TLS/mTLS Headless DNS Reader SNI Preservation for IP Endpoints ────────────────────

#[test]
fn rt2_p0_9_tls_sni_preserved_for_ip_reader_endpoints() {
    // 1. Build a PKI where the reader server cert ONLY has DNS SAN
    //    `trajectdb-readers.prod.svc.cluster.local` (NO 127.0.0.1 IP SAN!).
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "RT2 Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let svc_dns = "trajectdb-readers.prod.svc.cluster.local";
    let mut r_params = CertificateParams::new(vec![svc_dns.to_string()]).unwrap();
    r_params.distinguished_name.push(DnType::CommonName, svc_dns);
    let r_key = KeyPair::generate().unwrap();
    let r_cert = r_params.signed_by(&r_key, &ca_cert, &ca_key).unwrap();

    // Shard cert with 127.0.0.1 SAN (for fallback/health)
    let mut s_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    s_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let s_key = KeyPair::generate().unwrap();
    let s_cert = s_params.signed_by(&s_key, &ca_cert, &ca_key).unwrap();

    let mut c_params = CertificateParams::new(vec!["coord-client".to_string()]).unwrap();
    c_params.distinguished_name.push(DnType::CommonName, "coord-client");
    let c_key = KeyPair::generate().unwrap();
    let c_cert = c_params.signed_by(&c_key, &ca_cert, &ca_key).unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let reader_tls = TlsServerConfig::from_pem_bytes(
        r_cert.pem().as_bytes(),
        r_key.serialize_pem().as_bytes(),
        Some(&ca_pem),
    )
    .unwrap();
    let shard_tls = TlsServerConfig::from_pem_bytes(
        s_cert.pem().as_bytes(),
        s_key.serialize_pem().as_bytes(),
        Some(&ca_pem),
    )
    .unwrap();
    let mtls_client = TlsClientConfig::from_mtls_pem_bytes(
        &ca_pem,
        c_cert.pem().as_bytes(),
        c_key.serialize_pem().as_bytes(),
    )
    .unwrap();

    // Spawn a real mTLS HTTPS reader on 127.0.0.1:<port> using the DNS-SAN-only cert!
    let r_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let r_addr = r_listener.local_addr().unwrap().to_string();
    r_listener.set_nonblocking(true).unwrap();
    let r_stop = Arc::new(AtomicBool::new(false));
    let r_stop_c = r_stop.clone();
    let r_join = thread::spawn(move || {
        while !r_stop_c.load(Ordering::Acquire) {
            match r_listener.accept() {
                Ok((tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let tls_s = reader_tls.clone();
                    thread::spawn(move || {
                        let Ok(mut stream) =
                            tls_s.accept_with_deadline(tcp, Instant::now() + Duration::from_secs(5))
                        else {
                            return;
                        };
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let body = if req_str.starts_with("GET /readyz") {
                            r#"{"ready":true}"#
                        } else {
                            r#"{"columns":["ok"],"rows":[{"ok":77}],"row_count":1}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let dir = unique_temp_dir("tls_sni_reader");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let mut scfg = HttpServerConfig::new("127.0.0.1:0");
    scfg.tls = Some(shard_tls);
    let srv0 = spawn_server_with_config(db0, scfg).unwrap();

    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec![format!("https://{}", srv0.addr)]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly);
    ccfg.mtls_client = Some(mtls_client);
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();

    let reader_ip_url = format!("https://{r_addr}");

    // Without SNI override: dialing `https://127.0.0.1:<port>` MUST fail TLS SAN verification (503)!
    coord.set_reader_pool(vec![reader_ip_url.clone()]);
    let (fail_code, _) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT 1 AS ok"}"#,
    );
    assert_eq!(
        fail_code, 503,
        "without DNS SNI override, IP endpoint against DNS-only SAN cert must fail SAN verification"
    );

    // With preserved headless Service DNS SNI: mTLS SAN verification against `svc_dns` SUCCEEDS (200)!
    coord.set_reader_pool_with_sni(vec![ReaderEndpoint {
        url: reader_ip_url.clone(),
        tls_server_name: Some(svc_dns.to_string()),
    }]);
    assert_eq!(
        coord.tls_server_name_for_endpoint(&reader_ip_url).as_deref(),
        Some(svc_dns)
    );
    // Reset any circuit-breaker ejection from the negative test above via fresh pool update + wait?
    // Wait: let's spawn a fresh coordinator with SNI preserved right away so circuit breaker is clean!
    coord.stop();

    let mut ring2 = ConsistentHashRing::new(8);
    ring2.add_shard(0, vec![format!("https://{}", srv0.addr)]);
    let mut ccfg2 = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly);
    ccfg2.mtls_client = Some(
        TlsClientConfig::from_mtls_pem_bytes(
            &ca_pem,
            c_cert.pem().as_bytes(),
            c_key.serialize_pem().as_bytes(),
        )
        .unwrap(),
    );
    let coord2 = spawn_coordinator_with_config(ring2, ccfg2).unwrap();
    coord2.set_reader_pool_with_sni(vec![ReaderEndpoint {
        url: reader_ip_url,
        tls_server_name: Some(svc_dns.to_string()),
    }]);
    let (ok_code, ok_body) = http_req(
        &coord2.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT 1 AS ok"}"#,
    );
    assert_eq!(
        ok_code, 200,
        "with preserved headless DNS SNI, IP reader mTLS connection must pass SAN check: {ok_body}"
    );
    assert_eq!(json_first_row_i64(&json::parse(&ok_body).unwrap(), "ok"), Some(77));

    coord2.stop();
    r_stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(&r_addr);
    let _ = r_join.join();
    srv0.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P1-11] Broadcast Dim Single-Shard Shuffle JOIN, Non-Constant DML & Multi-Raft RBAC ────

#[test]
fn rt2_p1_11_broadcast_dim_shuffle_join_dml_and_multiraft_rbac() {
    let dir = unique_temp_dir("bcast_dim_rt2");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir.join("s1"))).unwrap();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let srv1 = spawn_server_with_config(db1.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_broadcast_dimension_tables(["dim_models", "dim_sql"]);
    let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();

    // Create broadcast dimension table on both shards via Coordinator DDL broadcast
    let (dc, db_body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"CREATE TABLE dim_models (model String, tier String)"}"#,
    );
    assert_eq!(dc, 200, "create dim_models failed: {db_body}");

    // Broadcast constant INSERT
    let (ic, ib) = http_req(
        &coord.addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        "INSERT INTO dim_models FORMAT JSONEachRow\n{\"model\":\"gpt-4o\",\"tier\":\"flagship\"}\n{\"model\":\"claude-4\",\"tier\":\"reasoning\"}\n",
    );
    assert_eq!(ic, 200, "broadcast insert failed: {ib}");

    // Ingest 2 spans on shard 0 and 2 spans on shard 1
    let mut s0 = 0usize;
    let mut s1 = 0usize;
    while s0 < 2 || s1 < 2 {
        let tid = TraceId::new_random();
        let owner = ring.route(&tid.to_hex()).unwrap().shard_id;
        if owner == 0 && s0 < 2 {
            db0.ingest_spans(vec![make_span(tid, SpanId::new_random(), "gpt-4o", s0 as u64)])
                .unwrap();
            s0 += 1;
        } else if owner == 1 && s1 < 2 {
            db1.ingest_spans(vec![make_span(tid, SpanId::new_random(), "claude-4", s1 as u64)])
                .unwrap();
            s1 += 1;
        }
    }

    // 1. Cross-shard shuffle JOIN MUST NOT multiply rows by 2x! Expect EXACT 4 rows!
    let (jc, jb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT s.trace_id, d.tier FROM spans s JOIN dim_models d ON s.model = d.model"}"#,
    );
    assert_eq!(jc, 200, "cross-shard shuffle join failed: {jb}");
    let jv = json::parse(&jb).unwrap();
    let jrows = jv.get("rows").and_then(|x| x.as_array()).expect("rows array");
    assert_eq!(
        jrows.len(),
        4,
        "broadcast dimension table JOIN must return exact 4 rows (NOT 8 = 2x!): {jb}"
    );

    // 2. Non-constant SQL INSERT into broadcast dimension table MUST fan out to BOTH shards!
    let (nic, nib) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"INSERT INTO dim_models (model, tier) VALUES ('gemini-2.5', LOWER('PRO'))"}"#,
    );
    assert_eq!(nic, 200, "non-constant broadcast INSERT failed: {nib}");
    for (lbl, addr) in [("shard0", &srv0.addr), ("shard1", &srv1.addr)] {
        let (qc, qb) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            r#"{"query":"SELECT COUNT(*) AS c FROM dim_models WHERE model = 'gemini-2.5' AND tier = 'pro'"}"#,
        );
        assert_eq!(qc, 200, "{lbl}: {qb}");
        assert_eq!(
            json_first_row_i64(&json::parse(&qb).unwrap(), "c"),
            Some(1),
            "{lbl} missing non-constant broadcast INSERT row: {qb}"
        );
    }

    // 3. SQL UPDATE & DELETE on broadcast dimension table MUST fan out to BOTH shards!
    let (uc, ub) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"UPDATE dim_models SET tier = 'ultra' WHERE model = 'gemini-2.5'"}"#,
    );
    assert_eq!(uc, 200, "broadcast UPDATE failed: {ub}");
    for (lbl, addr) in [("shard0", &srv0.addr), ("shard1", &srv1.addr)] {
        let (_, qb) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            r#"{"query":"SELECT COUNT(*) AS c FROM dim_models WHERE model = 'gemini-2.5' AND tier = 'ultra'"}"#,
        );
        assert_eq!(json_first_row_i64(&json::parse(&qb).unwrap(), "c"), Some(1), "{lbl}: {qb}");
    }

    let (delc, delb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"ALTER TABLE dim_models DELETE WHERE model = 'gemini-2.5'"}"#,
    );
    assert_eq!(delc, 200, "broadcast ALTER TABLE DELETE failed: {delb}");
    for (lbl, addr) in [("shard0", &srv0.addr), ("shard1", &srv1.addr)] {
        let (_, qb) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            r#"{"query":"SELECT COUNT(*) AS c FROM dim_models WHERE model = 'gemini-2.5'"}"#,
        );
        assert_eq!(json_first_row_i64(&json::parse(&qb).unwrap(), "c"), Some(0), "{lbl}: {qb}");
    }

    // 3b. SQL `DELETE FROM` on a SQL user-table broadcast dimension (`dim_sql`) MUST fan out to BOTH shards!
    let (sc, sb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"CREATE TABLE dim_sql (id TEXT, tier TEXT)"}"#,
    );
    assert_eq!(sc, 200, "create dim_sql failed: {sb}");
    let (sic, sib) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"INSERT INTO dim_sql (id, tier) VALUES ('k1', LOWER('PRO'))"}"#,
    );
    assert_eq!(sic, 200, "non-constant INSERT into dim_sql failed: {sib}");
    let (sdc, sdb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"DELETE FROM dim_sql WHERE id = 'k1'"}"#,
    );
    assert_eq!(sdc, 200, "broadcast DELETE FROM dim_sql failed: {sdb}");
    for (lbl, addr) in [("shard0", &srv0.addr), ("shard1", &srv1.addr)] {
        let (_, qb) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            r#"{"query":"SELECT COUNT(*) AS c FROM dim_sql WHERE id = 'k1'"}"#,
        );
        assert_eq!(json_first_row_i64(&json::parse(&qb).unwrap(), "c"), Some(0), "{lbl}: {qb}");
    }

    // 4. Partial failure reporting when shard 1 is stopped during broadcast DML!
    srv1.stop();
    let (pfc, pfb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"INSERT INTO dim_models (model, tier) VALUES ('partial_m', LOWER('GOLD'))"}"#,
    );
    assert_ne!(pfc, 200, "partial failure on broadcast DML must NOT return 200: {pfb}");
    let pfv = json::parse(&pfb).unwrap();
    assert!(
        pfv.get("failed_shards")
            .and_then(|x| x.as_array())
            .is_some_and(|a| !a.is_empty()),
        "must report failed_shards explicitly: {pfb}"
    );
    coord.stop();
    srv0.stop();

    // 5. Multi-Raft RBAC guard: when Multi-Raft is active and caller has a non-admin key absent
    //    from static `api_key_policies` (so `resolve_caller_policy` returns `Ok(None)`), Coordinator
    //    MUST NOT bypass shard HTTP RBAC via `propose_custom_rows_quorum(..., role=None)`!
    let mr_dir = unique_temp_dir("mr_rbac_guard");
    let mr_node = MultiRaftClusterNode::spawn(MultiRaftNodeConfig::new(
        1,
        "127.0.0.1:0",
        mr_dir.join("mr1"),
    ))
    .unwrap();
    let mr_db = Arc::new(TrajectDb::open(DbConfig::new(mr_dir.join("db1"))).unwrap());
    mr_db
        .custom_tables()
        .create_table(
            CustomTableSchema::new(
                "secret_dim",
                vec![CustomColDef::new("id", CustomColType::String)],
                CustomTableEngine::ReplacingMergeTree {
                    version_col: None,
                    is_deleted_col: None,
                },
                vec!["id".into()],
            ),
            false,
        )
        .unwrap();
    mr_node
        .add_shard(0, HashMap::new(), Arc::clone(&mr_db), None)
        .unwrap();
    wait_until(Duration::from_secs(3), "single-node raft leader", || {
        mr_node
            .shard_status(0)
            .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
    });

    // Mock HTTP shard that enforces RBAC and rejects read-only key with 403!
    let rbac_shard = MockHttpServer::spawn(move |_method, path, hdrs, _body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        if hdrs.get("x-api-key").map(String::as_str) == Some("readonly_legacy_key") {
            return (403, vec![], r#"{"error":"forbidden: shard RBAC denied write"}"#.into());
        }
        (200, vec![], "OK 1\n".into())
    });

    let mut mr_ring = ConsistentHashRing::new(8);
    mr_ring.add_shard(0, vec![format!("http://{}", rbac_shard.addr)]);
    let router = Arc::new(ShardLeaderRouter::with_replicas(
        HashMap::from([(
            0u32,
            vec![ShardReplicaEndpoint::new(
                1,
                0,
                format!("http://{}", rbac_shard.addr),
                mr_node.addr().to_string(),
            )],
        )]),
        None,
        "",
    ));
    // Coordinator has legacy `api_key_hashes` with `readonly_legacy_key` (NOT admin, NOT in `api_key_policies`)
    let mut mr_ccfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_api_keys(&["readonly_legacy_key".to_string()])
        .with_admin_api_keys(&["admin_key".to_string()]);
    mr_ccfg.multi_raft_router = Some(router);
    let mr_coord = spawn_coordinator_with_config(mr_ring, mr_ccfg).unwrap();

    let (rb_code, rb_body) = http_req(
        &mr_coord.addr,
        "POST",
        "/",
        &[
            ("Content-Type", "text/plain"),
            ("X-Api-Key", "readonly_legacy_key"),
        ],
        "INSERT INTO secret_dim FORMAT JSONEachRow\n{\"id\":\"bypass_attempt\"}\n",
    );
    assert_eq!(
        rb_code, 403,
        "non-admin caller absent from api_key_policies MUST NOT bypass shard RBAC via Multi-Raft: {rb_body}"
    );
    assert_eq!(
        mr_db.custom_tables().scan_rows_arc("secret_dim", true).unwrap().len(),
        0,
        "bypassed row must NEVER be committed to Multi-Raft!"
    );

    mr_coord.stop();
    rbac_shard.stop();
    mr_node.stop();
    let _ = fs::remove_dir_all(&mr_dir);
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P1-12] Multi-Shard GET /api/v1/admin/{migrations,doctor} Fail-Closed ──────────────────

#[test]
fn rt2_p1_12_admin_migrations_and_doctor_fail_closed() {
    let dir = unique_temp_dir("admin_doctor_fc");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("s0"))).unwrap();
    let srv0 = spawn_server_with_config(db0.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // Programmable shard 1 mock for testing: 200 ok, 500 error, invalid JSON, 403 auth, integrity_failed!
    let s1_mode = Arc::new(Mutex::new("ok".to_string()));
    let s1_mode_c = s1_mode.clone();
    let mock_s1 = MockHttpServer::spawn(move |_method, path, _hdrs, _body| {
        if path == "/readyz" {
            return (200, vec![], r#"{"ready":true}"#.into());
        }
        let mode = s1_mode_c.lock().unwrap().clone();
        match mode.as_str() {
            "ok" => (
                200,
                vec![],
                r#"{"version":"1.12.0","integrity_check":{"all_passed":true},"applied":[]}"#.into(),
            ),
            "500" => (500, vec![], r#"{"error":"internal shard failure"}"#.into()),
            "invalid_json" => (200, vec![], "{not valid json".into()),
            "403" => (403, vec![], r#"{"error":"forbidden on shard 1"}"#.into()),
            "integrity_failed" => (
                200,
                vec![],
                r#"{"version":"1.12.0","integrity_check":{"all_passed":false}}"#.into(),
            ),
            _ => (503, vec![], r#"{"error":"unavailable"}"#.into()),
        }
    });

    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", mock_s1.addr)]);

    let cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(vec![
        CoordinatorApiKeyPolicy::new("admin", "admin_secret", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("analyst", "reader_secret", false, false, BTreeMap::new()),
    ]);
    let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();

    // 1. Non-admin API key MUST be rejected with 403 on GET /api/v1/admin/{doctor,migrations}!
    for ep in ["/api/v1/admin/doctor", "/api/v1/admin/migrations"] {
        let (c_unauth, _) = http_req(&coord.addr, "GET", ep, &[], "");
        assert_eq!(c_unauth, 401, "{ep} without key must return 401");
        let (c_nonadmin, _) =
            http_req(&coord.addr, "GET", ep, &[("X-Api-Key", "reader_secret")], "");
        assert_eq!(c_nonadmin, 403, "{ep} with non-admin key must return 403");
    }

    let admin_hdr = [("X-Api-Key", "admin_secret")];

    // 2. Shard 1 HTTP 500 -> Coordinator returns 502 (NOT 200!)
    *s1_mode.lock().unwrap() = "500".into();
    let (c500, b500) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &admin_hdr, "");
    assert_eq!(c500, 502, "shard 1 error must fail closed with 502: {b500}");

    // 3. Shard 1 invalid JSON -> Coordinator returns 502 (NOT 200!)
    *s1_mode.lock().unwrap() = "invalid_json".into();
    let (cinv, binv) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &admin_hdr, "");
    assert_eq!(cinv, 502, "shard 1 invalid JSON must fail closed with 502: {binv}");

    // 4. Shard 1 HTTP 403 -> Coordinator propagates 403 directly!
    *s1_mode.lock().unwrap() = "403".into();
    let (c403, b403) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &admin_hdr, "");
    assert_eq!(c403, 403, "shard 1 403 must propagate directly: {b403}");

    // 5. Shard 1 integrity_check.all_passed == false -> Coordinator returns 500!
    *s1_mode.lock().unwrap() = "integrity_failed".into();
    let (cint, bint) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &admin_hdr, "");
    assert_eq!(cint, 500, "integrity failure on shard 1 must return 500: {bint}");
    assert_eq!(
        json::parse(&bint)
            .unwrap()
            .get("integrity_failed")
            .and_then(|x| x.as_bool()),
        Some(true)
    );

    // 6. Drift with `?strict=true` -> Coordinator returns 409!
    *s1_mode.lock().unwrap() = "ok".into();
    db0.migrations()
        .record_applied(MigrationRecord {
            version: "0001_only_s0".into(),
            name: "only_s0".into(),
            checksum: "abcd1234".into(),
            applied_at_ns: 100,
            execution_ms: 1,
            statements_count: 1,
            status: "applied".into(),
        })
        .unwrap();
    let (c_strict, b_strict) = http_req(
        &coord.addr,
        "GET",
        "/api/v1/admin/migrations?strict=true",
        &admin_hdr,
        "",
    );
    assert_eq!(
        c_strict, 409,
        "drift_detected with ?strict=true must return 409: {b_strict}"
    );

    // 7. Shard 1 unreachable -> Coordinator returns 502!
    mock_s1.stop();
    let (cdown, bdown) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &admin_hdr, "");
    assert_eq!(cdown, 502, "unreachable shard 1 must return 502: {bdown}");

    coord.stop();
    srv0.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── [RT2-P1-15] Reader DNS SSRF Filter & Sustained Empty DNS Clearing ──────────────────────────

#[test]
fn rt2_p1_15_dns_ssrf_filter_and_empty_dns_clear() {
    // Reject link-local IMDS (IPv4 & IPv6 & IPv4-mapped IPv6), multicast, unspecified, broadcast
    for ip in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("ff02::1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        IpAddr::V6("::ffff:0.0.0.0".parse().unwrap()),
    ] {
        assert!(
            !is_allowed_reader_dns_ip("trajectdb-readers.prod.svc.cluster.local", ip),
            "SSRF IP {ip} must be rejected"
        );
    }

    // Loopback rejected for non-loopback hostnames, allowed ONLY for localhost / 127.0.0.1 / ::1
    assert!(!is_allowed_reader_dns_ip(
        "trajectdb-readers.prod.svc.cluster.local",
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    ));
    assert!(!is_allowed_reader_dns_ip(
        "trajectdb-readers.prod.svc.cluster.local",
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    ));
    assert!(!is_allowed_reader_dns_ip(
        "trajectdb-readers.prod.svc.cluster.local",
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())
    ));
    assert!(is_allowed_reader_dns_ip("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_allowed_reader_dns_ip("localhost.", IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_allowed_reader_dns_ip("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_allowed_reader_dns_ip("::1", IpAddr::V6(Ipv6Addr::LOCALHOST)));

    // Normal pod IPs allowed
    assert!(is_allowed_reader_dns_ip(
        "trajectdb-readers.prod.svc.cluster.local",
        IpAddr::V4(Ipv4Addr::new(10, 244, 1, 15))
    ));
    assert!(is_allowed_reader_dns_ip(
        "trajectdb-readers.prod.svc.cluster.local",
        IpAddr::V6("fd00::10".parse().unwrap())
    ));

    // Sustained empty DNS responses clear stale `reader_pool` after 2 consecutive misses!
    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_reader_pool(vec!["http://10.0.0.10:4318".into()])
        .with_readers_headless_dns("nonexistent.invalid.trajectdb.test:4318");
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
    // Initial refresh during spawn = 1 empty miss -> stale pool still retained for transient resilience
    assert_eq!(coord.reader_pool().len(), 1);
    // Second consecutive empty DNS refresh MUST clear stale reader_pool!
    let n = coord.state().refresh_readers_from_dns();
    assert_eq!(n, 0);
    assert!(
        coord.reader_pool().is_empty(),
        "sustained empty DNS responses (2 consecutive) must clear stale reader_pool!"
    );
    coord.stop();
}

/// After a leader change on an idle Multi-Raft shard, the new leader commits a term no-op that
/// advances the shard's commit index without changing data. The writers' timed object-store
/// publisher wakes once to publish the new Raft checkpoint index (then goes idle again), so
/// bounded-staleness readers stay current for `readers_only` and `prefer_readers` without manual
/// flushes or new writes — while a reader that is actually behind a committed data entry is still
/// discarded under the staleness bound.
#[test]
fn idle_multi_raft_leader_change_publishes_noop_checkpoint_for_bounded_readers() {
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::server::http::{spawn_reader_with_config, ReaderGroup};

    let dir = unique_temp_dir("idle_leader_change_reader_sync");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    // 1. Spawn a real 3-node Multi-Raft group for shard 0, each backed by object-store-primary
    //    with its own prefix and timed publisher.
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut ncfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(ncfg).expect("spawn multi-raft node"));
    }

    let mut writer_dbs = Vec::new();
    let mut writer_http = Vec::new();
    let mut writer_endpoints = Vec::new();
    let mut publisher_shutdowns = Vec::new();
    let mut publisher_handles = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let node_id = node.node_id();
        let prefix = format!("idle-leader/pod-{idx}");
        let mut db_cfg = DbConfig::new(dir.join(format!("writer_db_{node_id}")));
        db_cfg.cold_store = Some(Arc::clone(&store));
        db_cfg.object_store_primary = true;
        db_cfg.object_store_prefix = prefix.clone();
        let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
        db.set_multi_raft_replica_guard(true);

        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|p| p.node_id() != node_id)
            .map(|p| (p.node_id(), p.addr().to_string()))
            .collect();
        node.add_shard(0, peers, Arc::clone(&db), None)
            .expect("add shard 0");

        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 2;
        let srv = spawn_server_with_config((*db).clone(), hcfg).unwrap();
        writer_endpoints.push(ShardReplicaEndpoint::new(
            node_id,
            0,
            format!("http://{}", srv.addr),
            node.addr().to_string(),
        ));
        writer_http.push(srv);

        let pub_stop = Arc::new(AtomicBool::new(false));
        let pub_handle =
            db.spawn_object_store_publisher(Duration::from_millis(80), Arc::clone(&pub_stop));
        publisher_shutdowns.push(pub_stop);
        publisher_handles.push(pub_handle);
        writer_dbs.push(db);
    }

    let find_leader = |nodes: &[Arc<MultiRaftClusterNode>]| -> (usize, u64, u64) {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let mut best: Option<(usize, u64, u64)> = None;
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && best.is_none_or(|(_, t, _)| st.current_term > t)
                {
                    best = Some((i, st.current_term, st.commit_index));
                }
            }
            if let Some(found) = best {
                return found;
            }
            assert!(Instant::now() < deadline, "timed out waiting for shard 0 leader");
            thread::sleep(Duration::from_millis(25));
        }
    };

    let (leader_idx, term1, _) = find_leader(&nodes);

    // 2. Propose a real span batch through the Raft leader and wait for all 3 replicas to apply
    //    and publish via their timed publishers.
    let spans: Vec<Span> = (0..12u64)
        .map(|i| make_span(TraceId::new_random(), SpanId::new_random(), "gpt-4o", i))
        .collect();
    let leader_grp = nodes[leader_idx].shard_group(0).expect("leader group");
    let (commit1, commit1_term, _) = leader_grp
        .propose_cmd_local(MultiRaftCmd::from_spans(1, &spans), None)
        .expect("propose span batch")
        .expect("leader accepted span batch");
    leader_grp
        .wait_for_commit(commit1, commit1_term, spans.len(), Duration::from_secs(8))
        .expect("commit span batch");
    wait_until(Duration::from_secs(8), "all replicas apply commit1", || {
        nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= commit1))
    });
    wait_until(Duration::from_secs(8), "all prefixes publish commit1", || {
        (0..3).all(|idx| {
            ManifestCatalog::new(Arc::clone(&store), format!("idle-leader/pod-{idx}"))
                .load_latest()
                .ok()
                .flatten()
                .and_then(|m| m.raft_checkpoint)
                .is_some_and(|cp| cp.applied_index >= commit1)
        })
    });

    // 3. Mount a multi-replica stateless reader polling the 3 prefixes every 60 ms.
    let mut reader_dbs = Vec::new();
    let mut reader_tailers = Vec::new();
    let reader_stop = Arc::new(AtomicBool::new(false));
    for idx in 0..3 {
        let mut rcfg = DbConfig::new(dir.join(format!("reader_mount_{idx}")))
            .with_read_only(true);
        rcfg.cold_store = Some(Arc::clone(&store));
        rcfg.object_store_primary = true;
        rcfg.object_store_prefix = format!("idle-leader/pod-{idx}");
        let rdb = Arc::new(TrajectDb::open(rcfg).unwrap());
        let tailer = rdb.spawn_manifest_tailer(
            Duration::from_millis(60),
            Arc::clone(&reader_stop),
        );
        reader_dbs.push(rdb);
        reader_tailers.push(tailer);
    }
    let mut reader_http_cfg = HttpServerConfig::new("127.0.0.1:0");
    reader_http_cfg.workers = 2;
    let reader_srv = spawn_reader_with_config(
        (*reader_dbs[0]).clone(),
        reader_http_cfg,
        Arc::new(HashMap::from([(
            0usize,
            ReaderGroup {
                replicas: reader_dbs.clone(),
                require_checkpoint: true,
            },
        )])),
    )
    .unwrap();

    // 4. Start `readers_only` and `prefer_readers` coordinators with a 400 ms staleness bound.
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(
        0,
        writer_endpoints.iter().map(|ep| ep.http_addr.clone()).collect(),
    );
    let topology = HashMap::from([(0u32, writer_endpoints.clone())]);
    let mk_coord = |policy: ReadRoutingPolicy| {
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy)
            .with_reader_pool(vec![format!("http://{}", reader_srv.addr)])
            .with_multi_raft_router(Arc::new(ShardLeaderRouter::with_replicas(
                topology.clone(),
                None,
                "localhost",
            )))
            .with_reader_max_staleness_ms(400);
        spawn_coordinator_with_config(ring.clone(), cfg).unwrap()
    };
    let coord_ro = mk_coord(ReadRoutingPolicy::ReadersOnly);
    let coord_pref = mk_coord(ReadRoutingPolicy::PreferReaders);

    const COUNT_Q: &str = r#"{"query":"SELECT count() AS cnt FROM spans"}"#;
    let query_cnt = |addr: &str| -> (u16, Option<i64>, String) {
        let (code, body) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            COUNT_Q,
        );
        let cnt = json::parse(&body)
            .ok()
            .and_then(|v| json_first_row_i64(&v, "cnt"));
        (code, cnt, body)
    };

    // Wait past the 400 ms staleness bound on the idle shard: control reads must succeed via
    // the commit-index rule.
    thread::sleep(Duration::from_millis(550));
    let (code, cnt, body) = query_cnt(&coord_ro.addr);
    assert_eq!(code, 200, "idle control readers_only failed: {body}");
    assert_eq!(cnt, Some(12));
    let (code, cnt, body) = query_cnt(&coord_pref.addr);
    assert_eq!(code, 200, "idle control prefer_readers failed: {body}");
    assert_eq!(cnt, Some(12));
    assert_eq!(coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed), 0);

    // 5. Trigger a real leader transfer to a follower on the idle shard (ZERO writes, ZERO manual
    //    flush!). The new leader commits a term no-op, advancing `commit_index` by 1.
    let target_idx = (leader_idx + 1) % 3;
    let prev_status = nodes[leader_idx].shard_status(0).unwrap();
    let old_leader_grp = nodes[leader_idx].shard_group(0).unwrap();
    let target_grp = nodes[target_idx].shard_group(0).unwrap();
    old_leader_grp.step_down_for_transfer();
    let (accepted, _, _) = target_grp
        .handle_timeout_now(prev_status.current_term, prev_status.node_id)
        .expect("transfer leadership");
    assert!(accepted, "target follower did not accept leadership transfer");
    wait_until(Duration::from_secs(8), "new leader commits term no-op", || {
        nodes[target_idx]
            .shard_status(0)
            .is_ok_and(|st| {
                st.role == RaftRole::Leader
                    && st.current_term > term1
                    && st.commit_index > commit1
            })
    });
    let new_commit = nodes[target_idx].shard_status(0).unwrap().commit_index;
    assert!(new_commit > commit1);

    // 6. Wait for all replicas to apply the leader no-op and publish the new Raft checkpoint
    //    automatically (zero writes, zero manual flushes), then wait past the 400 ms staleness
    //    bound and verify both coordinators stay served from the reader with ZERO fallbacks and
    //    ZERO extra manifest churn once published.
    wait_until(Duration::from_secs(8), "all prefixes publish new_commit no-op", || {
        (0..3).all(|idx| {
            ManifestCatalog::new(Arc::clone(&store), format!("idle-leader/pod-{idx}"))
                .load_latest()
                .ok()
                .flatten()
                .and_then(|m| m.raft_checkpoint)
                .is_some_and(|cp| cp.applied_index >= new_commit)
        })
    });
    wait_until(Duration::from_secs(5), "all writers go idle after no-op publish", || {
        writer_dbs.iter().all(|db| !db.has_unflushed_writes())
    });
    let epochs_after_noop: Vec<u64> = (0..3)
        .map(|idx| {
            ManifestCatalog::new(Arc::clone(&store), format!("idle-leader/pod-{idx}"))
                .load_latest()
                .unwrap()
                .map_or(0, |m| m.epoch)
        })
        .collect();

    thread::sleep(Duration::from_millis(650));
    let fb_before = coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed);
    let ro_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
    let pref_routed_before = coord_pref.state().reader_routed_queries.load(Ordering::Relaxed);
    for _ in 0..3 {
        let (code, cnt, body) = query_cnt(&coord_ro.addr);
        assert_eq!(code, 200, "readers_only must stay 200 after idle leader change: {body}");
        assert_eq!(cnt, Some(12));
        let (code, cnt, body) = query_cnt(&coord_pref.addr);
        assert_eq!(code, 200, "prefer_readers must stay 200 after idle leader change: {body}");
        assert_eq!(cnt, Some(12));
    }
    assert!(
        coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) >= ro_before + 3,
        "readers_only queries must hit readers"
    );
    assert!(
        coord_pref.state().reader_routed_queries.load(Ordering::Relaxed) >= pref_routed_before + 3,
        "prefer_readers queries must stay on readers"
    );
    assert_eq!(
        coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed),
        fb_before,
        "prefer_readers fallback counter must stay flat after idle leader change"
    );
    let epochs_after_idle: Vec<u64> = (0..3)
        .map(|idx| {
            ManifestCatalog::new(Arc::clone(&store), format!("idle-leader/pod-{idx}"))
                .load_latest()
                .unwrap()
                .map_or(0, |m| m.epoch)
        })
        .collect();
    assert_eq!(
        epochs_after_idle, epochs_after_noop,
        "idle writers must not publish extra manifests once the new commit index is published"
    );

    // While the real Multi-Raft reader is caught up, mounted-shard application 404/400 replies
    // carry `X-TrajectDB-Served-Shard` + `X-TrajectDB-Raft-Index` and pass through under
    // `readers_only` once they satisfy the staleness bound.
    let (code_fresh_404, body_fresh_404) = http_req(
        &coord_ro.addr,
        "GET",
        &format!("/api/v1/traces/{}", TraceId::new_random().to_hex()),
        &[],
        "",
    );
    assert_eq!(
        code_fresh_404, 404,
        "caught-up Multi-Raft reader 404 must pass through under readers_only: {body_fresh_404}"
    );
    let (code_fresh_400, body_fresh_400) = http_req(
        &coord_ro.addr,
        "GET",
        "/api/v1/traces/00000000000000000000000000000000",
        &[],
        "",
    );
    assert_eq!(
        code_fresh_400, 400,
        "caught-up Multi-Raft reader 400 must pass through under readers_only: {body_fresh_400}"
    );

    // 7. Staleness bound must NOT be weakened: stop the publishers, commit a real data write so
    //    the leader's commit index moves ahead of the reader, wait past the 400 ms bound (and
    //    commit-index cache TTL of 200 ms), and verify readers_only returns 503 (for both SQL
    //    scans and a key-routed `GET /api/v1/traces/<extra_tid>` whose reader reply is a stale
    //    404!) while prefer_readers falls back to the writers with the fresh count (13).
    for s in &publisher_shutdowns {
        s.store(true, Ordering::Release);
    }
    for h in publisher_handles {
        let _ = h.join();
    }
    let extra_tid = TraceId::new_random();
    let extra_span = make_span(extra_tid, SpanId::new_random(), "gpt-4o", 99);
    let new_leader_grp = nodes[target_idx].shard_group(0).expect("new leader group");
    let (commit_data, commit_data_term, _) = new_leader_grp
        .propose_cmd_local(MultiRaftCmd::from_spans(2, &[extra_span]), None)
        .expect("propose unpublished data span")
        .expect("new leader accepted span");
    new_leader_grp
        .wait_for_commit(commit_data, commit_data_term, 1, Duration::from_secs(8))
        .expect("commit unpublished data span");
    assert!(commit_data > new_commit);
    thread::sleep(Duration::from_millis(550));

    let (code_stale, _, body_stale) = query_cnt(&coord_ro.addr);
    assert_eq!(
        code_stale, 503,
        "readers_only must still refuse a stale reader behind a real data commit: {body_stale}"
    );
    let stale_404_before = coord_ro.state().reader_stale_replies.load(Ordering::Relaxed);
    let (code_stale_trace, body_stale_trace) = http_req(
        &coord_ro.addr,
        "GET",
        &format!("/api/v1/traces/{}", extra_tid.to_hex()),
        &[],
        "",
    );
    assert_eq!(
        code_stale_trace, 503,
        "readers_only must discard a stale reader's 404 for a freshly committed trace and return 503: {body_stale_trace}"
    );
    assert!(
        body_stale_trace.contains("staleness bound"),
        "stale 404 refusal must report staleness bound: {body_stale_trace}"
    );
    assert!(
        coord_ro.state().reader_stale_replies.load(Ordering::Relaxed) > stale_404_before,
        "discarded stale reader 404 must increment reader_stale_replies_total"
    );
    let fb_before_data = coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed);
    let (code_fb, cnt_fb, body_fb) = query_cnt(&coord_pref.addr);
    assert_eq!(code_fb, 200, "prefer_readers must fall back to writer: {body_fb}");
    assert_eq!(cnt_fb, Some(13));
    assert!(
        coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed) > fb_before_data,
        "prefer_readers must record a fallback when reader lags behind a data commit"
    );

    coord_ro.stop();
    coord_pref.stop();
    reader_stop.store(true, Ordering::Release);
    for h in reader_tailers {
        let _ = h.join();
    }
    reader_srv.stop();
    for srv in writer_http {
        srv.stop();
    }
    for n in nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(dir);
}

/// Under `--read-routing-policy readers_only`, EVERY analytical read path — including cross-shard
/// shuffle JOINs, self-JOINs, `users` and `conversations` entity rollups, `GET /api/v1/traces/<id>`,
/// and Arrow `/api/v1/arrow/query` — must route strictly to stateless readers (incrementing
/// `trajectdb_reader_routed_queries_total`) when readers are up, and fail closed with HTTP 503
/// when every reader is down, even if the client sends `X-TrajectDB-Read-Preference: primary`.
#[test]
fn readers_only_routes_joins_entities_and_trace_reads_to_readers_and_fails_closed() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};
    use trajectdb::server::http::start_multi_shard_reader;

    let dir = unique_temp_dir("readers_only_joins_entities_traces");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());

    let mut writer_dbs = Vec::new();
    let mut writer_srvs = Vec::new();
    for shard in 0..2usize {
        let mut wcfg = DbConfig::new(dir.join(format!("writer_{shard}")));
        wcfg.cold_store = Some(Arc::clone(&store));
        wcfg.object_store_primary = true;
        wcfg.object_store_prefix = format!("ro-join/shard-{shard}");
        let db = TrajectDb::open(wcfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 2;
        let srv = spawn_server_with_config(db.clone(), hcfg).unwrap();
        writer_dbs.push(db);
        writer_srvs.push(srv);
    }

    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", writer_srvs[0].addr)]);
    ring.add_shard(1, vec![format!("http://{}", writer_srvs[1].addr)]);

    // Seed parent + child spans (with user_id and conversation_id) and eval scores across both shards.
    let mut sample_trace_hex = String::new();
    let mut second_trace_hex = String::new();
    let mut s0_traces = 0usize;
    let mut s1_traces = 0usize;
    let mut i = 0u64;
    while s0_traces < 4 || s1_traces < 4 {
        let tid = TraceId::new_random();
        let shard = ring.route(&tid.to_hex()).unwrap().shard_id as usize;
        if (shard == 0 && s0_traces >= 4) || (shard == 1 && s1_traces >= 4) {
            continue;
        }
        if shard == 0 {
            s0_traces += 1;
        } else {
            s1_traces += 1;
        }
        if sample_trace_hex.is_empty() {
            sample_trace_hex = tid.to_hex();
        } else if second_trace_hex.is_empty() {
            second_trace_hex = tid.to_hex();
        }
        let parent_sid = SpanId::new_random();
        let child_sid = SpanId::new_random();
        let mut parent = make_span(tid, parent_sid, "gpt-4o", i * 2);
        parent.user_id = format!("user-{}", i % 2);
        parent.conversation_id = format!("conv-{i}");
        parent.output_text = format!("resp-{i}");
        let mut child = make_span(tid, child_sid, "gpt-4o", i * 2 + 1);
        child.parent_span_id = Some(parent_sid);
        child.user_id = format!("user-{}", i % 2);
        child.conversation_id = format!("conv-{i}");
        child.output_text = format!("resp-child-{i}");
        writer_dbs[shard].ingest_spans(vec![parent, child]).unwrap();
        let score = EvalScore {
            score_id: format!("score-{i}"),
            trace_id: tid,
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.95),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_700_000_000_000_000_000 + i,
            version_ns: 1_700_000_000_000_000_000 + i,
        };
        writer_dbs[shard].put_score(score).unwrap();
        i += 1;
    }
    for db in &writer_dbs {
        db.flush().unwrap();
    }

    // Mount a multi-shard stateless reader over both shards' object-store prefixes.
    let mut reader_map = HashMap::new();
    for shard in 0..2usize {
        let mut rcfg = DbConfig::new(dir.join(format!("reader_{shard}")))
            .with_read_only(true);
        rcfg.cold_store = Some(Arc::clone(&store));
        rcfg.object_store_primary = true;
        rcfg.object_store_prefix = format!("ro-join/shard-{shard}");
        reader_map.insert(shard, Arc::new(TrajectDb::open(rcfg).unwrap()));
    }
    let reader_srv = start_multi_shard_reader(reader_map, "127.0.0.1:0", 4).unwrap();
    let reader_url = format!("http://{}", reader_srv.addr);

    let mk_coord = |policy: ReadRoutingPolicy| {
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy)
            .with_reader_pool(vec![reader_url.clone()]);
        spawn_coordinator_with_config(ring.clone(), cfg).unwrap()
    };
    let coord_ro = mk_coord(ReadRoutingPolicy::ReadersOnly);
    let coord_pref = mk_coord(ReadRoutingPolicy::PreferReaders);

    // 8 traces * 2 spans = 16 spans; 8 scores joining 2 spans each = 16; 8 parent->child self-join rows;
    // 2 users; 8 conversations.
    let sql_cases: &[(&str, &str, i64)] = &[
        ("control_spans", "SELECT count() AS cnt FROM spans", 16),
        (
            "late_payload_dremel",
            "SELECT model, count() AS cnt, any(output_text) AS sample_out FROM spans GROUP BY model ORDER BY cnt DESC LIMIT 1",
            16,
        ),
        (
            "spans_join_scores",
            "SELECT count() AS cnt FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
            16,
        ),
        (
            "spans_self_join",
            "SELECT count() AS cnt FROM spans a JOIN spans b ON a.span_id = b.parent_span_id",
            8,
        ),
        ("users", "SELECT count() AS cnt FROM users", 2),
        ("conversations", "SELECT count() AS cnt FROM conversations", 8),
    ];

    // Phase 1: With readers UP, every query routes to readers (routed > 0, fallback == 0)
    // and returns exact results — even when `X-TrajectDB-Read-Preference: primary` is passed!
    for pref_hdr in [None, Some(("X-TrajectDB-Read-Preference", "primary"))] {
        for &(name, sql, expected) in sql_cases {
            let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
            let fb_before = coord_ro.state().reader_fallback_queries.load(Ordering::Relaxed);
            let mut hdrs = vec![("Content-Type", "application/json")];
            if let Some(h) = pref_hdr {
                hdrs.push(h);
            }
            let payload = format!(r#"{{"query":"{sql}"}}"#);
            let (code, body) = http_req(&coord_ro.addr, "POST", "/api/v1/query", &hdrs, &payload);
            assert_eq!(code, 200, "readers up ({name}, pref={pref_hdr:?}): {body}");
            let v = json::parse(&body).unwrap();
            assert_eq!(
                json_first_row_i64(&v, "cnt"),
                Some(expected),
                "unexpected count for {name}: {body}"
            );
            let routed_after = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
            let fb_after = coord_ro.state().reader_fallback_queries.load(Ordering::Relaxed);
            let min_reader_hops = if name == "late_payload_dremel" {
                // Pass 1 scans 2 shards + Pass 2 late-payload hydration scans 2 shards = 4 reader calls.
                assert!(
                    body.contains("resp-"),
                    "late-payload pass 2 must hydrate output_text from readers: {body}"
                );
                4
            } else {
                1
            };
            assert!(
                routed_after >= routed_before + min_reader_hops,
                "{name} (pref={pref_hdr:?}) must route to readers (routed {routed_before} -> {routed_after}, need +{min_reader_hops})"
            );
            assert_eq!(fb_after, fb_before, "{name} must never fall back under readers_only");
        }

        // GET /api/v1/traces/<id> must also route to readers.
        let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
        let trace_hdrs: Vec<(&str, &str)> = pref_hdr.into_iter().collect();
        let (code, body) = http_req(
            &coord_ro.addr,
            "GET",
            &format!("/api/v1/traces/{sample_trace_hex}"),
            &trace_hdrs,
            "",
        );
        assert_eq!(code, 200, "GET trace with readers up (pref={pref_hdr:?}): {body}");
        assert!(body.contains(&sample_trace_hex), "{body}");
        assert!(
            coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before,
            "GET /api/v1/traces/<id> must increment reader_routed_queries_total"
        );

        // Arrow query endpoint must also route to readers.
        let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
        let mut arrow_hdrs = vec![("Content-Type", "application/json")];
        if let Some(h) = pref_hdr {
            arrow_hdrs.push(h);
        }
        let (code, _body) = http_req(
            &coord_ro.addr,
            "POST",
            "/api/v1/arrow/query",
            &arrow_hdrs,
            r#"{"query":"SELECT trace_id FROM spans"}"#,
        );
        assert_eq!(code, 200, "Arrow scan with readers up (pref={pref_hdr:?})");
        assert!(
            coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before,
            "POST /api/v1/arrow/query must increment reader_routed_queries_total"
        );
    }

    // With healthy readers mounted for the target shard under `readers_only`, application-level
    // 404 and 400 responses on key-routed REST reads must propagate unchanged (never rewritten to 503).
    let absent_trace_hex = TraceId::new_random().to_hex();
    {
        let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
        let (code, body) = http_req(
            &coord_ro.addr,
            "GET",
            &format!("/api/v1/traces/{absent_trace_hex}"),
            &[],
            "",
        );
        assert_eq!(
            code, 404,
            "GET /api/v1/traces/<absent> under readers_only with healthy readers must return 404: {body}"
        );
        assert!(
            coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before,
            "GET /api/v1/traces/<absent> must route through readers"
        );

        let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
        let (code, body) = http_req(
            &coord_ro.addr,
            "GET",
            "/api/v1/datasets/does-not-exist",
            &[],
            "",
        );
        assert_eq!(
            code, 404,
            "GET /api/v1/datasets/<missing> under readers_only with healthy readers must return 404: {body}"
        );
        assert!(
            coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before,
            "GET /api/v1/datasets/<missing> must route through readers"
        );

        let routed_before = coord_ro.state().reader_routed_queries.load(Ordering::Relaxed);
        let (code, body) = http_req(
            &coord_ro.addr,
            "GET",
            "/api/v1/traces/00000000000000000000000000000000",
            &[],
            "",
        );
        assert_eq!(
            code, 400,
            "GET /api/v1/traces/<zero> under readers_only with healthy readers must return 400: {body}"
        );
        assert!(body.contains("invalid trace_id"), "{body}");
        assert!(
            coord_ro.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before,
            "GET /api/v1/traces/<zero> must route through readers"
        );
    }

    // Phase 1b: Under a Multi-Raft router with a staleness bound, shuffle JOINs and entity queries
    // enforce `X-TrajectDB-Served-Shard`, `X-TrajectDB-Raft-Index`, and `reader_max_staleness_ms`.
    {
        let mr_topology = HashMap::from([
            (
                0u32,
                vec![ShardReplicaEndpoint::new(
                    1,
                    0,
                    format!("http://{}", writer_srvs[0].addr),
                    "127.0.0.1:1".to_string(),
                )],
            ),
            (
                1u32,
                vec![ShardReplicaEndpoint::new(
                    2,
                    1,
                    format!("http://{}", writer_srvs[1].addr),
                    "127.0.0.1:1".to_string(),
                )],
            ),
        ]);
        let shuffle_age_ms = Arc::new(AtomicU64::new(60_000));
        let shuffle_raft_idx = Arc::new(AtomicU64::new(5));
        let shuffle_age_c = Arc::clone(&shuffle_age_ms);
        let shuffle_idx_c = Arc::clone(&shuffle_raft_idx);
        let stale_reader = MockHttpServer::spawn(move |_method, path, hdrs, _body| {
            if path == "/readyz" {
                return (200, vec![], r#"{"ready":true}"#.into());
            }
            let target = hdrs
                .get("x-trajectdb-target-shard")
                .cloned()
                .unwrap_or_else(|| "0".into());
            let common_hdrs = vec![
                ("X-TrajectDB-Served-Shard".into(), target),
                (
                    "X-TrajectDB-Raft-Index".into(),
                    shuffle_idx_c.load(Ordering::Relaxed).to_string(),
                ),
                (
                    "X-TrajectDB-Checkpoint-Age-Ms".into(),
                    shuffle_age_c.load(Ordering::Relaxed).to_string(),
                ),
            ];
            if path.starts_with("/api/v1/traces/00000000000000000000000000000000") {
                return (400, common_hdrs, r#"{"error":"invalid trace_id"}"#.into());
            }
            if path.starts_with("/api/v1/traces/") {
                return (404, common_hdrs, r#"{"error":"trace not found"}"#.into());
            }
            if path.starts_with("/api/v1/datasets/") {
                return (404, common_hdrs, r#"{"error":"dataset not found"}"#.into());
            }
            (200, common_hdrs, String::new())
        });
        let mr_cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
            .with_reader_pool(vec![format!("http://{}", stale_reader.addr)])
            .with_multi_raft_router(Arc::new(ShardLeaderRouter::with_replicas(
                mr_topology,
                None,
                "localhost",
            )))
            .with_reader_max_staleness_ms(1_000);
        let coord_mr = spawn_coordinator_with_config(ring.clone(), mr_cfg).unwrap();
        for sql in [
            "SELECT count() AS cnt FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
            "SELECT count() AS cnt FROM users",
            "SELECT count() AS cnt FROM conversations",
        ] {
            let stale_before = coord_mr.state().reader_stale_replies.load(Ordering::Relaxed);
            let (code, body) = http_req(
                &coord_mr.addr,
                "POST",
                "/api/v1/query",
                &[("Content-Type", "application/json")],
                &format!(r#"{{"query":"{sql}"}}"#),
            );
            assert_eq!(
                code, 503,
                "Multi-Raft readers_only must discard stale shuffle replies for `{sql}`: {body}"
            );
            assert!(body.contains("staleness bound"), "{body}");
            assert!(
                coord_mr.state().reader_stale_replies.load(Ordering::Relaxed) > stale_before,
                "stale shuffle reply must increment reader_stale_replies_total"
            );
        }

        // Stale reader (age 60s > 1s bound) returning 404 must be discarded with 503.
        let stale_before = coord_mr.state().reader_stale_replies.load(Ordering::Relaxed);
        let (code, body) = http_req(
            &coord_mr.addr,
            "GET",
            &format!("/api/v1/traces/{absent_trace_hex}"),
            &[],
            "",
        );
        assert_eq!(code, 503, "stale Multi-Raft reader 404 must fail closed 503: {body}");
        assert!(body.contains("staleness bound"), "{body}");
        assert!(coord_mr.state().reader_stale_replies.load(Ordering::Relaxed) > stale_before);

        // Reader at raft index 0 returning 404 must also be refused with 503 even when age is fresh.
        shuffle_age_ms.store(10, Ordering::Relaxed);
        shuffle_raft_idx.store(0, Ordering::Relaxed);
        let stale_before = coord_mr.state().reader_stale_replies.load(Ordering::Relaxed);
        let (code, body) = http_req(
            &coord_mr.addr,
            "GET",
            "/api/v1/datasets/does-not-exist",
            &[],
            "",
        );
        assert_eq!(code, 503, "raft-index-0 Multi-Raft reader 404 must fail closed 503: {body}");
        assert!(body.contains("raft index 0"), "{body}");
        assert!(coord_mr.state().reader_stale_replies.load(Ordering::Relaxed) > stale_before);

        // Fresh reader (age 50ms <= 1s bound, raft index 5) returning 404/400 passes through!
        shuffle_age_ms.store(50, Ordering::Relaxed);
        shuffle_raft_idx.store(5, Ordering::Relaxed);
        for (req_path, want_code) in [
            (format!("/api/v1/traces/{absent_trace_hex}"), 404u16),
            ("/api/v1/datasets/does-not-exist".to_string(), 404u16),
            ("/api/v1/traces/00000000000000000000000000000000".to_string(), 400u16),
        ] {
            let stale_before = coord_mr.state().reader_stale_replies.load(Ordering::Relaxed);
            let routed_before = coord_mr.state().reader_routed_queries.load(Ordering::Relaxed);
            let (code, body) = http_req(&coord_mr.addr, "GET", &req_path, &[], "");
            assert_eq!(
                code, want_code,
                "fresh Multi-Raft reader {want_code} on {req_path} must pass through under readers_only: {body}"
            );
            assert_eq!(coord_mr.state().reader_stale_replies.load(Ordering::Relaxed), stale_before);
            assert!(coord_mr.state().reader_routed_queries.load(Ordering::Relaxed) > routed_before);
        }

        coord_mr.stop();
        stale_reader.stop();
    }

    // Phase 2: Stop the reader pod. Under `readers_only`, EVERY query must fail closed with 503
    // (including with `X-TrajectDB-Read-Preference: primary`), never silently hitting writers!
    reader_srv.stop();

    for pref_hdr in [None, Some(("X-TrajectDB-Read-Preference", "primary"))] {
        for &(name, sql, _) in sql_cases {
            let fb_before = coord_ro.state().reader_fallback_queries.load(Ordering::Relaxed);
            let mut hdrs = vec![("Content-Type", "application/json")];
            if let Some(h) = pref_hdr {
                hdrs.push(h);
            }
            let payload = format!(r#"{{"query":"{sql}"}}"#);
            let (code, body) = http_req(&coord_ro.addr, "POST", "/api/v1/query", &hdrs, &payload);
            assert_eq!(
                code, 503,
                "readers_only with readers down ({name}, pref={pref_hdr:?}) must fail closed 503: {body}"
            );
            assert_eq!(
                coord_ro.state().reader_fallback_queries.load(Ordering::Relaxed),
                fb_before,
                "{name} must not fall back to writers under readers_only"
            );
        }

        let trace_hdrs: Vec<(&str, &str)> = pref_hdr.into_iter().collect();
        let (code, body) = http_req(
            &coord_ro.addr,
            "GET",
            &format!("/api/v1/traces/{sample_trace_hex}"),
            &trace_hdrs,
            "",
        );
        assert_eq!(
            code, 503,
            "GET /api/v1/traces/<id> under readers_only with readers down (pref={pref_hdr:?}) must fail closed 503: {body}"
        );

        for (label, req_path) in [
            ("absent_trace", format!("/api/v1/traces/{absent_trace_hex}")),
            ("absent_dataset", "/api/v1/datasets/does-not-exist".to_string()),
            ("invalid_trace", "/api/v1/traces/00000000000000000000000000000000".to_string()),
        ] {
            let (code, body) = http_req(&coord_ro.addr, "GET", &req_path, &trace_hdrs, "");
            assert_eq!(
                code, 503,
                "GET {req_path} ({label}) under readers_only with readers down (pref={pref_hdr:?}) must fail closed 503: {body}"
            );
        }

        let mut arrow_hdrs = vec![("Content-Type", "application/json")];
        if let Some(h) = pref_hdr {
            arrow_hdrs.push(h);
        }
        let (code, body) = http_req(
            &coord_ro.addr,
            "POST",
            "/api/v1/arrow/query",
            &arrow_hdrs,
            r#"{"query":"SELECT trace_id FROM spans"}"#,
        );
        assert_eq!(
            code, 503,
            "POST /api/v1/arrow/query under readers_only with readers down (pref={pref_hdr:?}) must fail closed 503: {body}"
        );
    }

    // Mutating `POST /api/v1/datasets/promote` performs an internal pre-read for the target dataset
    // before writing; under `readers_only` with every reader down, promoting a brand-new dataset
    // (writer 404 -> v1) and appending to it (v2) must still succeed against writers, while a
    // client `GET /api/v1/datasets/<name>` still fails closed with 503.
    let (promote_v1_code, promote_v1_body) = http_req(
        &coord_ro.addr,
        "POST",
        "/api/v1/datasets/promote",
        &[("Content-Type", "application/json")],
        &format!(
            r#"{{"name":"ro-promote-fresh","description":"new under readers_only","trace_ids":["{sample_trace_hex}"]}}"#
        ),
    );
    assert!(
        promote_v1_code == 200 || promote_v1_code == 201,
        "POST /api/v1/datasets/promote for a brand-new dataset must succeed under readers_only with readers down: {promote_v1_code} {promote_v1_body}"
    );
    let (promote_v2_code, promote_v2_body) = http_req(
        &coord_ro.addr,
        "POST",
        "/api/v1/datasets/promote",
        &[("Content-Type", "application/json")],
        &format!(
            r#"{{"name":"ro-promote-fresh","description":"append under readers_only","trace_ids":["{second_trace_hex}"]}}"#
        ),
    );
    assert!(
        promote_v2_code == 200 || promote_v2_code == 201,
        "POST /api/v1/datasets/promote update must succeed under readers_only with readers down: {promote_v2_code} {promote_v2_body}"
    );
    let (get_ds_ro_code, get_ds_ro_body) = http_req(
        &coord_ro.addr,
        "GET",
        "/api/v1/datasets/ro-promote-fresh",
        &[],
        "",
    );
    assert_eq!(
        get_ds_ro_code, 503,
        "client GET /api/v1/datasets/<name> must still fail closed 503 under readers_only with readers down: {get_ds_ro_body}"
    );

    // Phase 3: Under `prefer_readers` with readers down, every shape falls back cleanly to writers
    // and increments `trajectdb_reader_fallback_total`.
    for &(name, sql, expected) in sql_cases {
        let fb_before = coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed);
        let payload = format!(r#"{{"query":"{sql}"}}"#);
        let (code, body) = http_req(
            &coord_pref.addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            &payload,
        );
        assert_eq!(code, 200, "prefer_readers fallback ({name}): {body}");
        let v = json::parse(&body).unwrap();
        assert_eq!(json_first_row_i64(&v, "cnt"), Some(expected), "{name}: {body}");
        assert!(
            coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed) > fb_before,
            "prefer_readers fallback ({name}) must record fallback metric"
        );
    }

    // Under `prefer_readers`, key-routed REST reads go directly to writers so single-key lookups
    // stay fresh and never record reader fallback even when readers are down.
    let fb_before = coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed);
    let routed_before = coord_pref.state().reader_routed_queries.load(Ordering::Relaxed);
    let (code, body) = http_req(
        &coord_pref.addr,
        "GET",
        &format!("/api/v1/traces/{sample_trace_hex}"),
        &[],
        "",
    );
    assert_eq!(code, 200, "prefer_readers GET trace direct writer read: {body}");
    assert!(body.contains(&sample_trace_hex));
    assert_eq!(
        coord_pref.state().reader_routed_queries.load(Ordering::Relaxed),
        routed_before,
        "prefer_readers GET trace must not route to readers"
    );
    assert_eq!(
        coord_pref.state().reader_fallback_queries.load(Ordering::Relaxed),
        fb_before,
        "prefer_readers GET trace goes straight to writers without fallback"
    );

    coord_ro.stop();
    coord_pref.stop();
    for srv in writer_srvs {
        srv.stop();
    }
    let _ = fs::remove_dir_all(dir);
}

/// On a single-shard coordinator without a Multi-Raft router, mutating SQL via `POST /api/v1/query`
/// must never fail over to a second replica after an in-flight connection drop (preserving
/// at-most-once delivery on non-idempotent statements).
#[test]
fn non_multiraft_mutating_sql_does_not_failover_after_in_flight_disconnect() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let replica1_hits = Arc::new(AtomicUsize::new(0));
    let replica2_hits = Arc::new(AtomicUsize::new(0));

    // Replica 1 answers health probes cleanly, but when `POST /api/v1/query` arrives it reads the
    // request bytes (so the mutation is in-flight) and immediately closes the socket.
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr1 = l1.local_addr().unwrap();
    let stop1 = Arc::new(AtomicBool::new(false));
    let (h1_c, stop1_c) = (Arc::clone(&replica1_hits), Arc::clone(&stop1));
    l1.set_nonblocking(true).unwrap();
    let j1 = thread::spawn(move || {
        while !stop1_c.load(Ordering::Acquire) {
            match l1.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("POST /api/v1/query") {
                        h1_c.fetch_add(1, Ordering::SeqCst);
                        drop(s);
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Replica 2 would answer 200 OK if failover ever reached it.
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = l2.local_addr().unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let (h2_c, stop2_c) = (Arc::clone(&replica2_hits), Arc::clone(&stop2));
    l2.set_nonblocking(true).unwrap();
    let j2 = thread::spawn(move || {
        while !stop2_c.load(Ordering::Acquire) {
            match l2.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.starts_with("POST /api/v1/query") {
                        h2_c.fetch_add(1, Ordering::SeqCst);
                        let body = r#"{"columns":["status"],"rows":[{"status":"OK"}],"row_count":1}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec![format!("http://{addr1}"), format!("http://{addr2}")]);
    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::WritersOnly);
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();

    // Non-read-only SQL (`DELETE FROM spans WHERE ...`) on a single-shard non-Multi-Raft
    // coordinator must fail with 502 after Replica 1 drops mid-flight and NEVER hit Replica 2.
    let (code, body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"DELETE FROM spans WHERE model = 'gpt-4o'"}"#,
    );
    assert_eq!(code, 502, "in-flight mutation failure must return 502: {body}");
    assert_eq!(
        replica1_hits.load(Ordering::SeqCst),
        1,
        "replica 1 must receive the mutation exactly once"
    );
    assert_eq!(
        replica2_hits.load(Ordering::SeqCst),
        0,
        "mutating SQL must NEVER fail over to replica 2 after an in-flight disconnect"
    );

    coord.stop();
    stop1.store(true, Ordering::Release);
    stop2.store(true, Ordering::Release);
    let _ = j1.join();
    let _ = j2.join();
}

/// Under `prefer_readers`, key-routed REST reads (`GET /api/v1/traces/<id>`, etc.) must stay
/// direct to owning writers so newly appended spans and untailed traces never receive stale
/// 200/404 answers from stateless readers, while `/api/v1/query` reader 400/404 misses fall
/// back cleanly to writers.
#[test]
fn prefer_readers_keeps_key_routed_reads_fresh_and_falls_back_on_query_400_404() {
    use trajectdb::server::http::start_multi_shard_reader;

    let dir = unique_temp_dir("prefer_readers_fresh_key_and_query_404");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let mut wcfg = DbConfig::new(dir.join("writer"));
    wcfg.cold_store = Some(Arc::clone(&store));
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = "pref-fresh/shard-0".into();
    let writer_db = TrajectDb::open(wcfg).unwrap();
    let existing_tid = TraceId::new_random();
    let first_sid = SpanId::new_random();
    writer_db
        .ingest_spans(vec![make_span(existing_tid, first_sid, "gpt-4o", 1)])
        .unwrap();
    writer_db.flush().unwrap();

    let mut rcfg = DbConfig::new(dir.join("reader")).with_read_only(true);
    rcfg.cold_store = Some(Arc::clone(&store));
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = "pref-fresh/shard-0".into();
    let reader_db = Arc::new(TrajectDb::open(rcfg).unwrap());
    let reader_srv =
        start_multi_shard_reader(HashMap::from([(0usize, reader_db)]), "127.0.0.1:0", 2).unwrap();
    let mut w_hcfg = HttpServerConfig::new("127.0.0.1:0");
    w_hcfg.workers = 2;
    let writer_srv = spawn_server_with_config(writer_db.clone(), w_hcfg).unwrap();

    let mut ring = ConsistentHashRing::new(8);
    ring.add_shard(0, vec![format!("http://{}", writer_srv.addr)]);
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{}", reader_srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();

    // Append a second span to `existing_tid` without flushing: the reader would return a stale
    // 200 with only `first_sid`, whereas `prefer_readers` must serve the fresh writer state.
    let second_sid = SpanId::new_random();
    writer_db
        .ingest_spans(vec![make_span(existing_tid, second_sid, "gpt-4o", 2)])
        .unwrap();
    let (code_existing, body_existing) = http_req(
        &coord.addr,
        "GET",
        &format!("/api/v1/traces/{}", existing_tid.to_hex()),
        &[],
        "",
    );
    assert_eq!(code_existing, 200, "fresh existing trace from writer: {body_existing}");
    assert!(
        body_existing.contains(&first_sid.to_hex()) && body_existing.contains(&second_sid.to_hex()),
        "prefer_readers must serve both spans fresh from writer (no stale 200 from reader): {body_existing}"
    );
    assert_eq!(coord.state().reader_routed_queries.load(Ordering::Relaxed), 0);
    assert_eq!(coord.state().reader_fallback_queries.load(Ordering::Relaxed), 0);

    // Brand-new untailed trace also reads directly from the writer -> 200.
    let fresh_tid = TraceId::new_random();
    writer_db
        .ingest_spans(vec![make_span(fresh_tid, SpanId::new_random(), "gpt-4o", 3)])
        .unwrap();
    let (code_fresh, body_fresh) = http_req(
        &coord.addr,
        "GET",
        &format!("/api/v1/traces/{}", fresh_tid.to_hex()),
        &[],
        "",
    );
    assert_eq!(code_fresh, 200, "untailed trace from writer: {body_fresh}");
    assert!(body_fresh.contains(&fresh_tid.to_hex()), "{body_fresh}");
    assert_eq!(coord.state().reader_routed_queries.load(Ordering::Relaxed), 0);

    // Meanwhile, a `/api/v1/query` against a newly created custom table that the reader has not
    // yet tailed receives a reader 400/404 miss and falls back cleanly to the writer.
    writer_db
        .query("CREATE TABLE untailed_tbl (id Int64, note String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    writer_db
        .query("INSERT INTO untailed_tbl VALUES (7, 'fresh-row')")
        .unwrap();
    let (code_q, body_q) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        r#"{"query":"SELECT count() AS cnt FROM untailed_tbl"}"#,
    );
    assert_eq!(code_q, 200, "prefer_readers query 400/404 fallback: {body_q}");
    let vq = json::parse(&body_q).unwrap();
    assert_eq!(json_first_row_i64(&vq, "cnt"), Some(1), "{body_q}");
    assert_eq!(coord.state().reader_fallback_queries.load(Ordering::Relaxed), 1);

    coord.stop();
    reader_srv.stop();
    writer_srv.stop();
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn coordinator_routes_reads_to_readers_via_non_loopback_fqdn_host_and_rejects_foreign_hosts() {
    use trajectdb::server::http::{spawn_reader_with_config, ReaderGroup, ReaderGroups};
    use trajectdb::storage::object_store::LocalFsObjectStore;

    let dir = unique_temp_dir("reader_fqdn_host");
    let objects = dir.join("objects");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&objects).unwrap());

    let mut expected = Vec::new();
    let mut writer_servers = Vec::new();
    let mut ring = ConsistentHashRing::new(16);
    let mut groups: ReaderGroups = HashMap::new();

    for shard in 0..2u32 {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        expected.push((tid.to_hex(), sid.to_hex()));

        let mut wcfg = DbConfig::new(dir.join(format!("writer-{shard}")));
        wcfg.cold_store = Some(Arc::clone(&store));
        wcfg.object_store_primary = true;
        wcfg.object_store_prefix = format!("cluster-v3/shard-{shard}");
        let wdb = TrajectDb::open(wcfg).unwrap();
        wdb.ingest_span(make_span(tid, sid, "gpt-4o", u64::from(shard)))
            .unwrap();
        wdb.flush().unwrap();

        let mut scfg = HttpServerConfig::new("127.0.0.1:0");
        scfg.workers = 2;
        let wsrv = spawn_server_with_config(wdb, scfg).unwrap();
        ring.add_shard(shard, vec![format!("http://{}", wsrv.addr)]);
        writer_servers.push(wsrv);

        let mut rcfg = DbConfig::new(dir.join(format!("reader-shard-{shard}")));
        rcfg.read_only = true;
        rcfg.cold_store = Some(Arc::clone(&store));
        rcfg.object_store_prefix = format!("cluster-v3/shard-{shard}");
        let rdb = Arc::new(TrajectDb::open(rcfg).unwrap());
        groups.insert(
            shard as usize,
            ReaderGroup {
                replicas: vec![rdb],
                require_checkpoint: false,
            },
        );
    }
    expected.sort();

    let reader_fqdn = "trajectdb-readers.demo.svc.cluster.local";
    let default_db = groups[&0].replicas[0].as_ref().clone();
    let mut r_http = HttpServerConfig::new("127.0.0.1:0")
        .with_allowed_hosts(vec![reader_fqdn.to_string()]);
    r_http.workers = 2;
    let reader = spawn_reader_with_config(default_db, r_http, Arc::new(groups)).unwrap();
    let reader_port = reader
        .addr
        .rsplit_once(':')
        .expect("reader port")
        .1
        .to_string();

    let raw_req_with_host = |addr: &str, method: &str, path: &str, host: &str, extra: &[(&str, &str)], body: &str| {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(body);
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, resp_body)
    };

    const QUERY: &str = r#"{"query":"SELECT trace_id, span_id FROM spans"}"#;

    // 1. Coordinator routes reads to the reader via the non-loopback headless Service FQDN Host
    //    under both PreferReaders and ReadersOnly, after background /readyz probing has run.
    for policy in [ReadRoutingPolicy::PreferReaders, ReadRoutingPolicy::ReadersOnly] {
        let mut ccfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy);
        ccfg.health_probe_interval_ms = 200;
        let coord = spawn_coordinator_with_config(ring.clone(), ccfg).unwrap();
        coord.set_reader_pool_with_sni(vec![ReaderEndpoint {
            url: format!("http://{}", reader.addr),
            tls_server_name: Some(reader_fqdn.to_string()),
        }]);
        // Allow at least one background /readyz probe cycle to verify the reader is not ejected.
        thread::sleep(Duration::from_millis(350));

        let (code, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            QUERY,
        );
        assert_eq!(code, 200, "{policy:?}: expected 200 via reader FQDN Host, got {code}: {body}");
        let parsed = json::parse(&body).unwrap();
        let mut pairs: Vec<_> = parsed
            .get("rows")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r.get("trace_id").unwrap().as_str().unwrap().to_string(),
                    r.get("span_id").unwrap().as_str().unwrap().to_string(),
                )
            })
            .collect();
        pairs.sort();
        assert_eq!(pairs, expected, "{policy:?}: reader rows mismatch");
        assert_eq!(
            coord.state().reader_routed_queries.load(Ordering::Relaxed),
            2,
            "{policy:?}: expected both shards served by reader"
        );
        assert_eq!(
            coord.state().reader_fallback_queries.load(Ordering::Relaxed),
            0,
            "{policy:?}: expected zero writer fallbacks"
        );
        coord.stop();
    }

    // 2. Foreign Host headers and cross-origin browser requests remain rejected with HTTP 403.
    let (bad_host_st, bad_host_body) = raw_req_with_host(
        &reader.addr,
        "POST",
        "/api/v1/query",
        &format!("untrusted.example:{reader_port}"),
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Target-Shard", "0"),
        ],
        QUERY,
    );
    assert_eq!(
        bad_host_st, 403,
        "unlisted non-loopback Host must be rejected with 403, got {bad_host_st}: {bad_host_body}"
    );

    let (bad_origin_st, bad_origin_body) = raw_req_with_host(
        &reader.addr,
        "POST",
        "/api/v1/query",
        &format!("{reader_fqdn}:{reader_port}"),
        &[
            ("Content-Type", "application/json"),
            ("Origin", "https://untrusted.example"),
            ("X-TrajectDB-Target-Shard", "0"),
        ],
        QUERY,
    );
    assert_eq!(
        bad_origin_st, 403,
        "foreign Origin with allowlisted Host must still be rejected with 403, got {bad_origin_st}: {bad_origin_body}"
    );

    // 3. If a reader returns HTTP 403 (e.g. Host mismatch), coordinator propagates 403 and does
    //    NOT count the rejected request as a served query in reader_routed_queries.
    let mut ccfg_reject = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders);
    ccfg_reject.health_probe_interval_ms = 60_000;
    let coord_reject = spawn_coordinator_with_config(ring, ccfg_reject).unwrap();
    coord_reject.set_reader_pool_with_sni(vec![ReaderEndpoint {
        url: format!("http://{}", reader.addr),
        tls_server_name: Some("unlisted-readers.demo.svc.cluster.local".to_string()),
    }]);
    let (reject_st, reject_body) = http_req(
        &coord_reject.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        QUERY,
    );
    assert_eq!(
        reject_st, 403,
        "expected propagated 403 for unlisted reader Host, got {reject_st}: {reject_body}"
    );
    assert_eq!(
        coord_reject
            .state()
            .reader_routed_queries
            .load(Ordering::Relaxed),
        0,
        "HTTP 403 from reader must not increment trajectdb_reader_routed_queries_total"
    );
    coord_reject.stop();

    reader.stop();
    for srv in writer_servers {
        srv.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}
