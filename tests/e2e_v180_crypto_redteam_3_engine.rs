//! Crypto Red-Team 2 (Area 2 + Engine) E2E Regression Suite.
//!
//! Verifies all 10 security fixes across secondary indexes, IVF-RaBitQ/RaBitQ++ (`.tivf`),
//! `TrajectDb` KMS canonicalization & key lifecycle, SQL secret redaction, Raft / Multi-Raft
//! shard isolation & snapshot safety, and Eval LSM SSTable bounds & vault-only KeyRing handling:
//!
//! 1. [P0-5] Zero plaintext `/tmp` scratch files for `fulltext.tidx` & `vectors.thnsw`
//!    (`to_bytes`/`from_bytes` 100% in-RAM + immediate zeroization across save/load/scrub).
//! 2. [P0-6] `TAE_MAX_ENVELOPE_OVERHEAD = 256`: `.tivf` build + local/remote open + search
//!    across ALL 5 `TAE3` cipher suites (`Aes256Gcm`, `XChaCha20Poly1305`, `Cascade`, `SIV`, `Apple`).
//! 3. [P1-7] Cross-index `.tivf` AAD binding (rejects spliced blocks/centroids across indexes)
//!    & plaintext downgrade rejection when opening `.tivf` with an active master `KeyRing`.
//! 4. [P0-7] Static `config.encryption_key` canonicalized into a single shared `KeyRing`
//!    (named KMS keys, `SHRED`, `kms/named_keys.tae2`, and encrypted query spill).
//! 5. [P0-8] `rotate_encryption_key` preserves existing vault-only named keys & immediately
//!    persists `kms/named_keys.tae2`.
//! 6. [P0-9] `shred_named_encryption_key` immediately bumps `data_generation` & clears
//!    `query_cache` so repeated `SELECT` fails closed instead of serving cached plaintext PII.
//! 7. [P0-10] `format_safe_query_log` redacts `FROM SECRET` on `CreateEncryptionKey` /
//!    `RotateEncryptionKey` (including under `EXPLAIN`), and `redact_sql_secrets` handles
//!    backtick-quoted identifiers (`` `...` `` with `` `` `` escapes).
//! 8. [P1-8] Concurrent KMS DDL threads serialized via `kms_vault_lock` with unique temp
//!    filenames `kms/.tmp.named_keys.{pid}.{seq}.tae2` never corrupt `named_keys.tae2`.
//! 9. [P1-5 & P1-6] Cross-shard `raft_log_aad` rejects shard 0 -> shard 1 frame swaps;
//!    encrypted `owned_traces.state` contains zero plaintext trace IDs & binds `shard_id`;
//!    `compact_snapshot_io` refuses exporting `NamedKey`-encrypted custom tables unencrypted.
//! 10. [P1-9] `eval_lsm` caps `MAX_SST_META_BYTES = 64 MiB` (local & remote) and normalizes
//!     `active_kr = key_ring.filter(|k| k.has_master_key())` for vault-only `KeyRing`s.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftConfig};
use trajectdb::cluster::raft::{RaftNode, RaftRole};
use trajectdb::crypto::aead::{derive_key_from_secret, is_aead_envelope, CipherSuite, KeyRing};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{redact_sql_for_audit, DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::compactor::ManifestEvalSstEntry;
use trajectdb::storage::eval_lsm::{EvalLsmStore, EvalScoreFilter, EvalScoreGroupBy};
use trajectdb::storage::fulltext::FullTextIndex;
use trajectdb::storage::ivf_vector::{
    IvfBuildConfig, IvfQuantBits, IvfVectorIndex, IvfVectorItem,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::scrubber::scrub_directory_with_keyring;
use trajectdb::storage::vector::{DistanceMetric, HnswIndex};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_rt3_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_unit_vec(dim: usize, seed: u64) -> Vec<f32> {
    let mut v = Vec::with_capacity(dim);
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut norm_sq = 0.0f64;
    for _ in 0..dim {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let f = (((x >> 40) as f64) / ((1u64 << 24) as f64)) * 2.0 - 1.0;
        norm_sq += f * f;
        v.push(f as f32);
    }
    let inv = 1.0 / norm_sq.sqrt().max(1e-12);
    for slot in &mut v {
        *slot = ((*slot as f64) * inv) as f32;
    }
    v
}

fn make_span(tid: TraceId, text: &str, emb: Vec<f32>, ts: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        parent_span_id: None,
        name: "llm.completion".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: ts,
        end_ns: ts + 5_000_000,
        model: "claude-sonnet-4".into(),
        provider: "anthropic".into(),
        agent_name: "agent_rt3".into(),
        input_tokens: 32,
        output_tokens: 16,
        cost_usd: 0.001,
        input_messages: vec![ChatMessage {
            role: "user".into(),
            content: text.into(),
            name: None,
            tool_call_id: None,
            parts: None,
            tool_calls: Vec::new(),
        }],
        output_text: format!("answer: {text}"),
        conversation_id: "conv_rt3".into(),
        user_id: "user_rt3".into(),
        session_id: "sess_rt3".into(),
        generation_id: "gen_rt3".into(),
        embedding: Some(emb),
        ..Span::default()
    }
}

fn wait_single_node_leader(node: &MultiRaftClusterNode, shard_id: u32) {
    for _ in 0..150 {
        if let Ok(st) = node.shard_status(shard_id)
            && st.role == RaftRole::Leader
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("single-node MultiRaft shard {shard_id} failed to elect leader");
}

// ── 1. [P0-5] Pure In-RAM Secondary Index Encryption & Scrub (Zero `/tmp` Plaintext) ─────────

#[test]
fn test_p0_5_secondary_indexes_in_ram_roundtrip_and_zero_tmp_files() {
    // A. Direct pure in-RAM `to_bytes` / `from_bytes` on FullTextIndex & HnswIndex (with tombstones)
    let t1 = TraceId::new_random();
    let s1 = SpanId::new_random();
    let t2 = TraceId::new_random();
    let s2 = SpanId::new_random();

    let mut ft = FullTextIndex::new();
    ft.index_document(t1, s1, &["alphakeep111"], &[]);
    ft.index_document(t2, s2, &["omegatomb222"], &[]);
    assert!(ft.remove_document(t2, s2));
    let ft_bytes = ft.to_bytes().expect("FullTextIndex::to_bytes");
    let ft_re = FullTextIndex::from_bytes(&ft_bytes).expect("FullTextIndex::from_bytes");
    assert_eq!(ft_re.doc_count(), 1);
    assert_eq!(ft_re.search("alphakeep111", 5).len(), 1);
    assert!(ft_re.search("omegatomb222", 5).is_empty());

    let dim = 32usize;
    let v1 = make_unit_vec(dim, 101);
    let v2 = make_unit_vec(dim, 202);
    let mut hnsw = HnswIndex::new(dim, DistanceMetric::Cosine);
    hnsw.insert(t1, s1, &v1);
    hnsw.insert(t2, s2, &v2);
    assert!(hnsw.remove(t2, s2));
    let hnsw_bytes = hnsw.to_bytes().expect("HnswIndex::to_bytes");
    let hnsw_re = HnswIndex::from_bytes(&hnsw_bytes).expect("HnswIndex::from_bytes");
    assert_eq!(hnsw_re.len(), 1);
    let exact1 = hnsw_re
        .get_exact_vector_for_span(t1, s1)
        .expect("exact vector preserved across compacted to_bytes/from_bytes");
    assert_eq!(exact1, v1.as_slice());

    // B. Full encrypted TrajectDb flush -> scrub -> reopen with ZERO `/tmp/.trajectdb_*` files!
    let tmp = TempDirGuard::new("p0_5_inram");
    let data_dir = tmp.path().join("db");
    let kr = KeyRing::new(1, derive_key_from_secret("rt3-p0-5-master-key"));
    let now = now_unix_nanos();
    let tid = TraceId::new_random();
    let emb = make_unit_vec(dim, 505);

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(kr.clone());
        let db = TrajectDb::open(cfg).expect("open encrypted db");
        db.ingest_span(make_span(
            tid,
            "SECRET_CANARY_NO_TMP_INDEX_7711",
            emb.clone(),
            now,
        ))
        .expect("ingest span");
        db.flush().expect("flush encrypted secondary indexes");
    }

    // Verify encrypted on disk with ZERO plaintext canary
    let tidx_raw = fs::read(data_dir.join("indexes/fulltext.tidx")).expect("read fulltext.tidx");
    let thnsw_raw = fs::read(data_dir.join("indexes/vectors.thnsw")).expect("read vectors.thnsw");
    assert!(is_aead_envelope(&tidx_raw));
    assert!(is_aead_envelope(&thnsw_raw));
    assert!(!contains_subslice(
        &tidx_raw,
        b"SECRET_CANARY_NO_TMP_INDEX_7711"
    ));

    // Verify scrubber verifies both encrypted indexes cleanly in RAM
    let rep = scrub_directory_with_keyring(&data_dir, Some(kr.clone()));
    assert!(rep.is_healthy(), "scrub failed: {:?}", rep.corruptions_found);
    assert_eq!(rep.indexes_checked, 2);

    // Reopen and verify search results intact
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.vector_dim = dim;
        cfg.key_ring = Some(kr);
        let db = TrajectDb::open(cfg).expect("reopen encrypted db");
        let ft_hits = db
            .search_fulltext("SECRET_CANARY_NO_TMP_INDEX_7711", 5)
            .expect("search fulltext");
        assert_eq!(ft_hits.len(), 1);
        assert_eq!(ft_hits[0].doc_ref.trace_id, tid);
        let vh = db.search_vector_raw(&emb, 5).expect("search vector");
        assert_eq!(vh[0].trace_id, tid);
    }

    // Confirm zero leftover legacy `/tmp` scratch files exist for our process
    let pid_str = std::process::id().to_string();
    for entry in fs::read_dir(std::env::temp_dir()).expect("read temp_dir") {
        let name = entry.expect("entry").file_name().to_string_lossy().to_string();
        assert!(
            !(name.contains(&pid_str)
                && (name.starts_with(".trajectdb_ft_")
                    || name.starts_with(".trajectdb_hnsw_")
                    || name.starts_with(".trajectdb_scrub_"))),
            "unexpected plaintext secondary index scratch file in temp_dir: {name}"
        );
    }
}

// ── 2 & 3. [P0-6 + P1-7] All 5 TAE3 Cipher Suites on `.tivf`, Cross-Index AAD & Downgrade ───

#[test]
fn test_p0_6_and_p1_7_ivf_all_5_tae3_ciphers_cross_index_aad_and_downgrade_rejection() {
    let tmp = TempDirGuard::new("p0_6_p1_7_ivf");
    let dim = 64usize;
    let items: Vec<IvfVectorItem> = (0..64u64)
        .map(|i| IvfVectorItem {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            tenant_id: if i % 2 == 0 {
                "tenant_a".into()
            } else {
                "tenant_b".into()
            },
            vector: make_unit_vec(dim, 3000 + i),
        })
        .collect();

    let all_suites = [
        ("aes256gcm", CipherSuite::Aes256Gcm),
        ("xchacha20", CipherSuite::XChaCha20Poly1305),
        ("cascade", CipherSuite::CascadeAes256GcmXChaCha20),
        ("siv", CipherSuite::SivXChaCha20Blake3),
        ("apple_dp", CipherSuite::AppleDataProtectionHybrid),
    ];

    // Part A: ALL 5 TAE3 cipher suites build + local reopen + remote ObjectStore reopen + search!
    for (suite_idx, (sname, suite)) in all_suites.iter().enumerate() {
        let kr = KeyRing::new(1, derive_key_from_secret(&format!("rt3-ivf-{sname}")))
            .with_cipher_suite(*suite);
        let wrong_kr = KeyRing::new(1, derive_key_from_secret("rt3-ivf-wrong"))
            .with_cipher_suite(*suite);

        for (blabel, bits) in [("tiv1_b1", IvfQuantBits::Bits1), ("tiv2_b4", IvfQuantBits::Bits4)] {
            let path = tmp.path().join(format!("{sname}_{blabel}.tivf"));
            let cfg = IvfBuildConfig {
                dim,
                metric: DistanceMetric::Cosine,
                nlist: 4,
                kmeans_iters: 5,
                store_exact_f32: true,
                seed: 100 + suite_idx as u64,
                ..IvfBuildConfig::default()
            }
            .with_quant_bits(bits)
            .with_key_ring(kr.clone());

            let built = IvfVectorIndex::build_and_save(&items, &cfg, &path)
                .unwrap_or_else(|e| panic!("build {sname}/{blabel} failed: {e}"));
            assert!(built.is_encrypted());

            let reopened = IvfVectorIndex::open_with_keyring(&path, Some(kr.clone()))
                .unwrap_or_else(|e| panic!("reopen {sname}/{blabel} failed: {e}"));
            let (hits, _) = reopened
                .search_with_stats(&items[0].vector, 3, 4, Some("tenant_a"))
                .unwrap_or_else(|e| panic!("search {sname}/{blabel} failed: {e}"));
            assert_eq!(hits[0].trace_id, items[0].trace_id);

            // Remote ObjectStore roundtrip
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let rkey = format!("ivf/{sname}_{blabel}.tivf");
            let fsize = IvfVectorIndex::publish_file_to_object_store(&path, store.as_ref(), &rkey)
                .expect("publish ivf");
            let remote = IvfVectorIndex::open_remote_with_keyring(
                &rkey,
                fsize,
                Arc::clone(&store),
                Some(kr.clone()),
            )
            .unwrap_or_else(|e| panic!("remote open {sname}/{blabel} failed: {e}"));
            let (rhits, _) = remote
                .search_with_stats(&items[0].vector, 3, 4, Some("tenant_a"))
                .expect("remote search");
            assert_eq!(rhits[0].trace_id, items[0].trace_id);

            // Fail closed with missing key or wrong key
            assert!(IvfVectorIndex::open_local(&path).is_err());
            assert!(IvfVectorIndex::open_with_keyring(&path, Some(wrong_kr.clone())).is_err());
        }
    }

    // Part B: Cross-index block swap MUST FAIL CLOSED due to structural AAD binding!
    let shared_kr = KeyRing::new(1, derive_key_from_secret("rt3-ivf-cross-aad"))
        .with_cipher_suite(CipherSuite::CascadeAes256GcmXChaCha20);
    let path_a = tmp.path().join("idx_a.tivf");
    let path_b = tmp.path().join("idx_b.tivf");
    let cfg_a = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 4,
        store_exact_f32: false,
        seed: 11,
        ..IvfBuildConfig::default()
    }
    .with_quant_bits(IvfQuantBits::Bits4)
    .with_key_ring(shared_kr.clone());
    let cfg_b = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 4,
        store_exact_f32: false,
        seed: 22,
        ..IvfBuildConfig::default()
    }
    .with_quant_bits(IvfQuantBits::Bits4)
    .with_key_ring(shared_kr.clone());
    let _ = IvfVectorIndex::build_and_save(&items[..48], &cfg_a, &path_a).expect("build idx_a");
    let _ = IvfVectorIndex::build_and_save(&items[..64], &cfg_b, &path_b).expect("build idx_b");

    let raw_a = fs::read(&path_a).expect("read idx_a");
    let raw_b = fs::read(&path_b).expect("read idx_b");

    // Extract cluster 0's RaBitQ block from idx_b and splice it into idx_a (recomputing ALL CRCs!)
    let dir_off_a = u64::from_le_bytes(raw_a[40..48].try_into().unwrap()) as usize;
    let post_off_a = u64::from_le_bytes(raw_a[48..56].try_into().unwrap()) as usize;
    let dir_off_b = u64::from_le_bytes(raw_b[40..48].try_into().unwrap()) as usize;

    // ClusterDirEntry layout (56B): [0..4]=count, [4..12]=rabitq_off, [12..16]=rabitq_len, ..., [40..44]=rabitq_crc
    let rq_off_b = u64::from_le_bytes(raw_b[dir_off_b + 4..dir_off_b + 12].try_into().unwrap()) as usize;
    let rq_len_b = u32::from_le_bytes(raw_b[dir_off_b + 12..dir_off_b + 16].try_into().unwrap()) as usize;
    let b_block = &raw_b[rq_off_b..rq_off_b + rq_len_b];
    let b_block_crc = crc32c(b_block);

    let mut spliced = raw_a[..raw_a.len() - 8].to_vec();
    let new_rq_off = spliced.len() as u64;
    spliced.extend_from_slice(b_block);
    // Patch cluster 0 directory entry in spliced header to point to appended idx_b block with valid CRC!
    spliced[dir_off_a + 4..dir_off_a + 12].copy_from_slice(&new_rq_off.to_le_bytes());
    spliced[dir_off_a + 12..dir_off_a + 16].copy_from_slice(&(rq_len_b as u32).to_le_bytes());
    spliced[dir_off_a + 40..dir_off_a + 44].copy_from_slice(&b_block_crc.to_le_bytes());
    // Recompute trailer meta_crc + trailing magic so CRC32C passes 100%
    let meta_crc = crc32c(&spliced[..post_off_a]);
    spliced.extend_from_slice(&meta_crc.to_le_bytes());
    spliced.extend_from_slice(&raw_a[raw_a.len() - 4..]);

    let spliced_path = tmp.path().join("spliced_cross_idx.tivf");
    fs::write(&spliced_path, &spliced).expect("write spliced tivf");
    let spliced_idx = IvfVectorIndex::open_with_keyring(&spliced_path, Some(shared_kr.clone()))
        .expect("header still valid before cluster fetch");
    assert!(
        spliced_idx
            .search_with_stats(&items[0].vector, 4, 4, None)
            .is_err(),
        "spliced cluster block from another .tivf index MUST fail AEAD auth via cross-index AAD!"
    );

    // Also test splicing idx_b's encrypted centroids into idx_a (recomputing header & meta CRC!)
    let c_off_a = u64::from_le_bytes(raw_a[32..40].try_into().unwrap()) as usize;
    let c_off_b = u64::from_le_bytes(raw_b[32..40].try_into().unwrap()) as usize;
    let c_blob_b = &raw_b[c_off_b..dir_off_b];
    assert_eq!(c_blob_b.len(), dir_off_a - c_off_a);
    let mut spliced_c = raw_a.clone();
    spliced_c[c_off_a..dir_off_a].copy_from_slice(c_blob_b);
    let new_c_meta_crc = crc32c(&spliced_c[..post_off_a]);
    let clen = spliced_c.len();
    spliced_c[clen - 8..clen - 4].copy_from_slice(&new_c_meta_crc.to_le_bytes());
    let spliced_c_path = tmp.path().join("spliced_centroids.tivf");
    fs::write(&spliced_c_path, &spliced_c).expect("write spliced centroids");
    assert!(
        IvfVectorIndex::open_with_keyring(&spliced_c_path, Some(shared_kr.clone())).is_err(),
        "spliced centroids from another .tivf index MUST fail AEAD auth via cross-index AAD!"
    );

    // Part C: Plaintext downgrade rejection (local AND remote) whenever active master KeyRing is set!
    let plain_path = tmp.path().join("plain_downgrade.tivf");
    let plain_cfg = IvfBuildConfig {
        dim,
        metric: DistanceMetric::Cosine,
        nlist: 4,
        kmeans_iters: 4,
        store_exact_f32: false,
        seed: 7,
        ..IvfBuildConfig::default()
    };
    let _ = IvfVectorIndex::build_and_save(&items, &plain_cfg, &plain_path).expect("build plain");
    assert!(IvfVectorIndex::open_local(&plain_path).is_ok());
    // Vault-only KeyRing (no master key) still opens plaintext cleanly
    let vault_only = KeyRing::new_named_vault_only();
    assert!(IvfVectorIndex::open_with_keyring(&plain_path, Some(vault_only)).is_ok());
    // Active master KeyRing MUST reject plaintext `.tivf`!
    assert!(
        IvfVectorIndex::open_with_keyring(&plain_path, Some(shared_kr.clone())).is_err(),
        "local plaintext .tivf MUST be rejected when active master KeyRing is configured"
    );
    let pstore: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let pfsize = IvfVectorIndex::publish_file_to_object_store(&plain_path, pstore.as_ref(), "p.tivf")
        .expect("publish plain");
    assert!(
        IvfVectorIndex::open_remote_with_keyring("p.tivf", pfsize, pstore, Some(shared_kr))
            .is_err(),
        "remote plaintext .tivf MUST be rejected when active master KeyRing is configured"
    );
}

// ── 4. [P0-7] Static `config.encryption_key` Canonicalization ────────────────────────────────

#[test]
fn test_p0_7_static_encryption_key_canonicalized_for_kms_shred_and_spill() {
    let tmp = TempDirGuard::new("p0_7_static_key");
    let data_dir = tmp.path().join("db");
    let master_key = derive_key_from_secret("rt3-p0-7-static-encryption-key");

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.encryption_key = Some(master_key);
        cfg.key_ring = None;
        cfg.query_spill_threshold_bytes = Some(1024);
        let db = TrajectDb::open(cfg).expect("open db with static encryption_key");

        // Verify `default_query_ctx` receives the canonical spill KeyRing!
        let qctx = db.default_query_ctx(None);
        assert!(
            qctx.spill_key_ring
                .as_ref()
                .is_some_and(|kr| kr.has_master_key()),
            "default_query_ctx must propagate canonical spill_key_ring when using static encryption_key"
        );

        // Register named KMS key + create table with ENCRYPTED WITH KEY + insert & query
        db.query("CREATE ENCRYPTION KEY static_pii FROM SECRET 'static-pii-passphrase'")
            .expect("create named key under static encryption_key");
        db.query(
            "CREATE TABLE secret_notes (id UInt64, note String ENCRYPTED WITH KEY 'static_pii') \
             ENGINE = MergeTree() ORDER BY id",
        )
        .expect("create encrypted table");
        db.query("INSERT INTO secret_notes (id, note) VALUES (1, 'CANARY_STATIC_KEY_9911')")
            .expect("insert secret row");
        db.custom_tables()
            .flush_table("secret_notes")
            .expect("flush secret_notes");

        let res = db
            .query("SELECT id, note FROM secret_notes ORDER BY id")
            .expect("select under static encryption_key");
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][1].as_str(), Some("CANARY_STATIC_KEY_9911"));

        // Verify `kms/named_keys.tae2` was persisted!
        let vault_path = data_dir.join("kms").join("named_keys.tae2");
        assert!(vault_path.exists(), "kms/named_keys.tae2 must exist");
        assert!(is_aead_envelope(&fs::read(&vault_path).unwrap()));

        // Execute an ORDER BY query that exercises the spill-enabled query context cleanly
        for i in 2..=32u64 {
            db.query(&format!(
                "INSERT INTO secret_notes (id, note) VALUES ({i}, 'payload_{i:04}_padding_aaaaaaaaaaaa')"
            ))
            .expect("insert spill row");
        }
        let sorted = db
            .query("SELECT id, note FROM secret_notes ORDER BY note DESC, id ASC")
            .expect("spilling ORDER BY under static encryption_key must succeed");
        assert_eq!(sorted.rows.len(), 32);
        db.custom_tables()
            .flush_table("secret_notes")
            .expect("flush secret_notes before restart");
    }

    // Restart using ONLY static `config.encryption_key` -> named key & rows must reload seamlessly!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.encryption_key = Some(master_key);
        cfg.key_ring = None;
        let db = TrajectDb::open(cfg).expect("reopen db with static encryption_key");
        let keys = db.list_named_encryption_keys().expect("list keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "static_pii");
        let res = db
            .query("SELECT note FROM secret_notes WHERE id = 1")
            .expect("query after restart");
        assert_eq!(res.rows[0][0].as_str(), Some("CANARY_STATIC_KEY_9911"));

        // SHRED under static `config.encryption_key` must actually remove from canonical KeyRing + disk!
        db.query("SHRED ENCRYPTION KEY static_pii")
            .expect("shred named key");
        assert!(db.list_named_encryption_keys().unwrap().is_empty());
        assert!(
            db.query("SELECT note FROM secret_notes WHERE id = 1")
                .is_err(),
            "post-shred SELECT must fail closed"
        );
    }

    // Reopen again -> shredded key remains gone!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.encryption_key = Some(master_key);
        let db = TrajectDb::open(cfg).expect("reopen after shred");
        assert!(db.list_named_encryption_keys().unwrap().is_empty());
    }
}

// ── 5. [P0-8] `rotate_encryption_key` Preserves Vault-Only Named Keys ────────────────────────

#[test]
fn test_p0_8_vault_only_preexisting_keys_upgrade_via_rotate_encryption_key() {
    let tmp = TempDirGuard::new("p0_8_vault_upgrade");
    let data_dir = tmp.path().join("db");
    let master_k1 = derive_key_from_secret("rt3-p0-8-upgrade-master");
    let named_k1 = [0x51u8; 32];
    let named_k2 = [0x52u8; 32];

    {
        // Open with a pre-populated vault-only KeyRing (no master key) to directly exercise
        // the `rotate_encryption_key` upgrade path (`existing.restore_master_key(...)`).
        let vault = KeyRing::new_named_vault_only();
        vault
            .register_named_key_with_cipher("up_k1", named_k1, CipherSuite::XChaCha20Poly1305)
            .expect("register up_k1 in vault");
        vault
            .register_named_key_with_cipher("up_k2", named_k2, CipherSuite::SivXChaCha20Blake3)
            .expect("register up_k2 in vault");
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(vault);
        let db = TrajectDb::open(cfg).expect("open with vault-only key ring");
        assert!(!db.has_key_ring());

        // Upgrade to whole-DB TDE via `rotate_encryption_key` -> MUST preserve both pre-existing
        // vault named keys AND seal them into `kms/named_keys.tae2`!
        db.rotate_encryption_key(1, master_k1)
            .expect("upgrade vault-only ring to master TDE");
        assert!(db.has_key_ring());

        let names: Vec<String> = db
            .list_named_encryption_keys()
            .expect("list keys after upgrade")
            .into_iter()
            .map(|k| k.name)
            .collect();
        assert!(names.contains(&"up_k1".to_string()), "up_k1 lost on upgrade: {names:?}");
        assert!(names.contains(&"up_k2".to_string()), "up_k2 lost on upgrade: {names:?}");

        let vault_path = data_dir.join("kms").join("named_keys.tae2");
        assert!(vault_path.exists(), "named_keys.tae2 must be sealed on upgrade");
        assert!(is_aead_envelope(&fs::read(&vault_path).unwrap()));

        db.query(
            "CREATE TABLE up_tbl (id UInt64, secret String ENCRYPTED WITH KEY 'up_k1') \
             ENGINE = MergeTree() ORDER BY id",
        )
        .expect("create up_tbl using preserved key");
        db.query("INSERT INTO up_tbl (id, secret) VALUES (1, 'UPGRADED_VAULT_SECRET')")
            .expect("insert up_tbl");
        db.custom_tables().flush_table("up_tbl").expect("flush up_tbl");
    }

    // Reopen with ONLY master_k1 -> upgraded named keys & encrypted column must survive!
    let mut cfg2 = DbConfig::new(&data_dir);
    cfg2.key_ring = Some(KeyRing::new(1, master_k1));
    let db2 = TrajectDb::open(cfg2).expect("reopen upgraded db");
    let res = db2
        .query("SELECT secret FROM up_tbl WHERE id = 1")
        .expect("read up_tbl after reopen");
    assert_eq!(res.rows[0][0].as_str(), Some("UPGRADED_VAULT_SECRET"));
    let names2: Vec<String> = db2
        .list_named_encryption_keys()
        .expect("list keys after reopen")
        .into_iter()
        .map(|k| k.name)
        .collect();
    assert!(names2.contains(&"up_k1".to_string()));
    assert!(names2.contains(&"up_k2".to_string()));
}

#[test]
fn test_p0_8_rotate_encryption_key_preserves_vault_only_named_keys() {
    let tmp = TempDirGuard::new("p0_8_vault_rotate");
    let data_dir = tmp.path().join("db");
    let master_k1 = derive_key_from_secret("rt3-p0-8-new-master");
    let named_k1 = [0x41u8; 32];
    let named_k2 = [0x42u8; 32];

    {
        // Open WITHOUT any master key: creating named KMS keys MUST fail closed (`TRA-16`)
        // so encrypted columns can never be silently lost on restart.
        let cfg = DbConfig::new(&data_dir);
        let db = TrajectDb::open(cfg).expect("open plaintext db");
        assert!(!db.has_key_ring());

        assert!(
            matches!(
                db.create_named_encryption_key_with_cipher(
                    "vault_k1",
                    named_k1,
                    CipherSuite::XChaCha20Poly1305,
                ),
                Err(DbError::PermissionDenied(_))
            ),
            "creating named key without master KeyRing must fail closed (TRA-16)"
        );

        // Upgrade/enable master encryption via `rotate_encryption_key`!
        db.rotate_encryption_key(1, master_k1)
            .expect("rotate_encryption_key on plaintext db");
        assert!(db.has_key_ring());

        // Now named keys are accepted and immediately sealed to `kms/named_keys.tae2`!
        db.create_named_encryption_key_with_cipher("vault_k1", named_k1, CipherSuite::XChaCha20Poly1305)
            .expect("create vault_k1");
        db.create_named_encryption_key_with_cipher("vault_k2", named_k2, CipherSuite::SivXChaCha20Blake3)
            .expect("create vault_k2");

        db.query(
            "CREATE TABLE vault_tbl (id UInt64, secret String ENCRYPTED WITH KEY 'vault_k1') \
             ENGINE = MergeTree() ORDER BY id",
        )
        .expect("create vault_tbl");
        db.query("INSERT INTO vault_tbl (id, secret) VALUES (1, 'VAULT_ONLY_SURVIVES_ROTATE')")
            .expect("insert row");
        db.custom_tables()
            .flush_table("vault_tbl")
            .expect("flush vault_tbl");

        // Named keys MUST be present in RAM AND immediately persisted to `named_keys.tae2`!
        let keys = db.list_named_encryption_keys().expect("list keys");
        let names: Vec<&str> = keys.iter().map(|k| k.name.as_str()).collect();
        assert!(names.contains(&"vault_k1"), "vault_k1 must be preserved: {names:?}");
        assert!(names.contains(&"vault_k2"), "vault_k2 must be preserved: {names:?}");

        let vault_path = data_dir.join("kms").join("named_keys.tae2");
        assert!(
            vault_path.exists(),
            "named keys must be immediately persisted to kms/named_keys.tae2"
        );
        assert!(is_aead_envelope(&fs::read(&vault_path).unwrap()));

        // Existing encrypted column remains 100% readable!
        let res = db
            .query("SELECT secret FROM vault_tbl WHERE id = 1")
            .expect("read encrypted column after master rotate");
        assert_eq!(res.rows[0][0].as_str(), Some("VAULT_ONLY_SURVIVES_ROTATE"));
    }

    // Reopen with master_k1 -> both vault keys & encrypted rows are restored!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(1, master_k1));
        let db = TrajectDb::open(cfg).expect("reopen upgraded db");
        let keys = db.list_named_encryption_keys().expect("list restored keys");
        assert_eq!(keys.len(), 2);
        let res = db
            .query("SELECT secret FROM vault_tbl WHERE id = 1")
            .expect("read encrypted column after restart");
        assert_eq!(res.rows[0][0].as_str(), Some("VAULT_ONLY_SURVIVES_ROTATE"));
    }
}

// ── 6. [P0-9] `shred_named_encryption_key` Immediately Clears `query_cache` ──────────────────

#[test]
fn test_p0_9_shred_named_key_immediately_invalidates_and_clears_query_cache() {
    let tmp = TempDirGuard::new("p0_9_shred_cache");
    let data_dir = tmp.path().join("db");
    let mut cfg = DbConfig::new(&data_dir);
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("rt3-p0-9-master")));
    cfg.enable_query_cache = true;
    cfg.query_cache_capacity = 64;
    let db = TrajectDb::open(cfg).expect("open db");

    db.create_named_encryption_key("pii_cache_key", [0x55u8; 32])
        .expect("create named key");
    db.query(
        "CREATE TABLE pii_cache_tbl (id UInt64, ssn String ENCRYPTED WITH KEY 'pii_cache_key') \
         ENGINE = MergeTree() ORDER BY id",
    )
    .expect("create table");
    db.query("INSERT INTO pii_cache_tbl (id, ssn) VALUES (1, 'SSN-999-88-7777')")
        .expect("insert pii row");
    db.custom_tables()
        .flush_table("pii_cache_tbl")
        .expect("flush pii table to encrypted .ctseg");

    let sql = "SELECT id, ssn FROM pii_cache_tbl ORDER BY id";
    let r1 = db.query(sql).expect("first SELECT populates query_cache");
    assert_eq!(r1.rows[0][1].as_str(), Some("SSN-999-88-7777"));
    let hits_before = db.stats().expect("stats").query_cache_hits;
    let r2 = db.query(sql).expect("second SELECT hits query_cache");
    assert_eq!(r2.rows[0][1].as_str(), Some("SSN-999-88-7777"));
    let hits_after_warm = db.stats().expect("stats").query_cache_hits;
    assert!(
        hits_after_warm > hits_before,
        "expected query_cache hit before SHRED ({hits_after_warm} > {hits_before})"
    );

    // Shred the key!
    assert!(db
        .shred_named_encryption_key("pii_cache_key")
        .expect("shred key"));

    // Repeating the EXACT same SELECT MUST fail closed — NEVER serve cached plaintext PII!
    let r3 = db.query(sql);
    assert!(
        r3.is_err(),
        "post-SHRED SELECT must fail closed instead of serving cached query_cache plaintext! got: {r3:?}"
    );
    assert_eq!(
        db.stats().expect("stats").query_cache_hits,
        hits_after_warm,
        "query_cache_hits must NOT increment after SHRED"
    );
}

// ── 7. [P0-10] `format_safe_query_log` & Backtick Lexer Fix in `redact_sql_secrets` ──────────

#[test]
fn test_p0_10_redact_from_secret_and_backtick_lexer_desync() {
    // Part A: Direct unit verification of `redact_sql_for_audit` (which calls `redact_sql_secrets`)
    let cases = [
        (
            "CREATE ENCRYPTION KEY k1 FROM SECRET `top-secret-bt-1`",
            "top-secret-bt-1",
        ),
        (
            "CREATE ENCRYPTION KEY k2 FROM `SECRET` 'top-secret-bt-2'",
            "top-secret-bt-2",
        ),
        (
            "CREATE ENCRYPTION KEY k3 FROM `SECRET` `escaped``bt-secret-3`",
            "bt-secret-3",
        ),
        (
            "ROTATE ENCRYPTION KEY k1 FROM SECRET `rot-secret-bt-4`",
            "rot-secret-bt-4",
        ),
        (
            "CREATE ROLE bob `API_KEY` `sk-backtick-5`",
            "sk-backtick-5",
        ),
    ];
    for (raw, leaked_needle) in cases {
        let redacted = redact_sql_for_audit(raw);
        assert!(
            !redacted.contains(leaked_needle),
            "redact_sql_for_audit leaked '{leaked_needle}' in: {redacted}"
        );
        assert!(
            redacted.contains("***REDACTED***"),
            "expected ***REDACTED*** marker in: {redacted}"
        );
    }

    // Part B: End-to-end execution + `recent_queries()` (`query_log`) & audit log inspection
    let tmp = TempDirGuard::new("p0_10_query_log");
    let mut cfg = DbConfig::new(tmp.path().join("db"));
    cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("rt3-p0-10-master")));
    let db = TrajectDb::open(cfg).expect("open db");

    // Backtick-quoted keywords (e.g. ``FROM `SECRET` ``) are lexed as `Token::QuotedIdent`,
    // so the parser rejects them cleanly instead of treating a quoted identifier as keyword
    // `SECRET`. Both `redact_sql_for_audit` and the engine's error/audit paths must still
    // keep the secret out of error messages, `query_log`, and SIEM audit logs.
    let rejected_backtick_kw_sql =
        "CREATE ENCRYPTION KEY log_k3 FROM `SECRET` 'PASS_CANARY_GAMMA_3'";
    let rejected_redacted = redact_sql_for_audit(rejected_backtick_kw_sql);
    assert!(
        !rejected_redacted.contains("PASS_CANARY_GAMMA_3"),
        "redact_sql_for_audit unexpectedly retained secret from rejected query: {rejected_redacted}"
    );
    assert!(
        rejected_redacted.contains("***REDACTED***"),
        "expected ***REDACTED*** marker for rejected query: {rejected_redacted}"
    );
    let parse_err = db
        .query(rejected_backtick_kw_sql)
        .expect_err("backtick-quoted `SECRET` keyword must be rejected at parse time");
    match &parse_err {
        DbError::QueryParse(msg) => {
            assert!(
                !msg.contains("PASS_CANARY_GAMMA_3"),
                "parse error unexpectedly exposed secret: {msg}"
            );
        }
        other => panic!("expected DbError::QueryParse for backtick-quoted `SECRET`, got {other:?}"),
    }
    let pre_entries = db
        .recent_queries(64)
        .expect("recent_queries after parse error");
    for entry in &pre_entries {
        assert!(
            !entry.sql.contains("PASS_CANARY_GAMMA_3"),
            "query_log unexpectedly contained secret from rejected query: {}",
            entry.sql
        );
    }
    let pre_audit = db
        .audit_logger()
        .query_logs(64, Some("sql.query"))
        .expect("audit query_logs after parse error");
    assert!(
        pre_audit
            .iter()
            .any(|ev| ev.outcome == "error" && ev.resource == "[UNPARSEABLE SQL REDACTED]"),
        "expected redacted unparseable-SQL audit entry, got: {pre_audit:?}"
    );
    for ev in &pre_audit {
        assert!(
            !ev.resource.contains("PASS_CANARY_GAMMA_3"),
            "audit log unexpectedly contained secret from rejected query: {}",
            ev.resource
        );
    }

    let live_queries = [
        (
            "CREATE ENCRYPTION KEY log_k1 USING CIPHER 'xchacha20' FROM SECRET 'PASS_CANARY_ALPHA_1'",
            "PASS_CANARY_ALPHA_1",
        ),
        (
            "CREATE ENCRYPTION KEY log_k2 FROM SECRET `PASS_CANARY_BETA_2`",
            "PASS_CANARY_BETA_2",
        ),
        (
            "CREATE ENCRYPTION KEY log_k3 FROM SECRET 'PASS_CANARY_GAMMA_3'",
            "PASS_CANARY_GAMMA_3",
        ),
        (
            "ROTATE ENCRYPTION KEY log_k1 FROM SECRET 'PASS_CANARY_DELTA_4'",
            "PASS_CANARY_DELTA_4",
        ),
        (
            "EXPLAIN CREATE ENCRYPTION KEY log_k4 FROM SECRET 'PASS_CANARY_EPSILON_5'",
            "PASS_CANARY_EPSILON_5",
        ),
    ];
    for (sql, _) in &live_queries {
        db.query(sql)
            .unwrap_or_else(|e| panic!("query failed `{sql}`: {e}"));
    }

    let entries = db.recent_queries(64).expect("recent_queries");
    assert!(entries.len() >= live_queries.len());
    for entry in &entries {
        for (_, needle) in &live_queries {
            assert!(
                !entry.sql.contains(needle),
                "query_log LEAKED secret '{needle}' in entry: {}",
                entry.sql
            );
        }
    }
    let redacted_count = entries
        .iter()
        .filter(|e| e.sql.contains("FROM SECRET '***REDACTED***'"))
        .count();
    assert!(
        redacted_count >= 5,
        "expected >= 5 AST-redacted FROM SECRET entries in query_log, found {redacted_count}: {:?}",
        entries.iter().map(|e| &e.sql).collect::<Vec<_>>()
    );

    let audit_events = db
        .audit_logger()
        .query_logs(64, None)
        .expect("audit query_logs");
    for ev in &audit_events {
        for (_, needle) in &live_queries {
            assert!(
                !ev.resource.contains(needle),
                "audit log unexpectedly contained secret '{needle}' in entry: {}",
                ev.resource
            );
        }
    }
}

// ── 8. [P1-8] Concurrent KMS DDL Serialization & Unique Temp Filename ────────────────────────

#[test]
fn test_p1_8_concurrent_kms_ddl_serializes_without_corrupting_vault() {
    let tmp = TempDirGuard::new("p1_8_concurrent_kms");
    let data_dir = tmp.path().join("db");
    let master_key = derive_key_from_secret("rt3-p1-8-master");

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = Arc::new(TrajectDb::open(cfg).expect("open db"));

        let mut handles = Vec::new();
        for t in 0..8usize {
            let db_c = Arc::clone(&db);
            handles.push(std::thread::spawn(move || {
                for j in 0..5usize {
                    let keep_name = format!("t{t}_keep_{j}");
                    let drop_name = format!("t{t}_drop_{j}");
                    let k1 = derive_key_from_secret(&format!("{keep_name}:v1"));
                    let k2 = derive_key_from_secret(&format!("{keep_name}:v2"));
                    let kd = derive_key_from_secret(&format!("{drop_name}:v1"));

                    assert_eq!(
                        db_c.create_named_encryption_key(&keep_name, k1)
                            .expect("create keep"),
                        1
                    );
                    assert_eq!(
                        db_c.rotate_named_encryption_key(&keep_name, k2)
                            .expect("rotate keep"),
                        2
                    );
                    assert_eq!(
                        db_c.create_named_encryption_key(&drop_name, kd)
                            .expect("create drop"),
                        1
                    );
                    assert!(db_c
                        .shred_named_encryption_key(&drop_name)
                        .expect("shred drop"));
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
    }

    // Verify no stale `.tmp.named_keys.*` files remain in `kms/`
    let kms_dir = data_dir.join("kms");
    for entry in fs::read_dir(&kms_dir).expect("read kms dir") {
        let fname = entry.expect("entry").file_name().to_string_lossy().to_string();
        assert!(
            !fname.starts_with(".tmp.named_keys."),
            "lingering temp vault file: {fname}"
        );
    }

    // Restart and verify EXACT surviving 40 keys (8*5) with active_kid=2 and 0 shredded keys!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).expect("reopen db after concurrent KMS DDL");
        let keys = db.list_named_encryption_keys().expect("list restored keys");
        assert_eq!(keys.len(), 40, "expected exact 40 surviving keys");
        for k in &keys {
            assert!(k.name.contains("_keep_"), "unexpected key survived: {}", k.name);
            assert_eq!(k.active_kid, 2, "key {} should have active_kid=2", k.name);
            assert_eq!(k.key_count, 2);
        }
    }
}

// ── 9. [P1-5 & P1-6] Cross-Shard `raft_log_aad`, Encrypted `owned_traces.state`, NamedKey Snap

#[test]
fn test_p1_5_and_p1_6_raft_cross_shard_aad_encrypted_owned_traces_and_named_key_snap_refusal() {
    let tmp = TempDirGuard::new("p1_5_p1_6_raft");
    let kr = KeyRing::new(1, derive_key_from_secret("rt3-p1-5-raft-key"));
    let dim = 32usize;
    let now = now_unix_nanos();

    // Part A [P1-5]: Cross-shard `raft_log_aad` rejects swapping shard 0 log into shard 1 on same node_id!
    let s0_dir = tmp.path().join("raft_s0");
    let s1_dir = tmp.path().join("raft_s1");
    {
        let mut n0 =
            RaftNode::open_with_keyring_and_shard(1, 0, vec![], Some(s0_dir.clone()), Some(kr.clone()))
                .expect("open shard 0 RaftNode");
        let _ = n0.start_election().expect("elect self");
        n0.propose(b"shard0-sensitive-cmd".to_vec())
            .expect("propose on shard 0");
    }
    fs::create_dir_all(&s1_dir).expect("mkdir s1");
    fs::copy(s0_dir.join("raft_log.bin"), s1_dir.join("raft_log.bin")).expect("copy log");
    fs::copy(s0_dir.join("raft_meta.state"), s1_dir.join("raft_meta.state")).expect("copy meta");
    // Reopening as shard 0 succeeds
    assert!(
        RaftNode::open_with_keyring_and_shard(1, 0, vec![], Some(s0_dir), Some(kr.clone())).is_ok()
    );
    // Reopening the exact swapped files as shard 1 on the SAME node_id=1 MUST FAIL CLOSED!
    assert!(
        RaftNode::open_with_keyring_and_shard(1, 1, vec![], Some(s1_dir), Some(kr.clone())).is_err(),
        "swapping shard 0 raft_log.bin into shard 1 on same node_id MUST fail AEAD auth!"
    );

    // Part B [P1-6a]: Encrypted `owned_traces.state` (0 plaintext trace IDs, tamper & cross-shard fail closed)
    let mr_dir = tmp.path().join("mr_enc");
    let mr_db_dir = tmp.path().join("mr_enc_db");
    let canary_tid = TraceId([
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ]);
    let canary_hex_low = canary_tid.to_hex();
    let canary_hex_up = canary_hex_low.to_ascii_uppercase();
    let owned_state_path = mr_dir.join("multi_raft").join("shard_0").join("owned_traces.state");

    {
        let mut db_cfg = DbConfig::new(&mr_db_dir);
        db_cfg.vector_dim = dim;
        db_cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open enc db"));

        let mr_cfg = MultiRaftConfig::new(1, "127.0.0.1:0", &mr_dir)
            .with_snapshot_interval_entries(0)
            .with_key_ring(kr.clone());
        let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn mr node");
        node.add_shard(0, HashMap::new(), Arc::clone(&db), None)
            .expect("add shard 0");
        wait_single_node_leader(&node, 0);

        node.propose_span_batch_quorum(
            0,
            vec![make_span(canary_tid, "owned-trace-canary", make_unit_vec(dim, 1), now)],
            Duration::from_secs(5),
        )
        .expect("propose span");

        // Immediately after apply (EVEN BEFORE snapshot compaction!), owned_traces.state MUST be encrypted!
        let before_snap = fs::read(&owned_state_path).expect("read owned_traces.state pre-snap");
        assert!(
            is_aead_envelope(&before_snap),
            "owned_traces.state must be AEAD-encrypted immediately after apply_committed"
        );
        assert!(!contains_subslice(&before_snap, canary_hex_low.as_bytes()));
        assert!(!contains_subslice(&before_snap, canary_hex_up.as_bytes()));

        node.force_compact_snapshot(0).expect("compact snapshot");
        let after_snap = fs::read(&owned_state_path).expect("read owned_traces.state post-snap");
        assert!(
            is_aead_envelope(&after_snap),
            "owned_traces.state must remain AEAD-encrypted after snapshot compaction"
        );
        assert!(!contains_subslice(&after_snap, canary_hex_low.as_bytes()));
        assert!(!contains_subslice(&after_snap, canary_hex_up.as_bytes()));
        node.stop();
    }

    // Tamper 1 bit in owned_traces.state -> reopen MUST fail closed!
    {
        let tamper_dir = tmp.path().join("mr_owned_tamper");
        let tamper_s0 = tamper_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&tamper_s0).unwrap();
        for ent in fs::read_dir(mr_dir.join("multi_raft").join("shard_0")).unwrap() {
            let p = ent.unwrap().path();
            if p.is_file() {
                fs::copy(&p, tamper_s0.join(p.file_name().unwrap())).unwrap();
            }
        }
        let tp = tamper_s0.join("owned_traces.state");
        let mut raw = fs::read(&tp).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0x01;
        fs::write(&tp, &raw).unwrap();

        let mut db_cfg = DbConfig::new(&mr_db_dir);
        db_cfg.vector_dim = dim;
        db_cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(db_cfg).expect("reopen db"));
        let mr_cfg = MultiRaftConfig::new(1, "127.0.0.1:0", &tamper_dir).with_key_ring(kr.clone());
        let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn");
        assert!(
            node.add_shard(0, HashMap::new(), Arc::clone(&db), None)
                .is_err(),
            "1-bit tamper in encrypted owned_traces.state MUST fail closed"
        );
        node.stop();

        // Plaintext downgrade on owned_traces.state MUST fail closed!
        fs::write(&tp, format!("{canary_hex_low}\n")).unwrap();
        let mr_cfg2 = MultiRaftConfig::new(1, "127.0.0.1:0", &tamper_dir).with_key_ring(kr.clone());
        let node2 = MultiRaftClusterNode::spawn(mr_cfg2).expect("spawn");
        assert!(
            node2
                .add_shard(0, HashMap::new(), Arc::clone(&db), None)
                .is_err(),
            "plaintext downgrade on owned_traces.state MUST fail closed when master KeyRing is set"
        );
        node2.stop();

        // Cross-shard swap of shard 0's encrypted owned_traces.state into shard 1 MUST fail closed!
        let cross_dir = tmp.path().join("mr_owned_cross");
        let cross_s1 = cross_dir.join("multi_raft").join("shard_1");
        fs::create_dir_all(&cross_s1).unwrap();
        fs::copy(&owned_state_path, cross_s1.join("owned_traces.state")).unwrap();
        let mr_cfg3 = MultiRaftConfig::new(1, "127.0.0.1:0", &cross_dir).with_key_ring(kr.clone());
        let node3 = MultiRaftClusterNode::spawn(mr_cfg3).expect("spawn");
        assert!(
            node3
                .add_shard(1, HashMap::new(), Arc::clone(&db), None)
                .is_err(),
            "shard 0 owned_traces.state placed into shard 1 MUST fail AEAD AAD check!"
        );
        node3.stop();
    }

    // Part C [P1-6b]: `compact_snapshot_io` refuses exporting NamedKey custom tables unencrypted!
    {
        let plain_mr_dir = tmp.path().join("mr_plain_named");
        let plain_db_dir = tmp.path().join("mr_plain_named_db");
        let mut db_cfg = DbConfig::new(&plain_db_dir);
        db_cfg.vector_dim = dim;
        db_cfg.key_ring = Some(KeyRing::new(1, derive_key_from_secret("p1-6b-db-master")));
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db with master key"));
        db.create_named_encryption_key("snap_pii", [0x66u8; 32])
            .expect("create named key");
        db.query(
            "CREATE TABLE snap_pii_tbl (id UInt64, secret String ENCRYPTED WITH KEY 'snap_pii') \
             ENGINE = MergeTree() ORDER BY id",
        )
        .expect("create named-key table");
        db.query("INSERT INTO snap_pii_tbl (id, secret) VALUES (1, 'CANARY_NAMED_PII_SNAP_4499')")
            .expect("insert secret row");

        // Unencrypted MultiRaft node (no master key!)
        let mr_cfg =
            MultiRaftConfig::new(1, "127.0.0.1:0", &plain_mr_dir).with_snapshot_interval_entries(0);
        let node = MultiRaftClusterNode::spawn(mr_cfg).expect("spawn unencrypted mr");
        node.add_shard(0, HashMap::new(), Arc::clone(&db), None)
            .expect("add shard 0");
        wait_single_node_leader(&node, 0);
        node.propose_span_batch_quorum(
            0,
            vec![make_span(TraceId::new_random(), "trigger", make_unit_vec(dim, 9), now)],
            Duration::from_secs(5),
        )
        .expect("propose span");

        let snap_res = node.force_compact_snapshot(0);
        assert!(
            snap_res.is_err(),
            "compact_snapshot_io MUST refuse exporting NamedKey custom table into unencrypted snapshot! got: {snap_res:?}"
        );
        node.stop();

        // Confirm zero plaintext canary leaked into any file under plain_mr_dir
        fn walk_check(dir: &Path, needle: &[u8]) {
            if let Ok(rd) = fs::read_dir(dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        walk_check(&p, needle);
                    } else if let Ok(bytes) = fs::read(&p) {
                        assert!(
                            !contains_subslice(&bytes, needle),
                            "leaked NamedKey PII into unencrypted snapshot file: {}",
                            p.display()
                        );
                    }
                }
            }
        }
        walk_check(&plain_mr_dir, b"CANARY_NAMED_PII_SNAP_4499");
    }
}

// ── 10. [P1-9] `eval_lsm` 64 MiB Meta Cap & Vault-Only KeyRing Normalization ─────────────────

struct OversizedMetaObjectStore {
    head: [u8; 8],
}

impl ObjectStore for OversizedMetaObjectStore {
    fn put(&self, _key: &str, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn put_if_none_match(&self, _key: &str, _data: &[u8]) -> Result<bool> {
        Ok(true)
    }
    fn get(&self, _key: &str) -> Result<Vec<u8>> {
        Err(DbError::InvalidArgument("unexpected full get".into()))
    }
    fn get_range(&self, _key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if start == 0 && end_inclusive == 7 {
            Ok(self.head.to_vec())
        } else {
            panic!(
                "read_sst_meta_remote MUST reject meta_len > 64 MiB BEFORE fetching range [{start}..={end_inclusive}]!"
            );
        }
    }
    fn exists(&self, _key: &str) -> Result<bool> {
        Ok(true)
    }
    fn delete(&self, _key: &str) -> Result<()> {
        Ok(())
    }
    fn list(&self, _prefix: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}

#[test]
fn test_p1_9_eval_lsm_meta_cap_and_vault_only_keyring_normalization() {
    let tmp = TempDirGuard::new("p1_9_eval_lsm");

    // Part A: Local `.tsst` with `meta_len = 64 MiB + 1` MUST be rejected cleanly!
    let bad_local_dir = tmp.path().join("bad_local_lsm");
    fs::create_dir_all(&bad_local_dir).unwrap();
    let bad_meta_len: u32 = 64 * 1024 * 1024 + 1;
    let mut bad_sst = Vec::new();
    bad_sst.extend_from_slice(b"TSST");
    bad_sst.extend_from_slice(&bad_meta_len.to_le_bytes());
    bad_sst.extend_from_slice(&0u32.to_le_bytes()); // dummy body_len
    let crc = crc32c(&bad_sst);
    bad_sst.extend_from_slice(&crc.to_le_bytes());
    fs::write(bad_local_dir.join("L0_00000001.tsst"), &bad_sst).unwrap();
    fs::write(
        bad_local_dir.join("LSM_MANIFEST"),
        "next_id=2\nsst=1|0|L0_00000001.tsst\n",
    )
    .unwrap();
    let local_err = EvalLsmStore::open(&bad_local_dir, 64 * 1024);
    assert!(
        local_err.is_err(),
        "local .tsst with meta_len > 64 MiB must be rejected"
    );
    let local_msg = local_err.err().unwrap().to_string();
    assert!(
        local_msg.contains("MAX_SST_META_BYTES"),
        "expected MAX_SST_META_BYTES error, got: {local_msg}"
    );

    // Part B: Remote `.tsst` with `meta_len = 64 MiB + 1` MUST be rejected BEFORE range GET!
    let remote_dir = tmp.path().join("bad_remote_lsm");
    let mut lsm_rem = EvalLsmStore::open(&remote_dir, 64 * 1024).expect("open empty lsm");
    let mut head = [0u8; 8];
    head[0..4].copy_from_slice(b"TSST");
    head[4..8].copy_from_slice(&bad_meta_len.to_le_bytes());
    let store: Arc<dyn ObjectStore> = Arc::new(OversizedMetaObjectStore { head });
    let rem_err = lsm_rem.mount_remote_ssts(
        &[ManifestEvalSstEntry {
            sst_id: 1,
            level: 0,
            filename: "L0_00000001.tsst".into(),
            object_key: "eval/L0_00000001.tsst".into(),
            file_size_bytes: (bad_meta_len as u64) + 64,
        }],
        store,
    );
    assert!(
        rem_err.is_err(),
        "remote .tsst with meta_len > 64 MiB must be rejected before range GET"
    );

    // Part C: Vault-only `KeyRing` (no master key) works consistently across all Eval LSM paths
    // (`scol_dir`, `decode_sst_block_buf`, `visit_sst_block_entries_raw`, `read_sst_all`, SCOL decode)!
    let vault_dir = tmp.path().join("vault_only_lsm");
    let now = now_unix_nanos();
    let mut tids = Vec::new();
    {
        let mut lsm = EvalLsmStore::open(&vault_dir, 32 * 1024).expect("open plaintext lsm");
        for i in 0..80u64 {
            let tid = TraceId::new_random();
            tids.push(tid);
            lsm.put_score(&EvalScore {
                score_id: format!("sc_{i:03}"),
                trace_id: tid,
                span_id: None,
                name: if i % 2 == 0 {
                    "accuracy".into()
                } else {
                    "latency".into()
                },
                value_num: Some(1.0),
                value_bool: Some(true),
                value_cat: Some("ok".into()),
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: format!("rationale_{i}"),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: now + i * 1_000,
                version_ns: now + i * 1_000,
            })
            .expect("put score");
        }
        lsm.flush().expect("flush plaintext .tsst with SCOL granules");
    }

    // Reopen with a vault-only `KeyRing` (has a named key, NO master key!)
    let vault_kr = KeyRing::new_named_vault_only();
    vault_kr
        .register_named_key("only_col_key", [0x77u8; 32])
        .expect("register named key");
    assert!(!vault_kr.has_master_key());

    {
        let mut lsm_vault = EvalLsmStore::open_with_keyring(&vault_dir, 32 * 1024, Some(vault_kr))
            .expect("open plaintext .tsst with vault-only KeyRing must succeed!");
        // Exercise block scan (`all_scores`)
        let all = lsm_vault.all_scores().expect("all_scores under vault-only KeyRing");
        assert_eq!(all.len(), 80);
        // Exercise SCOL granule filtered aggregation (filter by time range to bypass rollup!)
        let filter = EvalScoreFilter {
            min_created_ns: Some(now + 10_000),
            max_created_ns: Some(now + 49_000),
            ..EvalScoreFilter::default()
        };
        let aggs = lsm_vault
            .aggregate_scores_filtered(&filter, EvalScoreGroupBy::Name)
            .expect("SCOL aggregate under vault-only KeyRing");
        let total_cnt: u64 = aggs.iter().map(|g| g.count).sum();
        assert_eq!(total_cnt, 40);

        // Flush another SST while holding the vault-only KeyRing -> must write consistent plaintext!
        lsm_vault
            .put_score(&EvalScore {
                score_id: "sc_extra".into(),
                trace_id: TraceId::new_random(),
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(1.0),
                value_bool: Some(true),
                value_cat: Some("ok".into()),
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "extra".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: now + 100_000,
                version_ns: now + 100_000,
            })
            .expect("put extra score");
        lsm_vault.flush().expect("flush under vault-only KeyRing");
    }

    // Reopen with `None` -> all 81 scores read cleanly!
    let lsm_plain = EvalLsmStore::open(&vault_dir, 32 * 1024).expect("reopen with None");
    assert_eq!(lsm_plain.all_scores().expect("all_scores").len(), 81);
}
