//! Unified End-to-End v1.10.0 SQL + `TrajectDb` Engine Integration Suite (Wave 2A).
//!
//! Exercises ALL Track 1, 2, 4, and 5 real cryptographic, Iceberg v2, video GOP, 4D spatial,
//! and distributed RLVR/PER primitives wired through `TrajectDb` and SQL:
//! 1. Hybrid PQ (`ML-DSA-65 + Ed25519`) cluster attestation key (`kms/attestation_pq.key` 0600 +
//!    TDE zero-plaintext + key rotation + restart), `SHOW ATTESTATION PUBLIC KEY` + TEE bundle,
//!    100% offline third-party verification of `PROVE TRACE` & `PROVE ERASURE`, tamper rejection,
//!    and asymmetric Hybrid PQ OTA signing/verification of `TriggerPolicy`.
//! 2. Apache Iceberg v2 Position Deletes + Equality Deletes + SQL Time-Travel
//!    (`AS OF SNAPSHOT`, `AS OF VERSION`, `AS OF TIMESTAMP`) + CoW Branch Sync.
//! 3. Multi-camera H.264 GOP video ingest & zero-transcode SQL `SLICE VIDEO ... FORMAT 'MP4'|'ANNEXB'`
//!    with full ISO/IEC 14496-12 box validation, restart persistence, and strict RBAC/tenant isolation.
//! 4. 4D Spatio-Temporal SQL scalar functions (`ST_DISTANCE`, `ST_DWITHIN`, `ST_WITHIN_BBOX`,
//!    `ST_BBOX_INTERSECTS`, `ST_IOU_3D`) + `Spatial4DIndex` (`S4DX01`) radius/bbox queries,
//!    tenant isolation, and restart persistence.
//! 5. Live `put_rl_signal` -> SQL `UPDATE TRAINING PRIORITY` (RBAC write-gated) ->
//!    `SHOW TRAINING STREAM STATS` -> `sample_per_batch` -> multi-rank `stream_grpo_batches` ->
//!    bit-exact `TDBCUR01` preemption resume & `PER01` restart persistence.

#![cfg(feature = "full")]

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::video_gop::{
    escape_rbsp, parse_and_validate_mp4_boxes, VideoCodec,
};
use trajectdb::crypto::aead::{envelope_key_id, is_aead_envelope, KeyRing};
use trajectdb::crypto::proofs::{
    verify_erasure_proof_offline, verify_inclusion_proof_offline, CryptoErasureProof,
    HybridPqVerifyingKey, TraceInclusionProof,
};
use trajectdb::edge_flight_recorder::{
    ThresholdOp, TriggerCondition, TriggerPolicy, TriggerRule,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::tee_attestation::{TeeAttestationBundle, TeePlatform};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local, write_iceberg_v2_equality_deletes_local,
    write_iceberg_v2_position_deletes_local, IcebergPositionDelete,
};
use trajectdb::storage::iceberg_catalog::IcebergReadTarget;
use trajectdb::storage::spatial_4d::{st_distance_meters, BBox3D, Spatial4DEntry};
use trajectdb::{DbConfig, DbError, TrajectDb};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb-v110-e2e-{tag}-{}-{seq}-{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(
    trace_id: TraceId,
    tenant_id: &str,
    name: &str,
    step_index: u32,
    start_ns: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
    attrs.insert("project_id".into(), JsonValue::String(tenant_id.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index,
        start_ns,
        end_ns: start_ns + 25_000_000,
        input_tokens: 100,
        output_tokens: 40,
        attributes: attrs,
        ..Span::default()
    }
}

fn create_tenant_role(db: &TrajectDb, role_name: &str, tenant_id: &str, can_write: bool) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        table_name: "spans".into(),
        role_name: role_name.into(),
        filter_column: "tenant_id".into(),
        filter_value: tenant_id.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

// ── Pure-Rust H.264 Annex-B Multi-GOP Bitstream Helper ──────────────────────────────────────────

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }

    fn write_bit(&mut self, b: u8) {
        self.cur = (self.cur << 1) | (b & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.bits = 0;
        }
    }

    fn write_bits(&mut self, val: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = (val as u64) + 1;
        let width = 64 - code_num.leading_zeros();
        for _ in 0..(width - 1) {
            self.write_bit(0);
        }
        self.write_bits(code_num as u32, width as u8);
    }

    fn finish_rbsp(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bits != 0 {
            self.write_bit(0);
        }
        self.buf
    }
}

fn build_h264_sps_nal(width: u32, height: u32) -> Vec<u8> {
    let coded_w = width.div_ceil(16) * 16;
    let coded_h = height.div_ceil(16) * 16;
    let crop_right = (coded_w - width) / 2;
    let crop_bottom = (coded_h - height) / 2;
    let has_crop = crop_right > 0 || crop_bottom > 0;

    let mut bw = BitWriter::new();
    bw.write_bits(66, 8); // Baseline profile
    bw.write_bits(0x00, 8);
    bw.write_bits(40, 8); // Level 4.0
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(2);
    bw.write_bit(0);
    bw.write_ue(coded_w / 16 - 1);
    bw.write_ue(coded_h / 16 - 1);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(u8::from(has_crop));
    if has_crop {
        bw.write_ue(0);
        bw.write_ue(crop_right);
        bw.write_ue(0);
        bw.write_ue(crop_bottom);
    }
    let mut nal = vec![0x67];
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

fn build_h264_multi_gop_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
) -> Vec<u8> {
    let sps = build_h264_sps_nal(width, height);
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    let mut stream = Vec::new();

    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                let mut rbsp = vec![0x88, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0xAA; 24]);
                stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            } else {
                let mut rbsp = vec![0x9A, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0x55; 12]);
                stream.extend_from_slice(&[0, 0, 1, 0x41]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            }
        }
    }
    stream
}

// =================================================================================================
// TEST 1: Hybrid PQ (ML-DSA-65 + Ed25519) Attestation, Offline Proofs, TEE, OTA Policy, TDE Restart
// =================================================================================================

#[test]
fn test_v110_e2e_01_pq_attestation_offline_proofs_tee_ota_tde_restart() {
    let dir = temp_dir("pq_attestation_tde");
    let master_k1 = [0x31u8; 32];
    let master_k2 = [0x62u8; 32];
    let ring = KeyRing::new(1, master_k1);

    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Attach hardware TEE attestation bundle bound to the cluster PQ public key.
    let vk = db.attestation_verifying_key().unwrap();
    let tee_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        b"synthetic-tdx-quote-v4-payload-for-binding".to_vec(),
        vk.to_bytes(),
        b"challenge-nonce-v110".to_vec(),
    );
    db.set_tee_attestation_bundle(Some(tee_bundle.clone()));
    assert_eq!(db.tee_attestation_bundle(), Some(tee_bundle));

    // 2. SQL `SHOW ATTESTATION PUBLIC KEY` returns exact schema + parseable offline public key!
    let pk_res = db.query("SHOW ATTESTATION PUBLIC KEY").unwrap();
    assert_eq!(
        pk_res.columns,
        vec![
            "key_id",
            "algorithm",
            "ed25519_public_key_hex",
            "mldsa65_public_key_hex",
            "public_key_json",
            "tee_attestation_json",
        ]
    );
    assert_eq!(pk_res.rows.len(), 1);
    let key_id_sql = pk_res.rows[0][0].as_str().unwrap().to_string();
    let algo_sql = pk_res.rows[0][1].as_str().unwrap();
    let ed_hex_sql = pk_res.rows[0][2].as_str().unwrap();
    let ml_hex_sql = pk_res.rows[0][3].as_str().unwrap();
    let pk_json_sql = pk_res.rows[0][4].as_str().unwrap();
    let tee_json_sql = pk_res.rows[0][5].as_str().unwrap();
    assert_eq!(key_id_sql, vk.key_id());
    assert_eq!(algo_sql, "ML-DSA-65+Ed25519");
    assert_eq!(ed_hex_sql.len(), 64); // 32 bytes hex
    assert_eq!(ml_hex_sql.len(), 1952 * 2); // 1952 bytes hex
    assert!(tee_json_sql.contains("intel_tdx"));
    assert!(pk_res.extra_json.is_some());

    // Third-party auditor parses ONLY the public key JSON (ZERO server secrets!).
    let offline_vk = HybridPqVerifyingKey::from_json(pk_json_sql).unwrap();
    assert_eq!(offline_vk, vk);

    // 3. TDE zero-plaintext + 0600 permissions check on `<data_dir>/kms/attestation_pq.key`!
    let pq_key_path = dir.join("kms").join("attestation_pq.key");
    assert!(pq_key_path.exists(), "kms/attestation_pq.key must be persisted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pq_key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "kms/attestation_pq.key must have 0600 permissions");
    }
    let pq_key_disk = fs::read(&pq_key_path).unwrap();
    assert!(
        is_aead_envelope(&pq_key_disk),
        "kms/attestation_pq.key must be AEAD-encrypted under TDE"
    );
    assert_eq!(envelope_key_id(&pq_key_disk), Some(1));
    assert!(
        !pq_key_disk.windows(6).any(|w| w == b"TPQK01"),
        "zero plaintext magic allowed in TDE kms/attestation_pq.key"
    );
    assert!(
        !pq_key_disk
            .windows(16)
            .any(|w| w == &vk.ed25519_pk().as_bytes()[..16]),
        "zero plaintext key material allowed in TDE kms/attestation_pq.key"
    );

    // 4. `PROVE TRACE` -> 100% OFFLINE verification with ONLY `offline_vk`!
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let base_ns = now_unix_nanos();
    db.ingest_spans(vec![
        make_span(tid1, "tenant_alpha", "plan_step", 0, base_ns),
        make_span(tid1, "tenant_alpha", "exec_step", 1, base_ns + 50_000_000),
        make_span(tid2, "tenant_alpha", "other_trace", 0, base_ns + 100_000_000),
    ])
    .unwrap();

    let prove_res = db
        .query(&format!(
            "PROVE TRACE '{}' TENANT 'tenant_alpha'",
            tid1.to_hex()
        ))
        .unwrap();
    let proof_json = prove_res.rows[0][7].as_str().unwrap().to_string();
    let parsed_inc = TraceInclusionProof::from_json(&proof_json).unwrap();
    assert!(parsed_inc.hybrid_pq_signature.is_some());
    assert_eq!(
        parsed_inc.signer_public_key_id.as_deref(),
        Some(offline_vk.key_id().as_str())
    );
    assert!(
        verify_inclusion_proof_offline(&parsed_inc, &parsed_inc.merkle_root, &offline_vk).unwrap(),
        "external auditor must verify PROVE TRACE 100% offline with ONLY public key"
    );

    // Online `VERIFY PROOF` confirms BOTH symmetric MAC and Hybrid PQ signature.
    let ver_res = db
        .query(&format!("VERIFY PROOF '{}'", proof_json.replace('\'', "''")))
        .unwrap();
    assert_eq!(ver_res.rows[0][1], JsonValue::Bool(true));
    let ver_extra = ver_res.extra_json.as_ref().unwrap();
    assert_eq!(
        ver_extra.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        ver_extra
            .get("signer_public_key_id")
            .and_then(|v| v.as_str()),
        Some(key_id_sql.as_str())
    );

    // Tamper ONLY `hybrid_pq_signature.mldsa65_sig` (leaving symmetric MAC untouched!) -> MUST FAIL!
    let mut tampered_inc = parsed_inc.clone();
    tampered_inc
        .hybrid_pq_signature
        .as_mut()
        .unwrap()
        .mldsa65_sig[17] ^= 0x01;
    assert!(
        !verify_inclusion_proof_offline(&tampered_inc, &tampered_inc.merkle_root, &offline_vk)
            .unwrap()
    );
    let tampered_ver = db.verify_proof_json(&tampered_inc.to_json()).unwrap();
    assert_eq!(
        tampered_ver.get("valid").and_then(|v| v.as_bool()),
        Some(false),
        "tampered ML-DSA-65 signature MUST fail VERIFY PROOF even if symmetric MAC is intact"
    );
    assert_eq!(
        tampered_ver
            .get("pq_signature_valid")
            .and_then(|v| v.as_bool()),
        Some(false)
    );

    // Tamper ONLY `hybrid_pq_signature.ed25519_sig` -> MUST ALSO FAIL!
    let mut tampered_ed = parsed_inc.clone();
    tampered_ed
        .hybrid_pq_signature
        .as_mut()
        .unwrap()
        .ed25519_sig[3] ^= 0x80;
    assert_eq!(
        db.verify_proof_json(&tampered_ed.to_json())
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(false)
    );

    // 5. `SHRED ENCRYPTION KEY` -> `PROVE ERASURE` -> 100% OFFLINE verification!
    db.query("CREATE ENCRYPTION KEY 'eu_gdpr_v110' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    db.query(
        "CREATE TABLE eu_patients (id Int64, ssn String ENCRYPTED WITH KEY 'eu_gdpr_v110') ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO eu_patients (id, ssn) VALUES (1, 'DE-999-1234')")
        .unwrap();
    db.flush().unwrap();
    db.query("SHRED ENCRYPTION KEY 'eu_gdpr_v110'").unwrap();
    assert!(
        db.query("SELECT * FROM eu_patients").is_err(),
        "shredded PQ key must permanently prevent reading encrypted table"
    );

    let er_res = db.query("PROVE ERASURE 'eu_gdpr_v110'").unwrap();
    let er_json = er_res.rows[0][8].as_str().unwrap().to_string();
    let parsed_er = CryptoErasureProof::from_json(&er_json).unwrap();
    assert!(parsed_er.hybrid_pq_signature.is_some());
    assert!(
        verify_erasure_proof_offline(&parsed_er, Some(&parsed_er.audit_chain_tip), &offline_vk)
            .unwrap(),
        "external auditor must verify PROVE ERASURE 100% offline with ONLY public key"
    );
    let er_ver = db.verify_proof_json(&er_json).unwrap();
    assert_eq!(er_ver.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        er_ver.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        er_ver.get("signer_public_key_id").and_then(|v| v.as_str()),
        Some(key_id_sql.as_str())
    );

    // Tampered erasure PQ signature MUST fail closed!
    let mut tampered_er = parsed_er.clone();
    tampered_er
        .hybrid_pq_signature
        .as_mut()
        .unwrap()
        .mldsa65_sig[0] ^= 0xFF;
    assert_eq!(
        db.verify_proof_json(&tampered_er.to_json())
            .unwrap()
            .get("valid")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    // Drop the permanently shredded table before reopen (immutable erasure receipt persists in KMS!).
    db.query("DROP TABLE eu_patients").unwrap();

    // 6. Asymmetric Hybrid PQ OTA signing & edge verification of `TriggerPolicy`!
    let mut ota_policy = TriggerPolicy::new_for_fleet(
        "fleet_av_ota_v110",
        "waymo_sf_fleet",
        1,
        vec![TriggerRule {
            rule_id: "hard_brake".into(),
            condition: TriggerCondition::MetricThreshold {
                metric: "brake_g".into(),
                op: ThresholdOp::Ge,
                value: 0.75,
            },
            priority: 1,
            pre_trigger_ms: 5000,
            post_trigger_ms: 5000,
            cooldown_ms: 1000,
            max_clips_per_hour: 50,
        }],
    )
    .unwrap();
    db.sign_flight_trigger_policy_hybrid_pq(&mut ota_policy)
        .unwrap();
    // Edge vehicle verifies using ONLY the public key (ZERO shared secret!).
    ota_policy.verify_hybrid_pq_signature(&offline_vk).unwrap();
    let dep = db.deploy_flight_trigger_policy(ota_policy.clone()).unwrap();
    assert_eq!(
        dep.get("pq_signature_verified").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        dep.get("signature_verified").and_then(|v| v.as_bool()),
        Some(true)
    );
    // Tampered signed OTA policy with cluster signer_key_id MUST be rejected fail-closed!
    let mut bad_ota = ota_policy;
    bad_ota.version = 2;
    bad_ota.policy_hash = bad_ota.compute_hash();
    assert!(matches!(
        db.deploy_flight_trigger_policy(bad_ota),
        Err(DbError::PermissionDenied(_))
    ));

    // 7. Master key rotation (`kid 1 -> kid 2`) re-encrypts `kms/attestation_pq.key` + survives restart!
    db.rotate_encryption_key(2, master_k2).unwrap();
    let pq_disk_rot = fs::read(&pq_key_path).unwrap();
    assert!(is_aead_envelope(&pq_disk_rot));
    assert_eq!(
        envelope_key_id(&pq_disk_rot),
        Some(2),
        "kms/attestation_pq.key must be re-encrypted under rotated master kid=2"
    );
    drop(db);

    // Reopen with ONLY kid=2 master key (proves re-encryption succeeded!)
    let mut cfg2 = DbConfig::new(&dir);
    let ring2 = KeyRing::new(1, master_k1);
    ring2.rotate(2, master_k2).unwrap();
    cfg2.key_ring = Some(ring2);
    let db2 = TrajectDb::open(cfg2).unwrap();

    let vk_after_restart = db2.attestation_verifying_key().unwrap();
    assert_eq!(
        vk_after_restart, offline_vk,
        "Hybrid PQ attestation keypair must persist identically across rotation & restart"
    );
    let ver_after = db2.verify_proof_json(&proof_json).unwrap();
    assert_eq!(ver_after.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        ver_after.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(true)
    );
    let er_after = db2.verify_proof_json(&er_json).unwrap();
    assert_eq!(er_after.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        er_after.get("pq_signature_valid").and_then(|v| v.as_bool()),
        Some(true)
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 2: Iceberg v2 Position + Equality Deletes, SQL Time-Travel (`AS OF ...`) & CoW Branch Sync
// =================================================================================================

#[test]
fn test_v110_e2e_02_iceberg_v2_timetravel_deletes_and_cow_branch_sync() {
    let dir = temp_dir("iceberg_v2_sql_tt");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tbl_dir = dir.join("exports").join("telemetry_v2");
    fs::create_dir_all(&tbl_dir).unwrap();

    let cols = vec!["id".into(), "model".into(), "cost_usd".into()];
    let snap1_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("m1".into()), JsonValue::Float(0.10)],
        vec![JsonValue::Int(2), JsonValue::String("m2".into()), JsonValue::Float(0.20)],
        vec![JsonValue::Int(3), JsonValue::String("m3-old".into()), JsonValue::Float(0.30)],
        vec![JsonValue::Int(4), JsonValue::String("m4".into()), JsonValue::Float(0.40)],
        vec![JsonValue::Int(5), JsonValue::String("m5".into()), JsonValue::Float(0.50)],
        vec![JsonValue::Int(6), JsonValue::String("m6".into()), JsonValue::Float(0.60)],
    ];

    // Snapshot 1 (seq=1): 6 rows
    let rep1 = export_iceberg_v2_local(&tbl_dir, "telemetry_v2", &cols, &snap1_rows).unwrap();
    thread::sleep(Duration::from_millis(15));

    // Snapshot 2 (seq=2): Position Delete File deleting positions 1 (id=2) and 4 (id=5) -> [1,3,4,6]
    let rep2 = write_iceberg_v2_position_deletes_local(
        &tbl_dir,
        &[
            IcebergPositionDelete::new(&rep1.data_file_path, 1),
            IcebergPositionDelete::new(&rep1.data_file_path, 4),
        ],
    )
    .unwrap();
    thread::sleep(Duration::from_millis(15));

    // Snapshot 3 (seq=3): Equality Delete File deleting id=3 and id=6 -> [1,4]
    let rep3 = write_iceberg_v2_equality_deletes_local(
        &tbl_dir,
        &["id".to_string()],
        &[vec![JsonValue::Int(3)], vec![JsonValue::Int(6)]],
    )
    .unwrap();
    thread::sleep(Duration::from_millis(15));

    // Snapshot 4 (seq=4): Re-insert id=3 ("m3-reborn") + id=7 -> [1, 3 (reborn), 4, 7]
    let rep4 = append_iceberg_v2_data_local(
        &tbl_dir,
        "telemetry_v2",
        &cols,
        &[
            vec![
                JsonValue::Int(3),
                JsonValue::String("m3-reborn".into()),
                JsonValue::Float(0.33),
            ],
            vec![
                JsonValue::Int(7),
                JsonValue::String("m7-new".into()),
                JsonValue::Float(0.70),
            ],
        ],
    )
    .unwrap();

    // Extract snapshot timestamps from latest metadata.json
    let meta4 = json::parse(&fs::read_to_string(&rep4.metadata_path).unwrap()).unwrap();
    let snaps = meta4.get("snapshots").and_then(|v| v.as_array()).unwrap();
    assert_eq!(snaps.len(), 4);
    let ts2_ms = snaps[1].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();

    // Register table into TrajectDB's Iceberg REST Catalog + SQL External Table Registry!
    db.iceberg_catalog()
        .register_exported_table("tenant_lake", "telemetry_v2", &rep4, meta4)
        .unwrap();
    db.query(&format!(
        "CREATE EXTERNAL TABLE ext_telemetry ENGINE = ICEBERG LOCATION '{}'",
        tbl_dir.display()
    ))
    .unwrap();

    // Sync CoW branch refs & tags onto the Iceberg v2 catalog metadata!
    db.sync_branch_to_iceberg_ref("tenant_lake", "telemetry_v2", "pre_deletes", rep1.snapshot_id)
        .unwrap();
    db.iceberg_set_snapshot_ref(
        "tenant_lake",
        "telemetry_v2",
        "after_pos_del",
        "branch",
        rep2.snapshot_id,
        Some(2),
        None,
    )
    .unwrap();
    db.iceberg_set_snapshot_ref(
        "tenant_lake",
        "telemetry_v2",
        "after_eq_del",
        "tag",
        rep3.snapshot_id,
        None,
        None,
    )
    .unwrap();

    // Also test automatic CoW branch -> Iceberg ref sync via `create_branch` / `drop_branch`!
    let _cow = db
        .create_branch("cow_synced_exp", None, "tenant_lake", "CoW synced")
        .unwrap();

    let extract_ids = |sql: &str| -> Vec<(i64, String)> {
        let res = db.query(sql).unwrap();
        res.rows
            .into_iter()
            .map(|r| {
                (
                    r[0].as_i64().unwrap(),
                    r[1].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };

    // Current snapshot (seq=4): Position + Equality deletes applied, seq=4 id=3 survives!
    assert_eq!(
        extract_ids("SELECT id, model FROM ext_telemetry ORDER BY id"),
        vec![
            (1, "m1".into()),
            (3, "m3-reborn".into()),
            (4, "m4".into()),
            (7, "m7-new".into()),
        ]
    );

    // SQL `AS OF SNAPSHOT <id>` time-travel across all 3 historical snapshots!
    assert_eq!(
        extract_ids(&format!(
            "SELECT id, model FROM ext_telemetry AS OF SNAPSHOT {} ORDER BY id",
            rep1.snapshot_id
        )),
        vec![
            (1, "m1".into()),
            (2, "m2".into()),
            (3, "m3-old".into()),
            (4, "m4".into()),
            (5, "m5".into()),
            (6, "m6".into()),
        ]
    );
    assert_eq!(
        extract_ids(&format!(
            "SELECT id, model FROM ext_telemetry AS OF SNAPSHOT {} ORDER BY id",
            rep2.snapshot_id
        )),
        vec![
            (1, "m1".into()),
            (3, "m3-old".into()),
            (4, "m4".into()),
            (6, "m6".into()),
        ]
    );
    assert_eq!(
        extract_ids(&format!(
            "SELECT id, model FROM ext_telemetry AS OF SNAPSHOT {} ORDER BY id",
            rep3.snapshot_id
        )),
        vec![(1, "m1".into()), (4, "m4".into())]
    );

    // SQL `AS OF VERSION '<branch_or_tag>'` time-travel!
    assert_eq!(
        extract_ids("SELECT id, model FROM ext_telemetry AS OF VERSION 'pre_deletes' ORDER BY id")
            .len(),
        6
    );
    assert_eq!(
        extract_ids(
            "SELECT id, model FROM ext_telemetry AS OF VERSION 'after_pos_del' ORDER BY id"
        ),
        vec![
            (1, "m1".into()),
            (3, "m3-old".into()),
            (4, "m4".into()),
            (6, "m6".into()),
        ]
    );
    assert_eq!(
        extract_ids("SELECT id, model FROM ext_telemetry AS OF VERSION 'after_eq_del' ORDER BY id"),
        vec![(1, "m1".into()), (4, "m4".into())]
    );
    // CoW-synced branch `cow_synced_exp` resolves to latest main snapshot (seq=4)
    assert_eq!(
        extract_ids(
            "SELECT id, model FROM ext_telemetry AS OF VERSION 'cow_synced_exp' ORDER BY id"
        )
        .len(),
        4
    );

    // SQL `AS OF TIMESTAMP <ms>` time-travel!
    assert_eq!(
        extract_ids(&format!(
            "SELECT id, model FROM ext_telemetry AS OF TIMESTAMP {ts2_ms} ORDER BY id"
        )),
        vec![
            (1, "m1".into()),
            (3, "m3-old".into()),
            (4, "m4".into()),
            (6, "m6".into()),
        ]
    );

    // Direct engine helper `read_iceberg_external_table_at_target`!
    let direct_rows = db
        .read_iceberg_external_table_at_target(
            "ext_telemetry",
            &IcebergReadTarget::RefName("after_eq_del".into()),
        )
        .unwrap();
    let direct_ids: Vec<i64> = direct_rows
        .iter()
        .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(direct_ids, vec![1, 4]);

    // Remove ref -> subsequent `AS OF VERSION` fails with `NotFound`!
    db.iceberg_remove_snapshot_ref("tenant_lake", "telemetry_v2", "after_pos_del")
        .unwrap();
    assert!(matches!(
        db.query("SELECT id FROM ext_telemetry AS OF VERSION 'after_pos_del'"),
        Err(DbError::NotFound(_))
    ));
    db.drop_branch("cow_synced_exp", "tenant_lake").unwrap();
    assert!(matches!(
        db.query("SELECT id FROM ext_telemetry AS OF VERSION 'cow_synced_exp'"),
        Err(DbError::NotFound(_))
    ));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 3: Multi-Cam H.264 GOP Video Slicing (`SLICE VIDEO`), fMP4 Boxes, Persistence & Tenant Isolation
// =================================================================================================

#[test]
fn test_v110_e2e_03_multicam_video_gop_slice_sql_persistence_and_tenant_isolation() {
    let dir = temp_dir("video_gop_sql");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    create_tenant_role(&db, "role_alpha", "tenant_alpha", true);
    create_tenant_role(&db, "role_beta", "tenant_beta", true);

    // 4 GOPs x 10 frames = 40 frames per camera @ 30fps (33_333_333 ns per frame)
    let timestamps_ns: Vec<u64> = (0..40u64).map(|i| i * 33_333_333).collect();
    for (idx, cam) in ["cam_front", "cam_left", "cam_right"].iter().enumerate() {
        let stream = build_h264_multi_gop_stream(1280, 720, 4, 10, (idx + 1) as u8);
        let rep = db
            .ingest_video_track(
                "tenant_alpha",
                &format!("trk_{cam}"),
                cam,
                Some("rig_01"),
                VideoCodec::H264,
                &stream,
                &timestamps_ns,
            )
            .unwrap();
        assert_eq!(rep.get("width").and_then(|v| v.as_i64()), Some(1280));
        assert_eq!(rep.get("height").and_then(|v| v.as_i64()), Some(720));
        assert_eq!(rep.get("gop_count").and_then(|v| v.as_i64()), Some(4));
        assert_eq!(rep.get("frame_count").and_then(|v| v.as_i64()), Some(40));
    }

    // Standalone single-track ingest
    let solo_stream = build_h264_multi_gop_stream(640, 480, 3, 10, 0x77);
    let solo_ts: Vec<u64> = (0..30u64).map(|i| i * 33_333_333).collect();
    db.ingest_video_track(
        "tenant_alpha",
        "solo_cam",
        "cam_rear",
        None,
        VideoCodec::H264,
        &solo_stream,
        &solo_ts,
    )
    .unwrap();

    // SQL `SLICE VIDEO 'rig_01' FROM 400000000 TO 900000000 FORMAT 'MP4'` as `role_alpha`
    let slice_res = db
        .query_as_role(
            "SLICE VIDEO 'rig_01' FROM 400000000 TO 900000000 FORMAT 'MP4'",
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(
        slice_res.rows.len(),
        3,
        "multi-cam rig_01 must return 3 synchronized camera clips"
    );
    for row in &slice_res.rows {
        assert_eq!(row[0].as_str(), Some("rig_01"));
        assert_eq!(row[2].as_str(), Some("h264"));
        assert_eq!(row[3].as_str(), Some("MP4"));
        assert_eq!(row[4].as_i64(), Some(1280));
        assert_eq!(row[5].as_i64(), Some(720));
        let frame_cnt = row[6].as_i64().unwrap();
        let kf_pts = row[8].as_i64().unwrap();
        assert!(frame_cnt > 0);
        assert!(
            kf_pts <= 400_000_000,
            "sliced clip must start at preceding keyframe <= requested start_ns"
        );
        let b64 = row[11].as_str().unwrap();
        let mp4_bytes = base64_decode(b64).unwrap();
        let report = parse_and_validate_mp4_boxes(&mp4_bytes).unwrap();
        let box_types: Vec<[u8; 4]> = report.top_level_boxes.iter().map(|b| b.fourcc).collect();
        assert_eq!(box_types, vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"]);
        assert_eq!(report.codec, VideoCodec::H264);
        assert_eq!(report.width, 1280);
        assert_eq!(report.height, 720);
        assert_eq!(report.samples.len() as i64, frame_cnt);
    }

    // Annex-B single-track SQL slice
    let annexb_res = db
        .query_as_role(
            "SLICE VIDEO 'solo_cam' FROM 350000000 TO 700000000 FORMAT 'ANNEXB'",
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(annexb_res.rows.len(), 1);
    assert_eq!(annexb_res.rows[0][3].as_str(), Some("ANNEXB"));
    let annexb_bytes = base64_decode(annexb_res.rows[0][11].as_str().unwrap()).unwrap();
    assert!(annexb_bytes.starts_with(&[0, 0, 0, 1]));

    // STRICT TENANT ISOLATION: Tenant B CANNOT slice Tenant A's rig (implicitly OR explicitly)!
    assert!(matches!(
        db.query_as_role(
            "SLICE VIDEO 'rig_01' FROM 400000000 TO 900000000 FORMAT 'MP4'",
            Some("role_beta"),
        ),
        Err(DbError::NotFound(_))
    ));
    assert!(matches!(
        db.query_as_role(
            "SLICE VIDEO 'rig_01' FROM 400000000 TO 900000000 FORMAT 'MP4' TENANT 'tenant_alpha'",
            Some("role_beta"),
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        db.slice_video_track("tenant_beta", "rig_01", 400_000_000, 900_000_000, "MP4"),
        Err(DbError::NotFound(_))
    ));

    // Persistence across restart!
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let restarted = db2
        .query("SLICE VIDEO 'rig_01' FROM 400000000 TO 900000000 FORMAT 'MP4' TENANT 'tenant_alpha'")
        .unwrap();
    assert_eq!(restarted.rows.len(), 3);
    let mp4_after = base64_decode(restarted.rows[0][11].as_str().unwrap()).unwrap();
    let rep_after = parse_and_validate_mp4_boxes(&mp4_after).unwrap();
    let boxes_after: Vec<[u8; 4]> = rep_after.top_level_boxes.iter().map(|b| b.fourcc).collect();
    assert_eq!(boxes_after, vec![*b"ftyp", *b"moov", *b"moof", *b"mdat"]);

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 4: 4D Spatio-Temporal SQL Scalar Functions (`ST_*`) + `Spatial4DIndex` Tenant Isolation
// =================================================================================================

#[test]
fn test_v110_e2e_04_spatial_4d_sql_functions_and_index_tenant_isolation() {
    let dir = temp_dir("spatial_4d_sql");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE ego_detections (
            id Int64,
            label String,
            lat Float64,
            lon Float64,
            x Float64,
            y Float64,
            z Float64,
            ax1 Float64,
            ay1 Float64,
            az1 Float64,
            ax2 Float64,
            ay2 Float64,
            az2 Float64
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    // 4 detections:
    // 1: SF Civic Center (exact ref point 37.7749, -122.4194), inside [0..20]^3, identical to query bbox [1,1,0]..[5,5,3]
    // 2: SF Ferry Building (~2.4 km away), inside [0..20]^3, partial bbox overlap [3,1,0]..[7,5,3] (IoU = 24 / (48+48-24) = 1/3)
    // 3: Oakland (~13.5 km away), outside [0..20]^3, disjoint bbox [10,10,0]..[14,14,3]
    // 4: Tokyo (~8270 km away), outside [0..20]^3, disjoint bbox [100,100,0]..[104,104,3]
    db.query(
        "INSERT INTO ego_detections VALUES
            (1, 'sf_civic', 37.7749, -122.4194, 2.0, 2.0, 1.0, 1.0, 1.0, 0.0, 5.0, 5.0, 3.0),
            (2, 'sf_ferry', 37.7955, -122.3937, 6.0, 6.0, 2.0, 3.0, 1.0, 0.0, 7.0, 5.0, 3.0),
            (3, 'oakland',  37.8044, -122.2712, 30.0, 30.0, 1.0, 10.0, 10.0, 0.0, 14.0, 14.0, 3.0),
            (4, 'tokyo',    35.6762,  139.6503, 99.0, 99.0, 1.0, 100.0, 100.0, 0.0, 104.0, 104.0, 3.0)",
    )
    .unwrap();

    // 1. `ST_DISTANCE` + `ST_DWITHIN` inside `SELECT ... WHERE ... ORDER BY`!
    let geo_res = db
        .query(
            "SELECT
                id,
                label,
                ST_DISTANCE(lat, lon, 37.7749, -122.4194) AS dist_m,
                ST_DWITHIN(lat, lon, 37.7749, -122.4194, 5000.0) AS near_sf
             FROM ego_detections
             WHERE ST_DWITHIN(lat, lon, 37.7749, -122.4194, 5000.0)
             ORDER BY ST_DISTANCE(lat, lon, 37.7749, -122.4194) ASC",
        )
        .unwrap();
    assert_eq!(geo_res.rows.len(), 2);
    assert_eq!(geo_res.rows[0][1].as_str(), Some("sf_civic"));
    assert!(geo_res.rows[0][2].as_f64().unwrap() < 0.01);
    assert_eq!(geo_res.rows[0][3], JsonValue::Bool(true));

    assert_eq!(geo_res.rows[1][1].as_str(), Some("sf_ferry"));
    let expected_ferry_m = st_distance_meters(37.7955, -122.3937, 37.7749, -122.4194).unwrap();
    assert!((geo_res.rows[1][2].as_f64().unwrap() - expected_ferry_m).abs() < 1e-6);

    // 2. `ST_WITHIN_BBOX`, `ST_BBOX_INTERSECTS`, and `ST_IOU_3D` inside `SELECT ... WHERE ... ORDER BY`!
    let bbox_res = db
        .query(
            "SELECT
                id,
                ST_WITHIN_BBOX(x, y, z, 0.0, 0.0, 0.0, 20.0, 20.0, 5.0) AS in_box,
                ST_BBOX_INTERSECTS(ax1, ay1, az1, ax2, ay2, az2, 1.0, 1.0, 0.0, 5.0, 5.0, 3.0) AS hits_ego,
                ST_IOU_3D(ax1, ay1, az1, ax2, ay2, az2, 1.0, 1.0, 0.0, 5.0, 5.0, 3.0) AS iou
             FROM ego_detections
             WHERE ST_BBOX_INTERSECTS(ax1, ay1, az1, ax2, ay2, az2, 1.0, 1.0, 0.0, 5.0, 5.0, 3.0)
             ORDER BY iou DESC",
        )
        .unwrap();
    assert_eq!(bbox_res.rows.len(), 2);
    assert_eq!(bbox_res.rows[0][0].as_i64(), Some(1));
    assert_eq!(bbox_res.rows[0][1], JsonValue::Bool(true));
    assert_eq!(bbox_res.rows[0][2], JsonValue::Bool(true));
    assert!((bbox_res.rows[0][3].as_f64().unwrap() - 1.0).abs() < 1e-9);

    assert_eq!(bbox_res.rows[1][0].as_i64(), Some(2));
    assert!((bbox_res.rows[1][3].as_f64().unwrap() - (1.0 / 3.0)).abs() < 1e-9);

    // 3. `ingest_spatial_4d`, `query_spatial_4d_radius`, `query_spatial_4d_bbox` + tenant isolation!
    let t0 = 1_700_000_000_000_000_000i64;
    let alpha_geo = vec![
        Spatial4DEntry::geospatial(101, 37.7749, -122.4194, 12.0, t0 + 1_000, None).unwrap(),
        Spatial4DEntry::geospatial(102, 37.7850, -122.4090, 14.0, t0 + 2_000, None).unwrap(),
        Spatial4DEntry::geospatial(103, 37.7749, -122.4194, 12.0, t0 + 99_000, None).unwrap(),
        Spatial4DEntry::geospatial(104, 35.6762, 139.6503, 40.0, t0 + 1_500, None).unwrap(),
    ];
    assert_eq!(db.ingest_spatial_4d("tenant_alpha", alpha_geo).unwrap(), 4);

    // Query radius + time window on tenant_alpha -> hits ONLY 101 & 102 (103 outside time, 104 in Tokyo!)
    let rad_a = db
        .query_spatial_4d_radius(
            "tenant_alpha",
            37.7749,
            -122.4194,
            3_000.0,
            t0 as u64,
            (t0 + 10_000) as u64,
            10,
        )
        .unwrap();
    let rad_a_ids: Vec<i64> = rad_a
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|h| h.get("record_id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(rad_a_ids, vec![101, 102]);

    // Tenant B MUST see ZERO entries from Tenant A!
    let rad_b = db
        .query_spatial_4d_radius(
            "tenant_beta",
            37.7749,
            -122.4194,
            100_000.0,
            0,
            u64::MAX,
            10,
        )
        .unwrap();
    assert_eq!(rad_b.get("count").and_then(|v| v.as_i64()), Some(0));

    // Ingest Cartesian 3D bounding-box entries for `tenant_beta`
    let beta_boxes = vec![
        Spatial4DEntry::cartesian(
            201,
            3.0,
            3.0,
            1.5,
            t0 + 5_000,
            Some(BBox3D::new([1.0, 1.0, 0.0], [5.0, 5.0, 3.0]).unwrap()),
        )
        .unwrap(),
        Spatial4DEntry::cartesian(
            202,
            50.0,
            50.0,
            1.5,
            t0 + 5_000,
            Some(BBox3D::new([48.0, 48.0, 0.0], [52.0, 52.0, 3.0]).unwrap()),
        )
        .unwrap(),
    ];
    assert_eq!(db.ingest_spatial_4d("tenant_beta", beta_boxes).unwrap(), 2);
    let box_b = db
        .query_spatial_4d_bbox(
            "tenant_beta",
            [4.0, 4.0, 0.0],
            [8.0, 8.0, 4.0],
            t0 as u64,
            (t0 + 10_000) as u64,
            10,
        )
        .unwrap();
    let box_b_ids: Vec<i64> = box_b
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|h| h.get("record_id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(box_b_ids, vec![201]);

    // Tenant A cannot see Tenant B's Cartesian 3D box!
    let box_a = db
        .query_spatial_4d_bbox(
            "tenant_alpha",
            [4.0, 4.0, 0.0],
            [8.0, 8.0, 4.0],
            t0 as u64,
            (t0 + 10_000) as u64,
            10,
        )
        .unwrap();
    assert_eq!(box_a.get("count").and_then(|v| v.as_i64()), Some(0));

    // Persistence across restart!
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let rad_after = db2
        .query_spatial_4d_radius(
            "tenant_alpha",
            37.7749,
            -122.4194,
            3_000.0,
            t0 as u64,
            (t0 + 10_000) as u64,
            10,
        )
        .unwrap();
    assert_eq!(rad_after.get("count").and_then(|v| v.as_i64()), Some(2));
    let box_after = db2
        .query_spatial_4d_bbox(
            "tenant_beta",
            [4.0, 4.0, 0.0],
            [8.0, 8.0, 4.0],
            t0 as u64,
            (t0 + 10_000) as u64,
            10,
        )
        .unwrap();
    assert_eq!(box_after.get("count").and_then(|v| v.as_i64()), Some(1));

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 5: Live `put_rl_signal`, SQL PER Priority & Stats, Multi-Rank GRPO & `TDBCUR01` Resume
// =================================================================================================

#[test]
fn test_v110_e2e_05_live_per_sumtree_grpo_stream_and_cursor_resume() {
    let dir = temp_dir("per_grpo_live");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    create_tenant_role(&db, "rl_writer", "tenant_rl", true);
    create_tenant_role(&db, "rl_reader", "tenant_rl", false);
    create_tenant_role(&db, "other_writer", "tenant_other", true);

    let base_ns = now_unix_nanos();

    // Ingest 8 eligible GRPO prompt groups (policy_version=2, G=4, non-zero variance) for `tenant_rl`
    for g in 0..8u32 {
        for c in 0..4u32 {
            let tid = TraceId::new_random();
            db.ingest_spans(vec![make_span(
                tid,
                "tenant_rl",
                &format!("rollout_g{g}_c{c}"),
                0,
                base_ns + ((g * 4 + c) as u64) * 1_000_000,
            )])
            .unwrap();
            let sig = RlSignal {
                signal_id: format!("rl_g{g}_c{c}"),
                trace_id: tid,
                rollout_group_id: format!("prompt_grp_{g}"),
                policy_version: 2,
                outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
                verifier_passed: Some(c % 2 == 0),
                token_ids: vec![100 + g, 200 + c, 300, 400 + c],
                loss_mask: vec![0, 1, 1, 1],
                ..RlSignal::default()
            };
            db.put_rl_signal(sig).unwrap();
        }
    }

    // Add 1 zero-variance group (all rewards == 1.0) -> must be skipped when skip_zero_variance=true!
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, "tenant_rl", "zv", 0, base_ns)])
            .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("rl_zv_{c}"),
            trace_id: tid,
            rollout_group_id: "prompt_grp_zero_var".into(),
            policy_version: 2,
            outcome_reward: Some(1.0),
            token_ids: vec![10, 20, 30],
            loss_mask: vec![1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Add 1 stale-policy group (policy_version=1 < min_policy_version=2) -> must be filtered out!
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, "tenant_rl", "stale", 0, base_ns)])
            .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("rl_stale_{c}"),
            trace_id: tid,
            rollout_group_id: "prompt_grp_stale".into(),
            policy_version: 1,
            outcome_reward: Some(if c == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![50, 60, 70],
            loss_mask: vec![1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    // RBAC check: read-only role CANNOT execute `UPDATE TRAINING PRIORITY`!
    assert!(
        db.query_as_role(
            "UPDATE TRAINING PRIORITY 'rl_g0_c0' = 100.0",
            Some("rl_reader"),
        )
        .is_err(),
        "read-only role MUST be rejected on UPDATE TRAINING PRIORITY"
    );
    // Cross-tenant write MUST be rejected with PermissionDenied!
    assert!(matches!(
        db.query_as_role(
            "UPDATE TRAINING PRIORITY 'rl_g0_c0' = 100.0 TENANT 'tenant_rl'",
            Some("other_writer"),
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // Authorized writer boosts `'rl_g0_c0'` priority via SQL!
    let upd_res = db
        .query_as_role(
            "UPDATE TRAINING PRIORITY 'rl_g0_c0' = 500.0",
            Some("rl_writer"),
        )
        .unwrap();
    assert_eq!(upd_res.rows.len(), 1);
    assert_eq!(upd_res.rows[0][0].as_str(), Some("tenant_rl"));
    assert_eq!(upd_res.rows[0][1].as_str(), Some("rl_g0_c0"));
    assert_eq!(upd_res.rows[0][3].as_i64(), Some(1));

    // SQL `SHOW TRAINING STREAM STATS` reports live PER + GRPO counters!
    let stats_res = db
        .query_as_role("SHOW TRAINING STREAM STATS", Some("rl_reader"))
        .unwrap();
    assert_eq!(stats_res.rows.len(), 1);
    assert_eq!(stats_res.rows[0][0].as_str(), Some("tenant_rl"));
    let per_len = stats_res.rows[0][1].as_i64().unwrap();
    let grpo_total = stats_res.rows[0][6].as_i64().unwrap();
    let prio_updates = stats_res.rows[0][7].as_i64().unwrap();
    assert_eq!(per_len, 40, "all 40 live RL signals must be in PER SumTree");
    assert_eq!(grpo_total, 40, "all 40 live RL signals must be in GRPO sampler");
    assert_eq!(prio_updates, 1);

    // Tenant isolation on `SHOW TRAINING STREAM STATS`
    let other_stats = db
        .query_as_role("SHOW TRAINING STREAM STATS", Some("other_writer"))
        .unwrap();
    assert_eq!(other_stats.rows[0][1].as_i64(), Some(0));
    assert_eq!(other_stats.rows[0][6].as_i64(), Some(0));

    // Stratified PER sampling favors heavily boosted `'rl_g0_c0'` & emits valid IS weights in (0, 1]!
    let per_batch = db.sample_per_batch("tenant_rl", 64, 0.6, 1337).unwrap();
    let sampled_ids = per_batch
        .get("sample_ids")
        .and_then(|v| v.as_array())
        .unwrap();
    let is_weights = per_batch
        .get("importance_weights")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(sampled_ids.len(), 64);
    assert_eq!(is_weights.len(), 64);
    let hot_hits = sampled_ids
        .iter()
        .filter(|v| v.as_str() == Some("rl_g0_c0"))
        .count();
    assert!(
        hot_hits >= 15,
        "boosted priority 500.0 sample should dominate stratified PER sampling, got {hot_hits}/64"
    );
    for w in is_weights {
        let wf = w.as_f64().unwrap();
        assert!(wf > 0.0 && wf <= 1.0, "IS weight {wf} out of (0, 1]");
    }

    // Distributed 2-rank GRPO streaming (world_size=2, 1 group per micro-batch)
    let (rank0_batches, rank0_last_cur) = db
        .stream_grpo_batches("tenant_rl", 0, 2, 1, 0, 4242, 4, 2, true, None)
        .unwrap();
    let (rank1_batches, rank1_last_cur) = db
        .stream_grpo_batches("tenant_rl", 1, 2, 1, 0, 4242, 4, 2, true, None)
        .unwrap();
    assert_eq!(rank0_batches.len(), 4, "rank 0 must receive 4 of 8 eligible groups");
    assert_eq!(rank1_batches.len(), 4, "rank 1 must receive 4 of 8 eligible groups");
    assert!(rank0_last_cur.as_deref().unwrap().starts_with("TDBCUR01."));
    assert!(rank1_last_cur.as_deref().unwrap().starts_with("TDBCUR01."));

    let r0_rollouts: HashSet<u64> = rank0_batches
        .iter()
        .flat_map(|b| b.rollout_ids.iter().copied())
        .collect();
    let r1_rollouts: HashSet<u64> = rank1_batches
        .iter()
        .flat_map(|b| b.rollout_ids.iter().copied())
        .collect();
    assert_eq!(r0_rollouts.len(), 16);
    assert_eq!(r1_rollouts.len(), 16);
    assert!(
        r0_rollouts.is_disjoint(&r1_rollouts),
        "rank 0 and rank 1 GRPO partitions MUST have zero overlap"
    );

    // Tenant B gets ZERO batches from Tenant A!
    let (other_batches, other_cur) = db
        .stream_grpo_batches("tenant_other", 0, 2, 1, 0, 4242, 4, 2, true, None)
        .unwrap();
    assert!(other_batches.is_empty());
    assert!(other_cur.is_none());

    // Preemption Resume via `TDBCUR01` cursor token after batch 0 on rank 0!
    let resume_tok = rank0_batches[0].cursor_token.clone();
    assert!(resume_tok.starts_with("TDBCUR01."));
    let (resumed_batches, _) = db
        .stream_grpo_batches("tenant_rl", 0, 2, 1, 0, 4242, 4, 2, true, Some(&resume_tok))
        .unwrap();
    assert_eq!(
        resumed_batches.len(),
        3,
        "resuming after batch 0 must emit exact remaining 3 batches"
    );
    for (orig, res) in rank0_batches[1..].iter().zip(resumed_batches.iter()) {
        assert_eq!(orig.batch_seq, res.batch_seq);
        assert_eq!(orig.rollout_ids, res.rollout_ids);
        assert_eq!(orig.packed.advantages.as_slice(), res.packed.advantages.as_slice());
        assert_eq!(orig.packed.token_ids.as_slice(), res.packed.token_ids.as_slice());
    }

    // Tampered cursor token AND cross-tenant cursor token MUST fail closed!
    let mut bad_tok = resume_tok.clone();
    bad_tok.push('A');
    assert!(db
        .stream_grpo_batches("tenant_rl", 0, 2, 1, 0, 4242, 4, 2, true, Some(&bad_tok))
        .is_err());
    assert!(matches!(
        db.stream_grpo_batches("tenant_other", 0, 2, 1, 0, 4242, 4, 2, true, Some(&resume_tok)),
        Err(DbError::PermissionDenied(_))
    ));

    // Verify PER01 checkpoint + WAL RL signal recovery across DB restart!
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let stats_after = db2.training_stream_stats("tenant_rl").unwrap();
    assert_eq!(stats_after.get("per_len").and_then(|v| v.as_i64()), Some(40));
    let per_after = db2.sample_per_batch("tenant_rl", 16, 0.5, 99).unwrap();
    assert_eq!(
        per_after
            .get("sample_ids")
            .and_then(|v| v.as_array())
            .unwrap()
            .len(),
        16
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}
