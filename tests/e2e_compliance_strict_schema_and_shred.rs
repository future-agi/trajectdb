//! End-to-end regression tests for:
//! 1. Strict schema validation of signed compliance bundles & envelopes across offline CLI,
//!    library verification, and `POST /api/v1/security/compliance-report/verify`.
//! 2. Integrity and compliance verification after `SHRED ENCRYPTION KEY` on a populated
//!    `ENCRYPTED` column, while still catching real disk bit-flips in the ciphertext.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::TrajectDb;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::compliance::{
    verify_compliance_bundle_json, ComplianceEvidenceBundle,
};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::DbConfig;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_compliance_shred_{label}_{}_{}_{}",
        std::process::id(),
        now_unix_nanos(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_req(method: &str, path: &str, api_key: &str, body: Vec<u8>) -> HttpRequest {
    let mut headers = HashMap::new();
    headers.insert("authorization".into(), format!("Bearer {api_key}"));
    headers.insert("content-type".into(), "application/json".into());
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: String::new(),
        headers,
        body,
    }
}

fn format_pretty_reordered(v: &JsonValue) -> String {
    // Pretty-print with extra whitespace and reversed object key order without altering values.
    match v {
        JsonValue::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .rev()
                .map(|(k, val)| {
                    format!(
                        "  {} : {}",
                        JsonValue::String(k.clone()).to_canonical_string(),
                        format_pretty_reordered(val)
                    )
                })
                .collect();
            format!("{{\n{}\n}}", parts.join(",\n"))
        }
        JsonValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(format_pretty_reordered).collect();
            format!("[ {} ]", parts.join(" , "))
        }
        other => other.to_canonical_string(),
    }
}

// =================================================================================================
// 1. Strict Schema Validation of Compliance Evidence Bundles & Envelopes
// =================================================================================================

#[test]
fn compliance_verification_rejects_unexpected_unsigned_fields_at_every_level() {
    let dir = temp_dir("strict_bundle_fields");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_comp_key".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Fetch live signed compliance report envelope and public attestation key over HTTP routes.
    let rep_resp = handle_request(
        &db,
        &http_req("GET", "/api/v1/security/compliance-report", "admin_comp_key", Vec::new()),
    );
    assert_eq!(rep_resp.status, 200);
    let env_str = String::from_utf8(rep_resp.body).unwrap();
    let env_json = json::parse(&env_str).unwrap();
    let bundle_json = env_json.get("bundle").unwrap().clone();
    let vk = db.attestation_verifying_key().unwrap();

    // Positive controls: untouched bundle, untouched envelope, and whitespace-reformatted bundle.
    assert!(verify_compliance_bundle_json(&bundle_json.to_canonical_string(), &vk).unwrap());
    assert!(verify_compliance_bundle_json(&format_pretty_reordered(&bundle_json), &vk).unwrap());
    for (label, payload) in [
        ("raw_bundle", bundle_json.to_canonical_string()),
        ("http_envelope", env_str.clone()),
        ("pretty_bundle", format_pretty_reordered(&bundle_json)),
    ] {
        let verify_resp = handle_request(
            &db,
            &http_req(
                "POST",
                "/api/v1/security/compliance-report/verify",
                "admin_comp_key",
                payload.into_bytes(),
            ),
        );
        assert_eq!(
            verify_resp.status,
            200,
            "positive control '{label}' must return 200: {}",
            String::from_utf8_lossy(&verify_resp.body)
        );
        let parsed = json::parse(std::str::from_utf8(&verify_resp.body).unwrap()).unwrap();
        assert_eq!(parsed.get("signature_valid").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(parsed.get("valid").and_then(JsonValue::as_bool), Some(true));
    }

    // Build mutated bundles with unexpected unsigned fields at every object level.
    let mut cases: Vec<(&str, JsonValue)> = Vec::new();

    // 1. Top-level bundle field
    let mut top = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = top {
        m.insert(
            "auditor_signoff".into(),
            JsonValue::String("Approved with no exceptions".into()),
        );
    }
    cases.push(("top_level", top));

    // 2. security_posture nested object
    let mut posture = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = posture
        && let Some(JsonValue::Object(pm)) = m.get_mut("security_posture")
    {
        pm.insert("soc2_type2_certified".into(), JsonValue::Bool(true));
    }
    cases.push(("security_posture", posture));

    // 3. controls[] nested object
    let mut control = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = control
        && let Some(JsonValue::Array(arr)) = m.get_mut("controls")
        && let Some(JsonValue::Object(cm)) = arr.first_mut()
    {
        cm.insert(
            "status_override".into(),
            JsonValue::String("satisfied".into()),
        );
    }
    cases.push(("controls_entry", control));

    // 4. crypto_self_test nested object
    let mut post = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = post
        && let Some(JsonValue::Object(pm)) = m.get_mut("crypto_self_test")
    {
        pm.insert("fips_140_3_validated".into(), JsonValue::Bool(true));
    }
    cases.push(("crypto_self_test", post));

    // 5. crypto_self_test.primitives[] nested object
    let mut prim = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = prim
        && let Some(JsonValue::Object(pm)) = m.get_mut("crypto_self_test")
        && let Some(JsonValue::Array(arr)) = pm.get_mut("primitives")
        && let Some(JsonValue::Object(item)) = arr.first_mut()
    {
        item.insert("extra_attestation".into(), JsonValue::Bool(true));
    }
    cases.push(("crypto_self_test_primitive", prim));

    // 6. signature nested object
    let mut sig = bundle_json.clone();
    if let JsonValue::Object(ref mut m) = sig
        && let Some(JsonValue::Object(sm)) = m.get_mut("signature")
    {
        sm.insert("unsigned_note".into(), JsonValue::String("extra".into()));
    }
    cases.push(("signature_object", sig));

    // Verify all 6 bundle-level injections fail in library parser, HTTP verify route, AND CLI.
    let pk_path = dir.join("pk.json");
    fs::write(&pk_path, vk.to_json()).unwrap();
    let cli_bin = env!("CARGO_BIN_EXE_trajectdb");

    // CLI positive control on untouched bundle and envelope.
    let good_bundle_path = dir.join("good_bundle.json");
    fs::write(&good_bundle_path, bundle_json.to_canonical_string()).unwrap();
    let good_out = Command::new(cli_bin)
        .args([
            "verify-compliance",
            "--bundle",
            good_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        good_out.status.success(),
        "CLI verify-compliance must accept untouched bundle: stderr={}",
        String::from_utf8_lossy(&good_out.stderr)
    );

    let good_env_path = dir.join("good_env.json");
    fs::write(&good_env_path, &env_str).unwrap();
    let good_env_out = Command::new(cli_bin)
        .args([
            "verify-compliance",
            "--bundle",
            good_env_path.to_str().unwrap(),
            "--public-key",
            pk_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        good_env_out.status.success(),
        "CLI verify-compliance must accept untouched envelope: stderr={}",
        String::from_utf8_lossy(&good_env_out.stderr)
    );

    let pretty_bundle_path = dir.join("pretty_bundle.json");
    fs::write(&pretty_bundle_path, format_pretty_reordered(&bundle_json)).unwrap();
    let pretty_out = Command::new(cli_bin)
        .args([
            "verify-compliance",
            "--bundle",
            pretty_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        pretty_out.status.success(),
        "CLI verify-compliance must accept reformatted key-reordered bundle: stderr={}",
        String::from_utf8_lossy(&pretty_out.stderr)
    );

    // Verify that `HybridPqSignature::from_json_value` remains lenient on extra keys
    // (preserving v1.12.0 robotics flight-policy compatibility) while `from_json_value_strict`
    // rejects unexpected unsigned keys for compliance bundles.
    {
        let mut sig_with_extra = bundle_json.get("signature").unwrap().clone();
        if let JsonValue::Object(ref mut m) = sig_with_extra {
            m.insert("extra_policy_hint".into(), JsonValue::String("ok".into()));
        }
        assert!(
            trajectdb::crypto::proofs::HybridPqSignature::from_json_value(&sig_with_extra).is_ok(),
            "shared HybridPqSignature::from_json_value must stay lenient for non-compliance callers"
        );
        let strict_err =
            trajectdb::crypto::proofs::HybridPqSignature::from_json_value_strict(&sig_with_extra)
                .unwrap_err();
        assert!(
            strict_err.to_string().contains("unexpected unsigned field"),
            "HybridPqSignature::from_json_value_strict must reject extra keys, got: {strict_err}"
        );
    }

    for (label, bad_val) in &cases {
        let bad_str = bad_val.to_canonical_string();
        let parse_err = ComplianceEvidenceBundle::from_json(&bad_str).unwrap_err();
        assert!(
            parse_err.to_string().contains("unexpected unsigned field"),
            "case '{label}' expected unexpected unsigned field error, got: {parse_err}"
        );

        let verify_resp = handle_request(
            &db,
            &http_req(
                "POST",
                "/api/v1/security/compliance-report/verify",
                "admin_comp_key",
                bad_str.clone().into_bytes(),
            ),
        );
        assert_eq!(
            verify_resp.status,
            400,
            "HTTP verify must reject case '{label}' with 400, got {}: {}",
            verify_resp.status,
            String::from_utf8_lossy(&verify_resp.body)
        );

        let bad_path = dir.join(format!("bad_{label}.json"));
        fs::write(&bad_path, &bad_str).unwrap();
        let cli_out = Command::new(cli_bin)
            .args([
                "verify-compliance",
                "--bundle",
                bad_path.to_str().unwrap(),
                "--public-key",
                pk_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !cli_out.status.success(),
            "CLI verify-compliance must fail non-zero for case '{label}'"
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&cli_out.stdout),
            String::from_utf8_lossy(&cli_out.stderr)
        );
        assert!(
            combined.contains("unexpected unsigned field"),
            "CLI output for '{label}' must mention unexpected unsigned field: {combined}"
        );
    }

    // 7. Envelope-level unexpected unsigned field must also be rejected by HTTP verify route.
    let mut bad_env = env_json.clone();
    if let JsonValue::Object(ref mut m) = bad_env {
        m.insert("extra_envelope_claim".into(), JsonValue::Bool(true));
    }
    let bad_env_resp = handle_request(
        &db,
        &http_req(
            "POST",
            "/api/v1/security/compliance-report/verify",
            "admin_comp_key",
            bad_env.to_canonical_string().into_bytes(),
        ),
    );
    assert_eq!(
        bad_env_resp.status,
        400,
        "HTTP verify must reject extra unsigned envelope field with 400: {}",
        String::from_utf8_lossy(&bad_env_resp.body)
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 2. Integrity and Compliance Verification After SHRED ENCRYPTION KEY on Populated Encrypted Column
// =================================================================================================

#[test]
fn compliance_and_integrity_succeed_after_shred_encryption_key_and_still_catch_bitrot() {
    let dir = temp_dir("shred_compliance_integrity");
    let master_key = [0x3Cu8; 32];

    let open_db = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["admin_shred_key".into()];
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        TrajectDb::open(cfg).unwrap()
    };

    let ctseg_path: PathBuf;
    {
        let db = open_db();
        db.query("CREATE ENCRYPTION KEY 'k1'").unwrap();
        db.query(
            "CREATE TABLE enc_t (id Int64, s String ENCRYPTED WITH KEY 'k1') ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO enc_t VALUES (1, 'VAL1'), (2, 'VAL2'), (3, 'VAL3')")
            .unwrap();
        db.flush().unwrap();
        db.custom_tables().flush_table("enc_t").unwrap();

        ctseg_path = dir
            .join("custom_tables")
            .join("enc_t")
            .join("seg_000001.ctseg");
        assert!(ctseg_path.exists(), "expected flushed .ctseg at {ctseg_path:?}");

        // Before shred: integrity and compliance pass.
        let pre_scrub = db.verify_integrity().unwrap();
        assert!(pre_scrub.is_healthy(), "{:?}", pre_scrub.corruptions_found);
        assert!(pre_scrub.shredded_columns.is_empty());
        let pre_resp = handle_request(
            &db,
            &http_req("GET", "/api/v1/security/compliance-report", "admin_shred_key", Vec::new()),
        );
        assert_eq!(pre_resp.status, 200);

        // Shred key `k1` and prove erasure.
        db.query("SHRED ENCRYPTION KEY 'k1'").unwrap();
        db.query("PROVE ERASURE 'k1'").unwrap();

        // Reading the shredded column remains denied.
        assert!(db.query("SELECT id, s FROM enc_t").is_err());

        // VERIFY INTEGRITY must NOT count the ledger-recorded shredded column as corruption,
        // and must report it in `shredded_columns`.
        let post_scrub = db.verify_integrity().unwrap();
        assert!(
            post_scrub.is_healthy(),
            "shredded column must not be reported as corruption: {:?}",
            post_scrub.corruptions_found
        );
        assert!(
            post_scrub
                .shredded_columns
                .iter()
                .any(|c| c.contains("enc_t") && c.contains("'s'") && c.contains("'k1'")),
            "expected shredded column entry, got {:?}",
            post_scrub.shredded_columns
        );

        // VERIFY COMPLIANCE (SQL + HTTP) must succeed after SHRED ENCRYPTION KEY.
        db.query("VERIFY COMPLIANCE").unwrap();
        let post_resp = handle_request(
            &db,
            &http_req("GET", "/api/v1/security/compliance-report", "admin_shred_key", Vec::new()),
        );
        assert_eq!(
            post_resp.status,
            200,
            "GET /api/v1/security/compliance-report failed after shred: {}",
            String::from_utf8_lossy(&post_resp.body)
        );
    }

    // Restart cleanly and confirm integrity + compliance still succeed.
    {
        let db = open_db();
        let restart_scrub = db.verify_integrity().unwrap();
        assert!(
            restart_scrub.is_healthy(),
            "post-restart scrub failed: {:?}",
            restart_scrub.corruptions_found
        );
        assert!(!restart_scrub.shredded_columns.is_empty());
        db.query("VERIFY COMPLIANCE").unwrap();
        let restart_resp = handle_request(
            &db,
            &http_req("GET", "/api/v1/security/compliance-report", "admin_shred_key", Vec::new()),
        );
        assert_eq!(restart_resp.status, 200);

        // Genuine bit-flip in the `.ctseg` file MUST still be caught as corruption and refuse compliance!
        let mut bytes = fs::read(&ctseg_path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        fs::write(&ctseg_path, &bytes).unwrap();

        let corrupt_scrub = db.verify_integrity().unwrap();
        assert!(
            !corrupt_scrub.is_healthy(),
            "real bit-flip in .ctseg with shredded column MUST still fail verify_integrity"
        );
        assert!(
            db.verify_compliance().is_err(),
            "real bit-flip in .ctseg MUST refuse verify_compliance"
        );
        let corrupt_resp = handle_request(
            &db,
            &http_req("GET", "/api/v1/security/compliance-report", "admin_shred_key", Vec::new()),
        );
        assert_eq!(corrupt_resp.status, 500);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn compliance_and_integrity_succeed_after_shred_with_all_null_string_tiles() {
    let dir = temp_dir("shred_all_null_tile");
    let master_key = [0x4Du8; 32];

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_shred_null_key".into()];
    cfg.key_ring = Some(KeyRing::new(1, master_key));
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ENCRYPTION KEY 'k1'").unwrap();
    db.query(
        "CREATE TABLE enc_null (id Int64, s Nullable(String) ENCRYPTED WITH KEY 'k1') \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    // Insert 33,056 rows in a single segment: first 32,768 rows have NULL `s` (producing an
    // entire empty sealed tile in `CTSEG_CODEC_STRING_TILED_AEAD`), followed by 288 distinct
    // strings in tile 1 (`non_null_count == 288 >= 256` and 100% distinct >= 95% threshold) so
    // the encoder circumvention dictionary encoding and writes `COL_ENC_STRING_TILED_ZSTD` ->
    // `CTSEG_CODEC_STRING_TILED_AEAD` (codec 6).
    let pad = "x".repeat(256);
    let mut rows = Vec::with_capacity(33_056);
    for id in 0..33_056i64 {
        let mut r = std::collections::BTreeMap::new();
        r.insert("id".into(), JsonValue::Int(id));
        if id < 32_768 {
            r.insert("s".into(), JsonValue::Null);
        } else {
            r.insert("s".into(), JsonValue::String(format!("secret_unique_val_{id:08}_{pad}")));
        }
        rows.push(r);
    }
    db.insert_custom_rows("enc_null", rows).unwrap();
    db.flush().unwrap();
    db.custom_tables().flush_table("enc_null").unwrap();

    // Prove non-vacuously that the flushed `.ctseg` actually wrote `CTSEG_CODEC_STRING_TILED_AEAD`
    // (codec 6) with at least one empty sealed tile (tile 0, all-NULL).
    let codecs = db
        .custom_tables()
        .column_block_codecs("enc_null", "s")
        .unwrap();
    assert!(
        codecs.iter().any(|&(codec, empty_tiles)| codec == 6 && empty_tiles >= 1),
        "expected CTSEG_CODEC_STRING_TILED_AEAD (codec 6) with >= 1 empty sealed tile, got: {codecs:?}"
    );

    db.query("SHRED ENCRYPTION KEY 'k1'").unwrap();
    let scrub = db.verify_integrity().unwrap();
    assert!(
        scrub.is_healthy(),
        "all-NULL sealed tile on shredded Nullable(String) must pass scrub: {:?}",
        scrub.corruptions_found
    );
    assert!(
        scrub
            .shredded_columns
            .iter()
            .any(|c| c.contains("enc_null") && c.contains("'s'") && c.contains("'k1'")),
        "expected shredded_columns entry for enc_null.s, got {:?}",
        scrub.shredded_columns
    );
    db.query("VERIFY COMPLIANCE").unwrap();
    let resp = handle_request(
        &db,
        &http_req(
            "GET",
            "/api/v1/security/compliance-report",
            "admin_shred_null_key",
            Vec::new(),
        ),
    );
    assert_eq!(resp.status, 200);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
