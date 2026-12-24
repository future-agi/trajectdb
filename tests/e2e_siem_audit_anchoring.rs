//! Regression tests:
//! SIEM audit chain must be keyed and anchor-checkpointed so offline truncation, offline full
//! unkeyed rewrite, live truncation before next append, and HTTP restart after truncation all
//! report `valid: false`.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Output};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId};
use trajectdb::security::enterprise::{AuditEvent, AuditLogger};
use trajectdb::security::RoleDef;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::DbError;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra72_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Public unkeyed v1 BLAKE3 formula (what an attacker without the server MAC key can compute).
fn unkeyed_v1_hash(ev: &AuditEvent) -> String {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-siem-audit-v1:");
    h.update(&ev.seq.to_le_bytes());
    h.update(&ev.ts_ns.to_le_bytes());
    for field in [
        ev.prev_hash.as_str(),
        ev.actor.as_str(),
        ev.role.as_str(),
        ev.tenant.as_str(),
        ev.action.as_str(),
        ev.resource.as_str(),
        ev.outcome.as_str(),
    ] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    let bytes = h.finalize();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect test http server");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let hdr_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let hdr_str = std::str::from_utf8(&resp[..hdr_end]).unwrap();
    let status: u16 = hdr_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, resp[hdr_end + 4..].to_vec())
}

/// Run `trajectdb verify-compliance` with the ambient URL and key variables removed, so only
/// `trajectdb_url_env` (when given) reaches the child as `TRAJECTDB_URL`.
fn run_verify_compliance(args: &[&str], trajectdb_url_env: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    cmd.arg("verify-compliance")
        .args(args)
        .env_remove("TRAJECTDB_URL")
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE");
    if let Some(url) = trajectdb_url_env {
        cmd.env("TRAJECTDB_URL", url);
    }
    cmd.output().expect("run trajectdb verify-compliance")
}

#[test]
fn test_case_a_offline_truncation_detected_on_reopen() {
    let dir = temp_dir("case_a");
    let path = dir.join("audit").join("siem_audit.jsonl");

    {
        let logger = AuditLogger::open(&path, true).unwrap();
        logger.log_event("alice", "admin", "acme", "q1", "/query", "allow").unwrap();
        logger.log_event("bob", "analyst", "acme", "q2", "/query", "deny").unwrap();
        logger.log_event("carol", "admin", "acme", "q3", "/query", "allow").unwrap();
        let rep = logger.verify_chain().unwrap();
        assert!(rep.valid, "positive control before truncation must be valid");
        assert_eq!(rep.total_entries, 3);
    }

    // Offline truncation: keep only lines 1..2.
    let lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(lines.len(), 3);
    fs::write(&path, format!("{}\n{}\n", lines[0], lines[1])).unwrap();

    let reopened = AuditLogger::open(&path, true).unwrap();
    let rep = reopened.verify_chain().unwrap();
    assert!(
        !rep.valid,
        "TRA-72(a): offline truncation of siem_audit.jsonl MUST fail verify_chain(), got {rep:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_case_b_offline_unkeyed_rewrite_detected_on_reopen() {
    let dir = temp_dir("case_b");
    let path = dir.join("audit").join("siem_audit.jsonl");

    {
        let logger = AuditLogger::open(&path, true).unwrap();
        logger.log_event("alice", "admin", "acme", "q1", "/query", "allow").unwrap();
        logger.log_event("bob", "analyst", "acme", "q2", "/query", "deny").unwrap();
        logger.log_event("carol", "admin", "acme", "q3", "/query", "allow").unwrap();
        assert!(logger.verify_chain().unwrap().valid);
    }

    // Attacker edits line 2 outcome from "deny" -> "allow" and recomputes lines 2-3 with unkeyed v1 formula.
    let raw = fs::read_to_string(&path).unwrap();
    let mut events: Vec<AuditEvent> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| AuditEvent::from_json(&json::parse(l).unwrap()).unwrap())
        .collect();
    assert_eq!(events.len(), 3);

    events[1].outcome = "allow".to_string();
    events[1].entry_hash = unkeyed_v1_hash(&events[1]);
    events[2].prev_hash = events[1].entry_hash.clone();
    events[2].entry_hash = unkeyed_v1_hash(&events[2]);

    let forged: String = events
        .iter()
        .map(|e| format!("{}\n", e.to_json().to_canonical_string()))
        .collect();
    fs::write(&path, forged).unwrap();

    let reopened = AuditLogger::open(&path, true).unwrap();
    let rep = reopened.verify_chain().unwrap();
    assert!(
        !rep.valid,
        "TRA-72(b): offline unkeyed rewrite of lines 2-3 MUST fail verify_chain(), got {rep:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_case_c_live_truncation_detected_without_append() {
    let dir = temp_dir("case_c");
    let path = dir.join("audit").join("siem_audit.jsonl");

    let logger = AuditLogger::open(&path, true).unwrap();
    logger.log_event("alice", "admin", "acme", "q1", "/query", "allow").unwrap();
    logger.log_event("bob", "analyst", "acme", "q2", "/query", "deny").unwrap();
    logger.log_event("carol", "admin", "acme", "q3", "/query", "allow").unwrap();
    assert!(logger.verify_chain().unwrap().valid);

    // Cut last line while logger is still running, then call verify_chain() without appending.
    let lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|s| s.to_string())
        .collect();
    fs::write(&path, format!("{}\n{}\n", lines[0], lines[1])).unwrap();

    let rep = logger.verify_chain().unwrap();
    assert!(
        !rep.valid,
        "TRA-72(c): live truncation before next append MUST fail verify_chain(), got {rep:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_case_d_http_restart_after_truncation_reports_invalid() {
    let dir = temp_dir("case_d_http");

    // 1. Start server, run authenticated requests, verify valid:true.
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["tra72_admin_key".into()];
        let db = TrajectDb::open(cfg).unwrap();
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let addr = srv.addr.clone();

        for _ in 0..3 {
            let (st, _) = http_req(
                &addr,
                "POST",
                "/api/v1/query",
                &[("X-Api-Key", "tra72_admin_key")],
                br#"{"query":"SELECT 1"}"#,
            );
            assert_eq!(st, 200);
        }

        let (st, body) = http_req(
            &addr,
            "GET",
            "/api/v1/audit/verify",
            &[("X-Api-Key", "tra72_admin_key")],
            b"",
        );
        assert_eq!(st, 200);
        let parsed = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
        assert_eq!(
            parsed.get("valid"),
            Some(&JsonValue::Bool(true)),
            "positive control HTTP /api/v1/audit/verify must be valid:true, got {parsed:?}"
        );
        let total = parsed
            .get("total_entries")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        assert!(total >= 3, "expected >= 3 audit entries, got {total}");
        drop(srv);
    }

    // 2. Stop server and delete the last 2 lines of D/audit/siem_audit.jsonl.
    let audit_path = dir.join("audit").join("siem_audit.jsonl");
    let lines: Vec<String> = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .map(|s| s.to_string())
        .collect();
    assert!(lines.len() >= 3);
    let truncated = format!("{}\n", lines[..lines.len() - 2].join("\n"));
    fs::write(&audit_path, truncated).unwrap();

    // 3. Restart server (wait briefly for previous HTTP accept thread to drop its db handle)
    // and call GET /api/v1/audit/verify -> MUST return valid:false!
    {
        let db = {
            let mut last_err = None;
            let mut opened = None;
            for _ in 0..100 {
                let mut cfg = DbConfig::new(&dir);
                cfg.api_keys = vec!["tra72_admin_key".into()];
                match TrajectDb::open(cfg) {
                    Ok(d) => {
                        opened = Some(d);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                }
            }
            opened.unwrap_or_else(|| panic!("reopen TrajectDb failed: {last_err:?}"))
        };
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        let addr = srv.addr.clone();

        let (st, body) = http_req(
            &addr,
            "GET",
            "/api/v1/audit/verify",
            &[("X-Api-Key", "tra72_admin_key")],
            b"",
        );
        assert_eq!(st, 200);
        let parsed = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
        assert_eq!(
            parsed.get("valid"),
            Some(&JsonValue::Bool(false)),
            "TRA-72(d): HTTP /api/v1/audit/verify after offline truncation MUST return valid:false, got {parsed:?}"
        );
        drop(srv);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Buffered read outcomes are anchored by the 256-record bound, the next synchronized event,
/// `Drop`, or `AuditLogger::flush_checkpoint`, which `serve` and `reader` call at graceful
/// shutdown because process exit does not run `Drop`. The files captured right after that call
/// are what an unclean stop leaves on disk: cutting a trailing buffered record from them must
/// make the reopened ledger fail verification.
#[test]
fn test_shutdown_checkpoint_anchors_buffered_read_outcomes() {
    let dir = temp_dir("shutdown_checkpoint");
    let path = dir.join("audit").join("siem_audit.jsonl");
    let stopped = temp_dir("shutdown_checkpoint_stopped");
    let stopped_path = stopped.join("audit").join("siem_audit.jsonl");
    fs::create_dir_all(stopped_path.parent().unwrap()).unwrap();
    let anchored_entries = |anchor: &PathBuf| {
        let raw = fs::read_to_string(anchor).unwrap();
        json::parse(raw.trim())
            .unwrap()
            .get("total_entries")
            .and_then(|v| v.as_i64())
            .unwrap()
    };

    let logger = AuditLogger::open(&path, true).unwrap();
    for i in 0..5 {
        logger
            .log_event_buffered("alice", "analyst", "acme", "sql.query", format!("SELECT {i}"), "allow")
            .unwrap();
    }
    logger.flush_checkpoint().unwrap();
    assert_eq!(anchored_entries(&dir.join(".siem_audit_anchor.json")), 5);

    // Capture checkpoint, MAC key and ledger while the logger is still open, as SIGKILL leaves
    // them, and cut the trailing buffered record from the captured ledger.
    for name in [".siem_audit_anchor.json", ".siem_audit_mac.key"] {
        fs::copy(dir.join(name), stopped.join(name)).unwrap();
    }
    let lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(lines.len(), 5);
    fs::write(&stopped_path, format!("{}\n", lines[..4].join("\n"))).unwrap();

    let reopened = AuditLogger::open(&stopped_path, true).unwrap();
    let rep = reopened.verify_chain().unwrap();
    assert!(
        !rep.valid,
        "TRA-72: cutting a buffered record anchored at graceful shutdown MUST fail verify_chain(), got {rep:?}"
    );

    drop(reopened);
    drop(logger);
    let _ = fs::remove_dir_all(&stopped);
    let _ = fs::remove_dir_all(&dir);
}

/// Control for case (d): a clean stop and restart with the ledger and checkpoint untouched keeps
/// `GET /api/v1/audit/verify` at `valid: true`, so case (d)'s `valid: false` comes from the
/// truncation and not from the restart itself.
#[test]
fn test_case_d_control_http_clean_restart_stays_valid() {
    let dir = temp_dir("case_d_control");
    let key = "tra72_admin_key";
    let verify = |addr: &str| {
        let (st, body) = http_req(addr, "GET", "/api/v1/audit/verify", &[("X-Api-Key", key)], b"");
        assert_eq!(st, 200);
        json::parse(std::str::from_utf8(&body).unwrap()).unwrap()
    };

    let before_total = {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec![key.into()];
        let db = TrajectDb::open(cfg).unwrap();
        let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        for _ in 0..3 {
            let (st, _) = http_req(
                &srv.addr,
                "POST",
                "/api/v1/query",
                &[("X-Api-Key", key)],
                br#"{"query":"SELECT 1"}"#,
            );
            assert_eq!(st, 200);
        }
        let parsed = verify(&srv.addr);
        assert_eq!(
            parsed.get("valid"),
            Some(&JsonValue::Bool(true)),
            "positive control before restart must be valid:true, got {parsed:?}"
        );
        let total = parsed
            .get("total_entries")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        assert!(total >= 3, "expected >= 3 audit entries, got {total}");
        drop(srv);
        total
    };

    // Restart without touching the ledger (same retry as case (d) while the previous HTTP
    // threads release their db handle).
    let db = {
        let mut last_err = None;
        let mut opened = None;
        for _ in 0..100 {
            let mut cfg = DbConfig::new(&dir);
            cfg.api_keys = vec![key.into()];
            match TrajectDb::open(cfg) {
                Ok(d) => {
                    opened = Some(d);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        opened.unwrap_or_else(|| panic!("reopen TrajectDb failed: {last_err:?}"))
    };
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let parsed = verify(&srv.addr);
    assert_eq!(
        parsed.get("valid"),
        Some(&JsonValue::Bool(true)),
        "TRA-72(d) control: a clean restart with an untouched ledger MUST stay valid:true, got {parsed:?}"
    );
    assert!(
        parsed.get("checkpoint_problem").is_none(),
        "clean restart must not report a checkpoint problem: {parsed:?}"
    );
    let after_total = parsed
        .get("total_entries")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    assert!(
        after_total >= before_total,
        "restart lost audit entries: {after_total} < {before_total}"
    );
    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// The checkpoint records the identifier of the key that wrote it, so an edited checkpoint read
/// with the same key passes the key check and must fail the checkpoint MAC. Lowering the recorded
/// count without the key is reported as a MAC mismatch, verification fails and appends are
/// refused. Restoring the original checkpoint is the control.
#[test]
fn test_anchor_mac_mismatch_with_same_key_is_reported() {
    let dir = temp_dir("anchor_mac_same_key");
    let path = dir.join("audit").join("siem_audit.jsonl");
    let anchor = dir.join(".siem_audit_anchor.json");
    {
        let logger = AuditLogger::open(&path, true).unwrap();
        logger.log_event("alice", "admin", "acme", "q1", "/query", "allow").unwrap();
        logger.log_event("bob", "analyst", "acme", "q2", "/query", "deny").unwrap();
        logger.log_event("carol", "admin", "acme", "q3", "/query", "allow").unwrap();
        assert!(logger.verify_chain().unwrap().valid);
    }

    let original = fs::read_to_string(&anchor).unwrap();
    let mut forged = json::parse(original.trim()).unwrap();
    match &mut forged {
        JsonValue::Object(fields) => {
            assert_eq!(
                fields.get("total_entries").and_then(|v| v.as_i64()),
                Some(3),
                "unexpected checkpoint: {original}"
            );
            assert!(
                fields.contains_key("key_id") && fields.contains_key("mac"),
                "checkpoint must carry key_id and mac: {original}"
            );
            // Keep key_id and mac; claim one fewer record.
            fields.insert("total_entries".into(), JsonValue::Int(2));
        }
        other => panic!("checkpoint is not a JSON object: {other:?}"),
    }
    fs::write(&anchor, format!("{}\n", forged.to_canonical_string())).unwrap();
    let ledger_before = fs::read(&path).unwrap();

    {
        let reopened = AuditLogger::open(&path, true).unwrap();
        assert_eq!(
            reopened.checkpoint_problem().as_deref(),
            Some("audit checkpoint MAC mismatch; check the original key source"),
            "an edited checkpoint under the same key must be reported as a MAC mismatch"
        );
        let rep = reopened.verify_chain().unwrap();
        assert!(!rep.valid, "TRA-72: edited checkpoint MUST fail verify_chain(), got {rep:?}");
        assert!(
            reopened
                .log_event("mallory", "admin", "acme", "q4", "/query", "allow")
                .is_err(),
            "appends must be refused while the checkpoint MAC does not verify"
        );
    }
    assert_eq!(
        fs::read(&path).unwrap(),
        ledger_before,
        "a refused append must leave the ledger unchanged"
    );

    // Control: the original checkpoint verifies under the same key.
    fs::write(&anchor, &original).unwrap();
    let restored = AuditLogger::open(&path, true).unwrap();
    assert_eq!(restored.checkpoint_problem(), None);
    let rep = restored.verify_chain().unwrap();
    assert!(
        rep.valid && rep.total_entries == 3,
        "restored checkpoint must verify, got {rep:?}"
    );
    drop(restored);
    let _ = fs::remove_dir_all(&dir);
}

/// Erasure receipts bind the audit tip recorded at shred time. When the chain verifies but no
/// longer contains that tip (here the ledger and its checkpoint were deleted together while the
/// database was stopped, a documented local limit), PROVE ERASURE must refuse and VERIFY PROOF
/// must report the audit check as failed, although the receipt signature still verifies.
#[test]
fn test_erasure_proof_requires_recorded_tip_in_verified_chain() {
    let dir = temp_dir("erasure_tip_absent");
    let open = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, [0x42u8; 32]));
        TrajectDb::open(cfg).unwrap()
    };

    let db = open();
    db.create_named_encryption_key("tra72_erase_k", [0x22u8; 32])
        .unwrap();
    assert!(db.shred_named_encryption_key("tra72_erase_k").unwrap());
    let receipt = db.prove_erasure("tra72_erase_k").unwrap();
    let receipt_json = receipt.to_json_value().to_canonical_string();
    let before = db.verify_proof_json(&receipt_json).unwrap();
    assert_eq!(
        before.get("audit_chain_valid").and_then(|v| v.as_bool()),
        Some(true),
        "positive control: {before:?}"
    );
    assert_eq!(
        before.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "positive control: {before:?}"
    );
    drop(db);

    // Delete the ledger and its checkpoint together while stopped. The MAC key file stays.
    fs::remove_file(dir.join("audit").join("siem_audit.jsonl")).unwrap();
    fs::remove_file(dir.join(".siem_audit_anchor.json")).unwrap();

    let db = open();
    let chain = db.audit_logger().verify_chain().unwrap();
    assert!(
        chain.valid,
        "precondition: the restarted chain itself verifies, got {chain:?}"
    );
    let tip_hex: String = receipt
        .audit_chain_tip
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!db.audit_logger().contains_verified_tip(&tip_hex).unwrap());

    match db.prove_erasure("tra72_erase_k") {
        Err(DbError::Corruption(msg)) => assert!(
            msg.contains("refusing to issue erasure proof"),
            "unexpected refusal: {msg}"
        ),
        other => panic!(
            "TRA-72: PROVE ERASURE MUST refuse when the recorded tip is absent from a valid chain, got {other:?}"
        ),
    }
    let after = db.verify_proof_json(&receipt_json).unwrap();
    assert_eq!(
        after.get("receipt_signature_valid").and_then(|v| v.as_bool()),
        Some(true),
        "the receipt signature itself is unchanged: {after:?}"
    );
    assert_eq!(
        after.get("key_currently_shredded").and_then(|v| v.as_bool()),
        Some(true),
        "the key is still retired: {after:?}"
    );
    assert_eq!(
        after.get("audit_chain_valid").and_then(|v| v.as_bool()),
        Some(false),
        "TRA-72: VERIFY PROOF MUST fail the audit check when the recorded tip is absent: {after:?}"
    );
    assert_eq!(
        after.get("valid").and_then(|v| v.as_bool()),
        Some(false),
        "TRA-72: VERIFY PROOF MUST report valid:false when the recorded tip is absent: {after:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Compliance bundles record `audit_chain_head_hash` and `audit_entries_count` when issued.
/// Re-checking a stored bundle against the ledger must require that tip at that count: a fresh
/// bundle passes, a bundle whose ledger was reset (ledger and checkpoint deleted together while
/// stopped, a documented local limit) fails the audit check although its signature still
/// verifies, and a field-tampered bundle never passes and never reaches the ledger check.
#[test]
fn test_compliance_bundle_requires_recorded_tip_at_recorded_count() {
    let dir = temp_dir("compliance_bundle_tip");
    // A master key ring persists the attestation key, so the reopened node still recognises
    // the bundle signature (without one the key is kept in memory only).
    let open = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(KeyRing::new(1, [0x42u8; 32]));
        TrajectDb::open(cfg).unwrap()
    };
    let flag = |v: &JsonValue, key: &str| v.get(key).and_then(|x| x.as_bool());

    let db = open();
    db.audit_logger()
        .log_event("alice", "admin", "acme", "q1", "/query", "allow")
        .unwrap();
    db.audit_logger()
        .log_event("bob", "analyst", "acme", "q2", "/query", "deny")
        .unwrap();
    let bundle = db.verify_compliance().unwrap();
    let count = bundle.security_posture.audit_entries_count;
    assert!(count > 0, "the bundle must be issued at a count above 0, got {count}");
    let bundle_json = bundle.to_json();

    // (i) Positive control.
    let ok = db.verify_compliance_bundle_in_ledger(&bundle_json).unwrap();
    assert_eq!(flag(&ok, "signature_valid"), Some(true), "positive control: {ok:?}");
    assert_eq!(flag(&ok, "audit_chain_valid"), Some(true), "positive control: {ok:?}");
    assert_eq!(flag(&ok, "valid"), Some(true), "positive control: {ok:?}");

    // (iii) Field-tampered bundles: a changed count and a changed digest character.
    let mut bad_count = bundle.clone();
    bad_count.security_posture.audit_entries_count = count + 1;
    let mut bad_digest = bundle.clone();
    let replacement = if bad_digest.bundle_digest.starts_with('0') { "1" } else { "0" };
    bad_digest.bundle_digest.replace_range(0..1, replacement);
    assert_ne!(bad_digest.bundle_digest, bundle.bundle_digest);
    for (label, bad) in [("audit_entries_count + 1", &bad_count), ("bundle_digest", &bad_digest)] {
        let out = db.verify_compliance_bundle_in_ledger(&bad.to_json()).unwrap();
        assert_eq!(
            flag(&out, "signature_valid"),
            Some(false),
            "TRA-72: a bundle with a tampered {label} MUST fail its signature: {out:?}"
        );
        assert_eq!(
            flag(&out, "audit_chain_valid"),
            Some(false),
            "TRA-72: a bundle with a tampered {label} MUST NOT pass the ledger check: {out:?}"
        );
        assert_eq!(flag(&out, "valid"), Some(false), "{label}: {out:?}");
    }
    drop(db);

    // (ii) Reset: delete the ledger and its checkpoint together while stopped. The MAC key file
    // and the attestation key stay.
    fs::remove_file(dir.join("audit").join("siem_audit.jsonl")).unwrap();
    fs::remove_file(dir.join(".siem_audit_anchor.json")).unwrap();

    let db = open();
    db.audit_logger()
        .log_event("carol", "admin", "acme", "q3", "/query", "allow")
        .unwrap();
    db.audit_logger()
        .log_event("dave", "admin", "acme", "q4", "/query", "allow")
        .unwrap();
    let chain = db.audit_logger().verify_chain().unwrap();
    assert!(
        chain.valid,
        "precondition: the restarted chain itself verifies, got {chain:?}"
    );
    let after = db.verify_compliance_bundle_in_ledger(&bundle_json).unwrap();
    assert_eq!(
        flag(&after, "signature_valid"),
        Some(true),
        "the bundle signature itself is unchanged: {after:?}"
    );
    assert_eq!(
        flag(&after, "audit_chain_valid"),
        Some(false),
        "TRA-72: a bundle whose recorded tip is no longer entry {count} of the ledger MUST fail the audit check: {after:?}"
    );
    assert_eq!(
        flag(&after, "valid"),
        Some(false),
        "TRA-72: a bundle whose recorded tip is gone MUST report valid:false: {after:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// `POST /api/v1/security/compliance-report/verify` is superuser only. A non-superuser admin gets
/// 403 and the denial is recorded in the ledger; a superuser who posts the saved
/// `GET /api/v1/security/compliance-report` envelope gets `valid: true`.
#[test]
fn test_http_compliance_bundle_ledger_check_is_superuser_only() {
    let dir = temp_dir("compliance_verify_http");
    let route = "/api/v1/security/compliance-report/verify";
    let super_auth = ("Authorization", "Bearer tra72_super_key");
    let admin_auth = ("Authorization", "Bearer tra72_ops_admin_key");

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["tra72_super_key".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(RoleDef {
        role_name: "tra72_ops_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("tra72_ops_admin", Some("tra72_ops_admin_key"))
        .unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let (st, envelope) = http_req(
        &addr,
        "GET",
        "/api/v1/security/compliance-report",
        &[super_auth],
        b"",
    );
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&envelope));

    let (st, denied_body) = http_req(&addr, "POST", route, &[admin_auth], &envelope);
    assert_eq!(
        st,
        403,
        "TRA-72: a non-superuser MUST be refused: {}",
        String::from_utf8_lossy(&denied_body)
    );
    let denied = db
        .audit_logger()
        .query_logs(1_000, Some("auth.denied"))
        .unwrap();
    let resource = format!("POST {route}");
    assert!(
        denied
            .iter()
            .any(|ev| ev.action == "auth.denied" && ev.resource == resource && ev.outcome == "deny"),
        "the refused request MUST leave an auth.denied record for {resource}: {denied:?}"
    );

    let (st, body) = http_req(&addr, "POST", route, &[super_auth], &envelope);
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
    let parsed = json::parse(std::str::from_utf8(&body).unwrap()).unwrap();
    for key in ["signature_valid", "audit_chain_valid", "valid"] {
        assert_eq!(
            parsed.get(key),
            Some(&JsonValue::Bool(true)),
            "superuser re-check of a fresh report: {key} must be true, got {parsed:?}"
        );
    }

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// CLI path of the stored-bundle ledger check, `verify-compliance --bundle --url`, against two
/// live nodes A (issuer) and B (another attestation key):
/// (a) `--url A` passes and prints `Ledger Check:`; with `--json` it adds `ledger_check`. That
///     saved output is a report, not `--bundle` input, and is rejected naming `ledger_check`;
///     without that field it verifies offline.
/// (b) `--url B` fails with the signature error.
/// (c) `TRAJECTDB_URL=B` without `--url` stays offline: exit 0, no `Ledger Check:`.
/// (d) After A's ledger and checkpoint are deleted together while it is stopped, `--url A` fails
///     with the missing-tip error, not the signature error.
#[test]
fn test_cli_verify_compliance_bundle_ledger_check() {
    let dir_a = temp_dir("cli_ledger_a");
    let dir_b = temp_dir("cli_ledger_b");
    let out_dir = temp_dir("cli_ledger_out");
    let key_a = "tra72_cli_super_a";
    let key_b = "tra72_cli_super_b";
    let signature_err = "did not accept the bundle signature";
    let missing_tip_err = "is not entry";

    // A master key ring persists A's attestation key, so the restarted A in (d) still accepts the
    // bundle signature and the failure is the missing tip.
    let open_a = || {
        let mut cfg = DbConfig::new(&dir_a);
        cfg.api_keys = vec![key_a.into()];
        cfg.key_ring = Some(KeyRing::new(1, [0x42u8; 32]));
        TrajectDb::open(cfg)
    };
    // Retry while the previous HTTP threads release their db handle (as in case (d)).
    let reopen_a = || {
        let mut last_err = None;
        for _ in 0..100 {
            match open_a() {
                Ok(db) => return db,
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }
        panic!("reopen server A failed: {last_err:?}");
    };

    let db_a = open_a().unwrap();
    db_a.audit_logger()
        .log_event("alice", "admin", "acme", "q1", "/query", "allow")
        .unwrap();
    db_a.audit_logger()
        .log_event("bob", "analyst", "acme", "q2", "/query", "deny")
        .unwrap();
    let bundle = db_a.verify_compliance().unwrap();
    let count = bundle.security_posture.audit_entries_count;
    assert!(count > 0, "the bundle must be issued at a count above 0, got {count}");
    let pk_a = db_a.attestation_public_key_json().unwrap();
    let bundle_path = out_dir.join("bundle_a.json");
    let pk_a_path = out_dir.join("attestation_pk_a.json");
    fs::write(&bundle_path, bundle.to_json()).unwrap();
    fs::write(&pk_a_path, pk_a.to_canonical_string()).unwrap();
    let srv_a = spawn_server_with_config(db_a.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let url_a = format!("http://{}", srv_a.addr);

    let mut cfg_b = DbConfig::new(&dir_b);
    cfg_b.api_keys = vec![key_b.into()];
    let db_b = TrajectDb::open(cfg_b).unwrap();
    // Provision B's own attestation key so B answers with a signature verdict.
    let pk_b = db_b.attestation_public_key_json().unwrap();
    assert_ne!(
        pk_b.get("key_id"),
        pk_a.get("key_id"),
        "precondition: A and B must hold different attestation keys"
    );
    let srv_b = spawn_server_with_config(db_b.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let url_b = format!("http://{}", srv_b.addr);

    let bundle_arg = bundle_path.to_str().unwrap();
    let pk_a_arg = pk_a_path.to_str().unwrap();

    // (a) Explicit --url to the issuing node: offline checks plus the ledger check pass.
    let ok = run_verify_compliance(
        &["--bundle", bundle_arg, "--public-key", pk_a_arg, "--url", &url_a, "--api-key", key_a],
        None,
    );
    let ok_out = String::from_utf8_lossy(&ok.stdout);
    let ok_err = String::from_utf8_lossy(&ok.stderr);
    assert!(
        ok.status.success(),
        "TRA-72: --bundle --url <issuer> must pass: stdout={ok_out}\nstderr={ok_err}"
    );
    assert!(
        ok_out.contains("Ledger Check:") && ok_out.contains("PASS (http://"),
        "TRA-72: --bundle --url must print the ledger check line: {ok_out}"
    );

    // (a) --json adds the node's answer as `ledger_check`.
    let ok_json = run_verify_compliance(
        &[
            "--bundle", bundle_arg, "--public-key", pk_a_arg, "--url", &url_a, "--api-key", key_a,
            "--json",
        ],
        None,
    );
    assert!(
        ok_json.status.success(),
        "TRA-72: --bundle --url --json must pass: {}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    let saved_report = json::parse(String::from_utf8_lossy(&ok_json.stdout).trim()).unwrap();
    let check = saved_report
        .get("ledger_check")
        .unwrap_or_else(|| panic!("--json output must carry ledger_check: {saved_report:?}"));
    for key in ["signature_valid", "audit_chain_valid", "valid"] {
        assert_eq!(
            check.get(key),
            Some(&JsonValue::Bool(true)),
            "ledger_check.{key} must be true: {check:?}"
        );
    }

    // (a) The saved --json output is a report, not --bundle input: the unsigned `ledger_check` is
    // rejected like any unexpected top-level field (the envelope check is unchanged), offline and
    // with --url alike.
    let saved_path = out_dir.join("saved_report.json");
    fs::write(&saved_path, ok_json.stdout.as_slice()).unwrap();
    let saved_arg = saved_path.to_str().unwrap();
    let saved_cases: [(&str, &[&str]); 2] = [
        ("offline", &["--bundle", saved_arg, "--public-key", pk_a_arg]),
        (
            "--url",
            &[
                "--bundle", saved_arg, "--public-key", pk_a_arg, "--url", url_a.as_str(),
                "--api-key", key_a,
            ],
        ),
    ];
    for (label, args) in saved_cases {
        let rejected = run_verify_compliance(args, None);
        let rejected_err = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            !rejected.status.success(),
            "TRA-72: saved --json output ({label}) must be rejected as --bundle input: stdout={}",
            String::from_utf8_lossy(&rejected.stdout)
        );
        assert!(
            rejected_err.contains("unexpected unsigned top-level envelope field 'ledger_check'"),
            "TRA-72: the rejection ({label}) must name ledger_check: {rejected_err}"
        );
    }

    // Control: the same saved report without `ledger_check` is the verified envelope and still
    // verifies offline, so the rejection above is due to that field alone.
    let mut stripped_report = saved_report.clone();
    if let JsonValue::Object(ref mut m) = stripped_report {
        assert!(m.remove("ledger_check").is_some());
    }
    let stripped_path = out_dir.join("saved_report_without_ledger_check.json");
    fs::write(&stripped_path, stripped_report.to_canonical_string()).unwrap();
    let stripped = run_verify_compliance(
        &["--bundle", stripped_path.to_str().unwrap(), "--public-key", pk_a_arg],
        None,
    );
    let stripped_out = String::from_utf8_lossy(&stripped.stdout);
    assert!(
        stripped.status.success(),
        "the saved report without ledger_check must verify offline: {}",
        String::from_utf8_lossy(&stripped.stderr)
    );
    assert!(
        !stripped_out.contains("Ledger Check:"),
        "offline --bundle must not report a ledger check: {stripped_out}"
    );

    // (b) Explicit --url to a node with another attestation key: signature error.
    let wrong_node = run_verify_compliance(
        &["--bundle", bundle_arg, "--public-key", pk_a_arg, "--url", &url_b, "--api-key", key_b],
        None,
    );
    let wrong_err = String::from_utf8_lossy(&wrong_node.stderr);
    assert!(
        !wrong_node.status.success(),
        "TRA-72: --url to a node that did not sign the bundle must fail: stdout={}",
        String::from_utf8_lossy(&wrong_node.stdout)
    );
    assert!(
        wrong_err.contains(signature_err) && !wrong_err.contains(missing_tip_err),
        "TRA-72: a rejected signature must be reported as such: {wrong_err}"
    );

    // (c) TRAJECTDB_URL alone does not turn the ledger check on (if it did, B would fail it).
    let env_only = run_verify_compliance(
        &["--bundle", bundle_arg, "--public-key", pk_a_arg, "--api-key", key_b],
        Some(url_b.as_str()),
    );
    let env_out = String::from_utf8_lossy(&env_only.stdout);
    assert!(
        env_only.status.success(),
        "TRA-72: TRAJECTDB_URL alone must keep --bundle offline: stdout={env_out}\nstderr={}",
        String::from_utf8_lossy(&env_only.stderr)
    );
    assert!(
        env_out.contains("offline (--bundle)") && !env_out.contains("Ledger Check:"),
        "TRA-72: TRAJECTDB_URL alone must not run the ledger check: {env_out}"
    );

    // (d) Stop A, delete its ledger and checkpoint together, restart and log 2 events.
    drop(srv_a);
    drop(db_a);
    drop(reopen_a());
    fs::remove_file(dir_a.join("audit").join("siem_audit.jsonl")).unwrap();
    fs::remove_file(dir_a.join(".siem_audit_anchor.json")).unwrap();
    let db_a = reopen_a();
    db_a.audit_logger()
        .log_event("carol", "admin", "acme", "q3", "/query", "allow")
        .unwrap();
    db_a.audit_logger()
        .log_event("dave", "admin", "acme", "q4", "/query", "allow")
        .unwrap();
    assert!(
        db_a.audit_logger().verify_chain().unwrap().valid,
        "precondition: the restarted chain itself verifies"
    );
    let srv_a = spawn_server_with_config(db_a.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let url_a = format!("http://{}", srv_a.addr);
    let reset = run_verify_compliance(
        &["--bundle", bundle_arg, "--public-key", pk_a_arg, "--url", &url_a, "--api-key", key_a],
        None,
    );
    let reset_err = String::from_utf8_lossy(&reset.stderr);
    assert!(
        !reset.status.success(),
        "TRA-72: --url after a ledger reset must fail: stdout={}",
        String::from_utf8_lossy(&reset.stdout)
    );
    assert!(
        reset_err.contains(missing_tip_err) && !reset_err.contains(signature_err),
        "TRA-72: a missing audit tip must be reported separately from the signature: {reset_err}"
    );

    drop(srv_a);
    drop(db_a);
    drop(srv_b);
    drop(db_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&out_dir);
}
