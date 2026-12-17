//! Regression tests for TRA-72:
//! SIEM audit chain must be keyed and anchor-checkpointed so offline truncation, offline full
//! unkeyed rewrite, live truncation before next append, and HTTP restart after truncation all
//! report `valid: false`.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::security::enterprise::{AuditEvent, AuditLogger};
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

#[test]
fn test_tra72_case_a_offline_truncation_detected_on_reopen() {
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
fn test_tra72_case_b_offline_unkeyed_rewrite_detected_on_reopen() {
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
fn test_tra72_case_c_live_truncation_detected_without_append() {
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
fn test_tra72_case_d_http_restart_after_truncation_reports_invalid() {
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
fn test_tra72_shutdown_checkpoint_anchors_buffered_read_outcomes() {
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
fn test_tra72_case_d_control_http_clean_restart_stays_valid() {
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
fn test_tra72_anchor_mac_mismatch_with_same_key_is_reported() {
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
fn test_tra72_erasure_proof_requires_recorded_tip_in_verified_chain() {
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
