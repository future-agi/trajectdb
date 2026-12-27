//! Standalone E2E verification:
//! - Preserves live append-only `chunks/` Merkle packs & DAG logs across `RESTORE FROM TAPE`
//!   (never shrinking or overwriting live files with older copies), with exact equality checks on
//!   `output_text` and `input_messages` before and after restart.
//! - Rejects divergent `chunks/` copies fail-closed without mutating any live file, and normalizes
//!   `./chunks/...` paths so they cannot circumvention the append-only prefix guard.
//! - Skips `merkle_idx/` rebuild when no `chunks/` file was written, and refreshes the columnar
//!   `MerkleReadHandle` when chunk files are restored.
//! - Shipped-binary `trajectdb serve` HTTP repro including `SIGKILL` + restart.
//!
//! Uses only public APIs that predate the fix + `CARGO_BIN_EXE_trajectdb`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::blake3;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::storage::merkle_dag::CompactionEdge;
use trajectdb::storage::tiering::{restore_tape_archive, write_tape_archive};
use trajectdb::storage::wal::{WalEntry, WalRecordType};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_e2e_{prefix}_{pid}_{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn snapshot_chunks(dir: &Path) -> HashMap<String, (u64, [u8; 32])> {
    let mut map = HashMap::new();
    for e in fs::read_dir(dir.join("chunks")).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            let bytes = fs::read(&p).unwrap();
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            map.insert(name, (bytes.len() as u64, blake3::hash(&bytes)));
        }
    }
    map
}

#[test]
fn preserves_live_merkle_packs_and_dag_logs_exact_roundtrip() {
    let g = DirGuard(temp_dir("exact"));
    let data_dir = g.0.join("data");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("t1.ttape");

    let bravo_out = format!("bravo-payload-{}", "X".repeat(4096));
    let bravo_msg_content = format!("bravo-input-msg-{}", "Y".repeat(1024));
    let span_b_trace = TraceId::new_random();
    let span_b_id = SpanId::new_random();
    let span_b_hex = span_b_id.to_hex();

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();

        let sp_a = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "span-a".into(),
            output_text: format!("alpha-payload-{}", "A".repeat(4096)),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp_a]).unwrap();
        db.query("FLUSH").unwrap();

        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .unwrap();

        let sp_b = Span {
            trace_id: span_b_trace,
            span_id: span_b_id,
            name: "span-b".into(),
            output_text: bravo_out.clone(),
            input_messages: vec![ChatMessage {
                role: "user".into(),
                content: bravo_msg_content.clone(),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            start_ns: 1_700_000_001_000_000_000,
            end_ns: 1_700_000_001_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp_b]).unwrap();
        db.query("FLUSH").unwrap();

        let original = db.get_trace_spans_hydrated(&span_b_trace).unwrap();
        assert_eq!(original.len(), 1);
        assert_eq!(original[0].output_text, bravo_out);
        assert_eq!(original[0].input_messages.len(), 1);
        assert_eq!(original[0].input_messages[0].content, bravo_msg_content);

        let before = snapshot_chunks(&data_dir);
        let pre_pack_count = before
            .keys()
            .filter(|k| k.starts_with("pack_") && k.ends_with(".pak"))
            .count();
        assert_eq!(
            pre_pack_count, 1,
            "expected exactly 1 pack_*.pak before restore (case c), got {pre_pack_count}"
        );
        assert!(before.contains_key("dag_nodes.log"));

        // Place a sentinel file inside chunks/merkle_idx/ to prove no-op restore skips deleting it
        let sentinel = data_dir.join("chunks").join("merkle_idx").join(".noop_sentinel");
        if data_dir.join("chunks").join("merkle_idx").exists() {
            fs::write(&sentinel, b"keep").unwrap();
        }

        let restore_qr = db
            .query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .unwrap();
        // Verify exact pack count == 1, NO chunks/ file shrank, and every pre-restore prefix BLAKE3 is identical
        let after = snapshot_chunks(&data_dir);
        let post_pack_count = after
            .keys()
            .filter(|k| k.starts_with("pack_") && k.ends_with(".pak"))
            .count();
        assert_eq!(
            post_pack_count, 1,
            "expected exactly 1 pack_*.pak after restore, got {post_pack_count}"
        );
        for (fname, (pre_len, pre_hash)) in &before {
            let after_bytes = fs::read(data_dir.join("chunks").join(fname)).unwrap();
            assert!(
                after_bytes.len() as u64 >= *pre_len,
                "chunk file '{fname}' shrank from {pre_len} to {} bytes!",
                after_bytes.len()
            );
            assert_eq!(
                blake3::hash(&after_bytes[..*pre_len as usize]),
                *pre_hash,
                "chunk file '{fname}' mutated its pre-restore prefix!"
            );
        }

        let restored_entries = restore_qr.rows[0][1].as_i64().unwrap();
        assert_eq!(
            restored_entries, 0,
            "no-op RESTORE FROM TAPE must report restored_entries=0 (skipped entries are not written), got {restored_entries}"
        );

        // When no chunk file was written, merkle_idx/ must NOT have been wiped unnecessarily
        if data_dir.join("chunks").join("merkle_idx").exists() {
            assert!(
                sentinel.exists(),
                "no-op RESTORE FROM TAPE must skip unnecessary merkle_idx/ deletion"
            );
            let _ = fs::remove_file(&sentinel);
        }

        // Exact output_text AND exact input_messages equality before restart
        let res_before = db
            .query(&format!(
                "SELECT output_text FROM spans WHERE span_id = '{span_b_hex}'"
            ))
            .unwrap();
        assert_eq!(res_before.rows.len(), 1);
        assert_eq!(res_before.rows[0][0].as_str(), Some(bravo_out.as_str()));
        let hydrated_before = db.get_trace_spans_hydrated(&span_b_trace).unwrap();
        assert_eq!(hydrated_before.len(), 1);
        assert_eq!(hydrated_before[0].output_text, bravo_out);
        let tree = db.get_trace(&span_b_trace.to_hex()).unwrap();
        assert_eq!(tree.roots.len(), 1);
        assert!(tree.roots[0].span.output_blob_ref.is_some());
        let dag_head = tree.roots[0]
            .span
            .context_dag_head
            .expect("span B input_messages must be stored in Merkle DAG");
        let msgs = db.reconstruct_messages(dag_head).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].role, "user");
        assert_eq!(msgs[0].content, bravo_msg_content);
    }

    // Reopen after restart and re-verify exact equality!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();
        let res = db
            .query(&format!(
                "SELECT output_text FROM spans WHERE span_id = '{span_b_hex}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(bravo_out.as_str()));

        let hydrated_after = db.get_trace_spans_hydrated(&span_b_trace).unwrap();
        assert_eq!(hydrated_after.len(), 1);
        assert_eq!(hydrated_after[0].output_text, bravo_out);
        let tree = db.get_trace(&span_b_trace.to_hex()).unwrap();
        assert_eq!(tree.roots.len(), 1);
        let dag_head = tree.roots[0].span.context_dag_head.unwrap();
        let msgs = db.reconstruct_messages(dag_head).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, bravo_msg_content);
    }
}

#[test]
fn rejects_divergent_chunk_and_normalizes_dot_slash_chunks_paths() {
    let g = DirGuard(temp_dir("diverge"));
    let data_dir = g.0.join("data");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();

    let mut cfg = DbConfig::new(&data_dir);
    cfg.copy_allowed_dir = Some(tape_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "span-live".into(),
        output_text: format!("live-payload-{}", "Z".repeat(4096)),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_010_000_000,
        ..Span::default()
    };
    db.ingest_spans(vec![sp]).unwrap();
    db.query("FLUSH").unwrap();

    let before = snapshot_chunks(&data_dir);
    let pack_name = before
        .keys()
        .find(|k| k.starts_with("pack_") && k.ends_with(".pak"))
        .unwrap()
        .clone();
    let live_pack_bytes = fs::read(data_dir.join("chunks").join(&pack_name)).unwrap();
    assert!(live_pack_bytes.len() > 64);

    // 1. Divergent chunk bytes in tape must be rejected with "diverges", leaving live pack intact
    let mut bad_bytes = live_pack_bytes[..64].to_vec();
    bad_bytes[16] ^= 0xFF;
    let div_tape = tape_dir.join("divergent.ttape");
    write_tape_archive(&div_tape, &[(format!("chunks/{pack_name}"), bad_bytes)]).unwrap();

    let err = db
        .restore_from_tape(&div_tape)
        .expect_err("divergent chunks/ entry MUST be rejected");
    assert!(
        err.to_string().contains("diverges"),
        "expected 'diverges' error, got: {err}"
    );
    assert_eq!(
        fs::read(data_dir.join("chunks").join(&pack_name)).unwrap(),
        live_pack_bytes,
        "failed divergent restore must leave live pack untouched"
    );

    // 2. `./chunks/<pack>` older prefix in tape must be normalized and skipped (NOT overwrite!)
    let older_prefix = live_pack_bytes[..32].to_vec();
    let dot_tape = tape_dir.join("dot_slash.ttape");
    write_tape_archive(
        &dot_tape,
        &[(format!("./chunks/{pack_name}"), older_prefix.clone())],
    )
    .unwrap();
    let dot_rep = db.restore_from_tape(&dot_tape).unwrap();
    assert_eq!(dot_rep.entries_count, 0, "skipped ./chunks/ entry must report 0 files written");
    assert_eq!(
        fs::read(data_dir.join("chunks").join(&pack_name)).unwrap(),
        live_pack_bytes,
        "./chunks/ older prefix must NEVER shrink live pack!"
    );

    // 3. Uppercase `CHUNKS/<pack>` older prefix must ALSO be guarded case-insensitively (macOS/APFS!)
    let upper_tape = tape_dir.join("upper_chunks.ttape");
    write_tape_archive(
        &upper_tape,
        &[(format!("CHUNKS/{pack_name}"), older_prefix)],
    )
    .unwrap();
    let upper_rep = db.restore_from_tape(&upper_tape).unwrap();
    assert_eq!(upper_rep.entries_count, 0, "skipped CHUNKS/ entry must report 0 files written");
    assert_eq!(
        fs::read(data_dir.join("chunks").join(&pack_name)).unwrap(),
        live_pack_bytes,
        "CHUNKS/ older prefix must NEVER shrink live pack on case-insensitive filesystems!"
    );
}

#[test]
fn fresh_db_restore_rebuilds_merkle_idx_and_refreshes_handle_without_restart() {
    let g = DirGuard(temp_dir("fresh_restore"));
    let src_dir = g.0.join("src");
    let dst_dir = g.0.join("dst");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("fresh.ttape");

    let alpha_out = format!("fresh-alpha-out-{}", "F".repeat(4096));
    let alpha_in = format!("fresh-alpha-in-{}", "G".repeat(1024));
    let a_tid = TraceId::new_random();
    let a_sid = SpanId::new_random();
    let a_sid_hex = a_sid.to_hex();

    {
        let mut cfg = DbConfig::new(&src_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        let db = TrajectDb::open(cfg).unwrap();
        let sp = Span {
            trace_id: a_tid,
            span_id: a_sid,
            name: "fresh-alpha".into(),
            output_text: alpha_out.clone(),
            input_messages: vec![ChatMessage {
                role: "user".into(),
                content: alpha_in.clone(),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp]).unwrap();
        db.query("FLUSH").unwrap();
        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .unwrap();
    }

    // Open a brand-new DB, plant a sentinel inside chunks/merkle_idx/, and restore WITHOUT restarting!
    let mut dst_cfg = DbConfig::new(&dst_dir);
    dst_cfg.copy_allowed_dir = Some(tape_dir.clone());
    let dst_db = TrajectDb::open(dst_cfg).unwrap();
    let idx_dir = dst_dir.join("chunks").join("merkle_idx");
    fs::create_dir_all(&idx_dir).unwrap();
    let sentinel = idx_dir.join(".stale_sentinel");
    fs::write(&sentinel, b"stale").unwrap();
    assert!(sentinel.exists());

    let qr = dst_db
        .query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
        .unwrap();
    let restored_entries = qr.rows[0][1].as_i64().unwrap();
    assert!(
        restored_entries >= 2,
        "fresh DB restore must report actual files_written (>= 2), got {restored_entries}"
    );
    assert!(
        !sentinel.exists(),
        "fresh DB restore writing chunks/ MUST rebuild merkle_idx/ (sentinel must be gone)"
    );

    // Reads MUST succeed IMMEDIATELY on the same live DB instance (proving columnar read handle refresh)!
    let res = dst_db
        .query(&format!(
            "SELECT output_text FROM spans WHERE span_id = '{a_sid_hex}'"
        ))
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0].as_str(), Some(alpha_out.as_str()));
    let tree = dst_db.get_trace(&a_tid.to_hex()).unwrap();
    let dag_head = tree.roots[0].span.context_dag_head.unwrap();
    let msgs = dst_db.reconstruct_messages(dag_head).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].content, alpha_in);
}

#[test]
fn injected_pass2_failure_still_rebuilds_merkle_idx_and_preserves_reads() {
    let g = DirGuard(temp_dir("pass2_fail"));
    let src_dir = g.0.join("src");
    let dst_dir = g.0.join("dst");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();

    // 1. Produce a valid chunk pack from a source DB
    let src_pack_name: String;
    let src_pack_bytes: Vec<u8>;
    {
        let db = TrajectDb::open(DbConfig::new(&src_dir)).unwrap();
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "p2-src".into(),
            output_text: format!("p2-payload-{}", "P".repeat(4096)),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp]).unwrap();
        db.query("FLUSH").unwrap();
        let snap = snapshot_chunks(&src_dir);
        src_pack_name = snap
            .keys()
            .find(|k| k.starts_with("pack_") && k.ends_with(".pak"))
            .unwrap()
            .clone();
        src_pack_bytes = fs::read(src_dir.join("chunks").join(&src_pack_name)).unwrap();
    }

    // 2. Open target DB, write a live span into a non-colliding state, plant sentinel in merkle_idx/,
    //    and create a DIRECTORY at `dst_dir/blocked_target` so entry #2 fails in Pass 2 on rename!
    let mut dst_cfg = DbConfig::new(&dst_dir);
    dst_cfg.copy_allowed_dir = Some(tape_dir.clone());
    let dst_db = TrajectDb::open(dst_cfg).unwrap();
    let idx_dir = dst_dir.join("chunks").join("merkle_idx");
    fs::create_dir_all(&idx_dir).unwrap();
    let sentinel = idx_dir.join(".pass2_sentinel");
    fs::write(&sentinel, b"old-idx").unwrap();

    // Create a non-empty directory at `dst_dir/blocked_target` so Pass 1 sees `!is_chunk_file` ->
    // `blocked_target` exists as a dir (Wait: Pass 1 reads existing non-chunk files; instead place
    // a regular file at `dst_dir/blocker` and target `blocker/child.bin` so `create_dir_all` fails
    // in Pass 2 AFTER entry #1 `chunks/<pack>` was already written and renamed!).
    fs::write(dst_dir.join("blocker"), b"not-a-dir").unwrap();

    let bad_tape = tape_dir.join("pass2_partial.ttape");
    write_tape_archive(
        &bad_tape,
        &[
            (format!("chunks/{src_pack_name}"), src_pack_bytes),
            ("blocker/child.tseg".into(), b"fail-in-pass-2".to_vec()),
        ],
    )
    .unwrap();

    let err = dst_db
        .restore_from_tape(&bad_tape)
        .expect_err("injected Pass-2 directory collision MUST return Err");
    assert!(
        !err.to_string().is_empty(),
        "expected non-empty I/O error on Pass-2 failure"
    );
    // Entry #1 (`chunks/pack_*.pak`) WAS written in Pass 2 before entry #2 failed -> merkle_idx/ MUST
    // have been rebuilt (sentinel gone) and live DB MUST remain queryable!
    assert!(
        !sentinel.exists(),
        "partial Pass-2 chunk write MUST still rebuild merkle_idx/ (sentinel must be gone)"
    );
    let cnt = dst_db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 0);
}

#[test]
fn pack_rotation_past_64mib_preserves_all_packs() {
    let g = DirGuard(temp_dir("pack_rot_64m"));
    let data_dir = g.0.join("data");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("rot64.ttape");

    // Generate 1 MiB incompressible pseudo-random ASCII chunks (xorshift64) so ~70 chunks exceed
    // the 64 MiB Merkle pack rotation threshold and produce >= 2 pack_*.pak files!
    let make_incompressible = |seed: u64, len: usize| -> String {
        let mut s = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut out = vec![0u8; len];
        for b in &mut out {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = b'!' + (s % 90) as u8;
        }
        String::from_utf8(out).unwrap()
    };

    let post_out = make_incompressible(9999, 64 * 1024);
    let post_tid = TraceId::new_random();
    let post_sid = SpanId::new_random();
    let post_sid_hex = post_sid.to_hex();

    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let tid = TraceId::new_random();
        for i in 0..96u64 {
            let sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("rot_{i}"),
                output_text: make_incompressible(i + 1, 1024 * 1024),
                start_ns: 1_700_000_000_000_000_000 + i * 1_000,
                end_ns: 1_700_000_000_000_000_500 + i * 1_000,
                ..Span::default()
            };
            db.ingest_spans(vec![sp]).unwrap();
        }
        db.query("FLUSH").unwrap();

        let packs_after_rot: usize = snapshot_chunks(&data_dir)
            .keys()
            .filter(|k| k.starts_with("pack_") && k.ends_with(".pak"))
            .count();
        assert!(
            packs_after_rot >= 2,
            "writing 96 MiB high-entropy ASCII payloads must rotate past 64 MiB into >= 2 packs, got {packs_after_rot}"
        );

        db.query(&format!("ARCHIVE TO TAPE '{}'", tape_path.display()))
            .unwrap();

        // Write post-archive span B into the active rotated pack (pack_000002+)
        let sp_b = Span {
            trace_id: post_tid,
            span_id: post_sid,
            name: "rot_post_b".into(),
            output_text: post_out.clone(),
            start_ns: 1_700_000_100_000_000_000,
            end_ns: 1_700_000_100_001_000_000,
            ..Span::default()
        };
        db.ingest_spans(vec![sp_b]).unwrap();
        db.query("FLUSH").unwrap();

        let before = snapshot_chunks(&data_dir);
        db.query(&format!("RESTORE FROM TAPE '{}'", tape_path.display()))
            .unwrap();

        for (fname, (pre_len, pre_hash)) in &before {
            let after_bytes = fs::read(data_dir.join("chunks").join(fname)).unwrap();
            assert!(
                after_bytes.len() as u64 >= *pre_len,
                "rotated pack/chunk '{fname}' shrank from {pre_len} to {} bytes!",
                after_bytes.len()
            );
            assert_eq!(
                blake3::hash(&after_bytes[..*pre_len as usize]),
                *pre_hash,
                "rotated pack/chunk '{fname}' mutated its prefix!"
            );
        }

        let res = db
            .query(&format!(
                "SELECT output_text FROM spans WHERE span_id = '{post_sid_hex}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(post_out.as_str()));
    }

    // Reopen and verify post-archive span B survives restart across rotated packs!
    {
        let mut cfg = DbConfig::new(&data_dir);
        cfg.copy_allowed_dir = Some(tape_dir.clone());
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        let res = db
            .query(&format!(
                "SELECT output_text FROM spans WHERE span_id = '{post_sid_hex}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(post_out.as_str()));
    }
}

#[test]
fn shipped_binary_http_repro_preserves_chunks_across_sigkill() {
    let g = DirGuard(temp_dir("bin_http"));
    let data_dir = g.0.join("data");
    // Exercise the server's default tape root on both starts.
    let tape_dir = data_dir.join("backups");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("t1.ttape");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let spawn_srv = |port: u16| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{port}");
        let child = Command::new(bin)
            .args(["serve", "--data", data_dir.to_str().unwrap(), "--bind", &addr])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn trajectdb serve");
        let guard = ChildGuard(child);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(&addr) {
                let _ = s.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf)
                    && n > 0
                    && String::from_utf8_lossy(&buf[..n]).contains("200")
                {
                    return (guard, addr);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("trajectdb serve not ready at {addr}");
    };

    let sql_http = |addr: &str, sql: &str| -> String {
        let body = format!(r#"{{"sql":{}}}"#, json::JsonValue::String(sql.into()).to_canonical_string());
        let (st, resp) = send_http(addr, "POST", "/api/v1/query", body.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {resp}");
        resp
    };

    let bravo_out = format!("http-bravo-out-{}", "Q".repeat(4096));
    let bravo_in = format!("http-bravo-in-{}", "W".repeat(1024));
    let b_tid = TraceId::new_random().to_hex();
    let b_sid = SpanId::new_random().to_hex();

    {
        let (_srv, addr) = spawn_srv(free_port());
        let alpha_out = format!("http-alpha-{}", "A".repeat(4096));
        let a_body = format!(
            r#"[{{"trace_id":"{}","span_id":"{}","name":"a","output_text":"{alpha_out}"}}]"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex()
        );
        let (st, r) = send_http(&addr, "POST", "/api/v1/spans", a_body.as_bytes());
        assert!(st == 200 || st == 201, "ingest A failed ({st}): {r}");
        sql_http(&addr, "FLUSH");
        sql_http(&addr, &format!("ARCHIVE TO TAPE '{}'", tape_path.display()));

        let b_body = format!(
            r#"[{{"trace_id":"{b_tid}","span_id":"{b_sid}","name":"b","output_text":"{bravo_out}","input_messages":[{{"role":"user","content":"{bravo_in}"}}]}}]"#
        );
        let (st, r) = send_http(&addr, "POST", "/api/v1/spans", b_body.as_bytes());
        assert!(st == 200 || st == 201, "ingest B failed ({st}): {r}");
        sql_http(&addr, "FLUSH");

        let before = snapshot_chunks(&data_dir);
        let pre_sql = sql_http(
            &addr,
            &format!("SELECT output_text, input_text FROM spans WHERE span_id = '{b_sid}'"),
        );
        assert!(pre_sql.contains(&bravo_out), "pre-restore SQL missing output_text: {pre_sql}");
        assert!(pre_sql.contains(&bravo_in), "pre-restore SQL missing input_text: {pre_sql}");
        sql_http(&addr, &format!("RESTORE FROM TAPE '{}'", tape_path.display()));

        for (fname, (pre_len, pre_hash)) in &before {
            let after_bytes = fs::read(data_dir.join("chunks").join(fname)).unwrap();
            assert!(after_bytes.len() as u64 >= *pre_len, "HTTP repro chunk '{fname}' shrank!");
            assert_eq!(blake3::hash(&after_bytes[..*pre_len as usize]), *pre_hash);
        }

        // Verify span B output_text and input_messages via BOTH SQL SELECT and HTTP trace API before SIGKILL
        let post_sql = sql_http(
            &addr,
            &format!("SELECT output_text, input_text FROM spans WHERE span_id = '{b_sid}'"),
        );
        assert!(post_sql.contains(&bravo_out), "post-restore SQL missing output_text: {post_sql}");
        assert!(post_sql.contains(&bravo_in), "post-restore SQL missing input_text: {post_sql}");
        let (st_t, trace_json) = send_http(&addr, "GET", &format!("/api/v1/traces/{b_tid}"), b"");
        assert_eq!(st_t, 200, "GET trace failed: {trace_json}");
        let jv = json::parse(&trace_json).unwrap();
        let root_span = &jv.get("spans").unwrap().as_array().unwrap()[0];
        assert_eq!(root_span.get("output_text").and_then(|v| v.as_str()), Some(bravo_out.as_str()));
        let ims = root_span.get("input_messages").unwrap().as_array().unwrap();
        assert_eq!(ims.len(), 1);
        assert_eq!(ims[0].get("content").and_then(|v| v.as_str()), Some(bravo_in.as_str()));
        // Drop _srv -> SIGKILL!
    }

    // Restart after SIGKILL and re-verify exact output_text & input_messages via SQL & HTTP!
    {
        let (_srv, addr) = spawn_srv(free_port());
        let restart_sql = sql_http(
            &addr,
            &format!("SELECT output_text, input_text FROM spans WHERE span_id = '{b_sid}'"),
        );
        assert!(restart_sql.contains(&bravo_out), "post-SIGKILL SQL missing output_text: {restart_sql}");
        assert!(restart_sql.contains(&bravo_in), "post-SIGKILL SQL missing input_text: {restart_sql}");
        let (st_t, trace_json) = send_http(&addr, "GET", &format!("/api/v1/traces/{b_tid}"), b"");
        assert_eq!(st_t, 200, "GET trace after SIGKILL failed: {trace_json}");
        let jv = json::parse(&trace_json).unwrap();
        let root_span = &jv.get("spans").unwrap().as_array().unwrap()[0];
        assert_eq!(root_span.get("output_text").and_then(|v| v.as_str()), Some(bravo_out.as_str()));
        let ims = root_span.get("input_messages").unwrap().as_array().unwrap();
        assert_eq!(ims.len(), 1);
        assert_eq!(ims[0].get("content").and_then(|v| v.as_str()), Some(bravo_in.as_str()));
    }
}

#[test]
fn failed_index_move_rejects_appends_until_reopen() {
    let g = DirGuard(temp_dir("index_move"));
    let tape = g.0.join("source.ttape");
    let mut source = DbConfig::new(g.0.join("source"));
    source.copy_allowed_dir = Some(g.0.clone());
    let src = TrajectDb::open(source).unwrap();
    let hash = src.intern_multimodal_blob(b"archived payload").unwrap();
    src.archive_to_tape(&tape, None, false).unwrap();
    drop(src);

    let data = g.0.join("destination");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(g.0.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let chunks = data.join("chunks");
    fs::create_dir_all(chunks.join("merkle_idx")).unwrap();
    let blocked = chunks.join(format!("merkle_idx.restore_bak.{}", std::process::id()));
    fs::write(&blocked, b"fixture blocking directory rename").unwrap();
    let result = db.restore_from_tape(tape);
    assert!(result.is_err());
    // The replacement pack is already installed. A write through the old
    // descriptor would succeed against an unlinked file and vanish on reopen.
    assert!(fs::metadata(chunks.join("pack_000001.pak")).unwrap().len() > 0);
    assert!(db.put_blob_fastcdc(b"do not acknowledge").is_err());
    assert!(db.intern_multimodal_blob(b"do not acknowledge").is_err());
    assert!(db.ingest_span(Span::default()).is_err());
    let rep_entry = WalEntry {
        lsn: 999,
        record_type: WalRecordType::Span,
        payload: Span::default().encode_bin(),
    };
    assert!(
        db.apply_replicated_wal_entries(vec![rep_entry]).is_err(),
        "replicated WAL apply must refuse writes while forced_read_only latch is set"
    );
    drop(db);
    fs::remove_file(blocked).unwrap();
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.read_multimodal_blob(hash).unwrap(), b"archived payload");
    assert!(db.intern_multimodal_blob(b"new payload").is_ok());
}

/// A Merkle writer that passed its unlocked writability check, then waited while a failing
/// restore replaced a pack and latched read-only, must be refused once it gets the write lock.
#[test]
fn writer_parked_before_lock_is_refused_after_failed_restore_latches() {
    let g = DirGuard(temp_dir("parked_writer"));
    let tape = g.0.join("source.ttape");
    let mut source = DbConfig::new(g.0.join("source"));
    source.copy_allowed_dir = Some(g.0.clone());
    let src = TrajectDb::open(source).unwrap();
    let hash = src.intern_multimodal_blob(b"archived payload").unwrap();
    src.archive_to_tape(&tape, None, false).unwrap();
    drop(src);

    // No write lands on the destination before the restore: a live pack that diverges from the
    // tape would make Pass 1 refuse the restore before any chunk is written (and before the latch).
    let data = g.0.join("destination");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(g.0.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let chunks = data.join("chunks");
    fs::create_dir_all(chunks.join("merkle_idx")).unwrap();
    let blocked = chunks.join(format!("merkle_idx.restore_bak.{}", std::process::id()));
    fs::write(&blocked, b"fixture blocking directory rename").unwrap();

    // Park the writer between its unlocked check and the engine write lock.
    db.set_test_fault_mode(TrajectDb::TEST_FAULT_PARK_MERKLE_WRITER);
    let writer_db = db.clone();
    let writer = std::thread::spawn(move || {
        writer_db
            .put_blob_fastcdc(b"payload that must never be acknowledged")
            .map(|_| ())
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while db.test_fault_mode() != TrajectDb::TEST_FAULT_MERKLE_WRITER_PARKED {
        assert!(
            Instant::now() < deadline,
            "writer never reached the park point between its check and the write lock"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // The restore installs the tape's pack, then cannot move merkle_idx/ aside and latches.
    let restore = db.restore_from_tape(&tape);
    assert!(restore.is_err(), "restore with a blocked merkle_idx move must fail");
    assert!(fs::metadata(chunks.join("pack_000001.pak")).unwrap().len() > 0);

    // Release the parked writer. It now takes the write lock after the latch was set.
    db.set_test_fault_mode(0);
    let outcome = writer.join().expect("parked writer thread panicked");
    let err = outcome.expect_err(
        "a writer parked across a failing restore must be refused under the write lock",
    );
    assert!(
        err.to_string().contains("read-only"),
        "parked writer must fail on the read-only latch, got: {err}"
    );
    assert!(db.put_blob_fastcdc(b"later write").is_err());

    // Positive control: after a clean reopen the archived payload reads back and writes succeed.
    drop(db);
    fs::remove_file(blocked).unwrap();
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.read_multimodal_blob(hash).unwrap(), b"archived payload");
    assert!(db.put_blob_fastcdc(b"payload after reopen").is_ok());
}

/// A key rotation that passed its unlocked writability check, then waited while a failing restore
/// replaced chunk files and latched read-only, must be refused once it holds the write lock. It
/// must not go on to rewrite `chunks/compaction_edges.log` from the stale in-memory index.
#[test]
fn key_rotation_parked_before_lock_is_refused_after_failed_restore_latches() {
    let g = DirGuard(temp_dir("parked_rotate"));
    let tape = g.0.join("source.ttape");
    let mut source = DbConfig::new(g.0.join("source"));
    source.copy_allowed_dir = Some(g.0.clone());
    let src = TrajectDb::open(source).unwrap();
    let hash = src.intern_multimodal_blob(b"archived payload").unwrap();
    src.archive_to_tape(&tape, None, false).unwrap();
    drop(src);

    // As in the parked-writer test: nothing is written to the destination before the restore, so
    // Pass 1 accepts the tape and the restore installs its pack before it latches.
    let data = g.0.join("destination");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(g.0.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let chunks = data.join("chunks");
    fs::create_dir_all(chunks.join("merkle_idx")).unwrap();
    let blocked = chunks.join(format!("merkle_idx.restore_bak.{}", std::process::id()));
    fs::write(&blocked, b"fixture blocking directory rename").unwrap();

    // Park the rotation after its unlocked check and before it takes any lock.
    db.set_test_fault_mode(TrajectDb::TEST_FAULT_PARK_MERKLE_WRITER);
    let rotate_db = db.clone();
    let rotation = std::thread::spawn(move || rotate_db.rotate_encryption_key(1, [0x5a; 32]));
    let deadline = Instant::now() + Duration::from_secs(20);
    while db.test_fault_mode() != TrajectDb::TEST_FAULT_MERKLE_WRITER_PARKED {
        assert!(
            Instant::now() < deadline,
            "key rotation never reached the park point before its locks"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let restore = db.restore_from_tape(&tape);
    assert!(restore.is_err(), "restore with a blocked merkle_idx move must fail");
    assert!(fs::metadata(chunks.join("pack_000001.pak")).unwrap().len() > 0);
    let chunks_after_restore = snapshot_chunks(&data);

    // Release the rotation. It now takes the write lock after the latch was set.
    db.set_test_fault_mode(0);
    let err = rotation
        .join()
        .expect("parked rotation thread panicked")
        .expect_err("a key rotation parked across a failing restore must be refused under the write lock");
    assert!(
        err.to_string().contains("read-only"),
        "parked rotation must fail on the read-only latch, got: {err}"
    );
    assert_eq!(
        snapshot_chunks(&data),
        chunks_after_restore,
        "a refused rotation must not rewrite any chunks/ file"
    );

    // The refused rotation never switched the store to whole-DB TDE: a clean reopen with the
    // original plaintext config reads the archived payload back and accepts writes.
    drop(db);
    fs::remove_file(blocked).unwrap();
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.read_multimodal_blob(hash).unwrap(), b"archived payload");
    assert!(db.put_blob_fastcdc(b"payload after reopen").is_ok());
}

#[test]
fn kms_rotated_compaction_edges_preserves_live_and_restores_tape() {
    let g = DirGuard(temp_dir("kms_edges"));
    let data = g.0.join("db");
    let tape = g.0.join("pre_rotate.ttape");
    let mut cfg = DbConfig::new(&data);
    cfg.key_ring = Some(KeyRing::new(1, [0x11; 32]));
    cfg.copy_allowed_dir = Some(g.0.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let trace_id = TraceId::new_random();
    let tid = trace_id.to_hex();
    let make_dag_span = |name: &str, content: &str| {
        let sp = Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: name.into(),
            output_text: format!("out-{name}"),
            input_messages: vec![ChatMessage {
                role: "user".into(),
                content: content.into(),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
    };
    make_dag_span("s1", "turn-one-content");
    make_dag_span("s2", "turn-two-content");
    make_dag_span("s3", "summary-one-content");
    make_dag_span("s4", "summary-two-content");
    db.flush().unwrap();
    let dag_heads: Vec<[u8; 32]> = db
        .get_trace_spans(&trace_id)
        .unwrap()
        .into_iter()
        .filter_map(|s| s.context_dag_head.map(|h| h.0))
        .collect();
    assert!(dag_heads.len() >= 4, "expected 4 real DAG nodes");

    let e1 = CompactionEdge::new(
        tid.clone(),
        "default",
        1,
        dag_heads[0],
        vec![dag_heads[0]],
        dag_heads[2],
        None,
        100,
        20,
        1_700_000_000_000_000_000,
        "summary",
        BTreeMap::new(),
    );
    db.record_compaction_edge(e1).unwrap();
    db.archive_to_tape(&tape, None, false).unwrap();

    // Rotate KMS master key (rewrites compaction_edges.log under kid=2) and record a second edge.
    db.rotate_encryption_key(2, [0x22; 32]).unwrap();
    let e2 = CompactionEdge::new(
        tid.clone(),
        "default",
        2,
        dag_heads[1],
        vec![dag_heads[1]],
        dag_heads[3],
        None,
        120,
        25,
        1_700_000_001_000_000_000,
        "summary",
        BTreeMap::new(),
    );
    db.record_compaction_edge(e2).unwrap();

    // Restoring the pre-rotation tape must NOT fail on ciphertext divergence of compaction_edges.log
    // and must keep BOTH edges intact!
    db.restore_from_tape(&tape)
        .expect("pre-rotation tape restore must succeed when live KMS-rotated compaction_edges.log is a semantic superset");
    let report = db.analyze_compaction(&tid, "default").unwrap();
    assert_eq!(
        report.events.len(),
        2,
        "both pre-rotation and post-rotation compaction edges must survive restore: {report:?}"
    );
}

#[test]
fn rejects_non_ascii_lookalike_chunk_paths() {
    let g = DirGuard(temp_dir("non_ascii"));
    let dst = g.0.join("dst");
    fs::create_dir_all(dst.join("chunks")).unwrap();
    fs::write(dst.join("chunks/pack_000001.pak"), b"live-pack-bytes").unwrap();

    for bad_path in [
        "chunk\u{017f}/pack_000001.pak",
        "CHUN\u{212a}S/pack_000001.pak",
    ] {
        let tape = g.0.join("bad.ttape");
        write_tape_archive(&tape, &[(bad_path.to_string(), b"evil".to_vec())]).unwrap();
        let err = restore_tape_archive(&tape, &dst)
            .expect_err("non-ASCII lookalike path must be rejected fail-closed");
        assert!(
            err.to_string().contains("unsafe path"),
            "unexpected error for {bad_path}: {err}"
        );
    }
    assert_eq!(
        fs::read(dst.join("chunks/pack_000001.pak")).unwrap(),
        b"live-pack-bytes"
    );
}


#[test]
fn archive_to_tape_offload_and_restore_with_over_256mib_dag_nodes_log() {
    let g = DirGuard(temp_dir("large_dag_log"));
    let data_dir = g.0.join("data");
    let fresh_dir = g.0.join("fresh");
    let tape_dir = g.0.join("tapes");
    fs::create_dir_all(&tape_dir).unwrap();
    let tape_path = tape_dir.join("large_dag_offload.ttape");

    let trace_id = TraceId::new_random();
    let span_id = SpanId::new_random();
    let out_text = format!("large-dag-output-{}", "Z".repeat(2048));
    let msg_text = format!("large-dag-message-{}", "M".repeat(512));

    // Step 1: ingest a span with Merkle-indexed input_messages so chunks/dag_nodes.log holds a
    // valid 109-byte CRC32C-verified DagNode record, then close and extend dag_nodes.log past
    // 256 MiB using repeated copies of that valid record.
    {
        let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        db.ingest_spans(vec![Span {
            trace_id,
            span_id,
            user_id: "alice".into(),
            name: "oversized-dag-span".into(),
            output_text: out_text.clone(),
            input_messages: vec![ChatMessage {
                role: "user".into(),
                content: msg_text.clone(),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        }])
        .unwrap();
        db.flush().unwrap();
    }

    let dag_log_path = data_dir.join("chunks").join("dag_nodes.log");
    let initial_rec = fs::read(&dag_log_path).unwrap();
    assert!(
        initial_rec.len() >= 109 && initial_rec.len().is_multiple_of(109),
        "unexpected initial dag_nodes.log length: {}",
        initial_rec.len()
    );
    let rec = &initial_rec[..109];
    let target_min = 257usize * 1024 * 1024;
    let total_records = target_min.div_ceil(109);
    let expected_dag_len = (total_records * 109) as u64;
    {
        let mut block = Vec::with_capacity(109 * 8192);
        for _ in 0..8192 {
            block.extend_from_slice(rec);
        }
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&dag_log_path)
            .unwrap();
        let mut current = initial_rec.len() as u64;
        while current < expected_dag_len {
            let rem = (expected_dag_len - current) as usize;
            let n = rem.min(block.len());
            f.write_all(&block[..n]).unwrap();
            current += n as u64;
        }
        f.sync_data().unwrap();
    }
    assert_eq!(fs::metadata(&dag_log_path).unwrap().len(), expected_dag_len);

    // Step 2: reopen, run ARCHIVE TO TAPE ... OFFLOAD, confirm v2 verified archive and offload.
    let mut cfg = DbConfig::new(&data_dir);
    cfg.copy_allowed_dir = Some(tape_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let archive_rep = db.archive_to_tape(&tape_path, None, true).unwrap();
    assert!(archive_rep.healthy);
    assert_eq!(archive_rep.blake3_verified, archive_rep.entries_count);
    assert!(archive_rep.total_raw_bytes >= expected_dag_len);

    // Hot segment was offloaded after verification.
    let cnt_offloaded = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt_offloaded, 0);

    // Step 2b: plain RESTORE right after OFFLOAD brings the span back cleanly.
    let rrep_same = db.restore_from_tape(&tape_path).unwrap();
    assert!(rrep_same.healthy);
    let cnt_restored = db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt_restored, 1);
    let same_spans = db.get_trace_spans_hydrated(&trace_id).unwrap();
    assert_eq!(same_spans.len(), 1);
    assert_eq!(same_spans[0].output_text, out_text);
    assert_eq!(same_spans[0].input_messages.len(), 1);
    assert_eq!(same_spans[0].input_messages[0].content, msg_text);

    // Step 3: restore the tape into a fresh empty DB (streaming extraction of >256 MiB log).
    {
        let mut fcfg = DbConfig::new(&fresh_dir);
        fcfg.copy_allowed_dir = Some(tape_dir.clone());
        let fresh_db = TrajectDb::open(fcfg).unwrap();
        let rrep = fresh_db.restore_from_tape(&tape_path).unwrap();
        assert!(rrep.healthy);
        assert_eq!(
            fs::metadata(fresh_dir.join("chunks").join("dag_nodes.log"))
                .unwrap()
                .len(),
            expected_dag_len
        );
        let spans = fresh_db.get_trace_spans_hydrated(&trace_id).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].output_text, out_text);
        assert_eq!(spans[0].input_messages.len(), 1);
        assert_eq!(spans[0].input_messages[0].content, msg_text);
    }

    // Step 4: offload again and trigger GDPR repack (`chunks/repacked`) so the original DB enters
    // `segments_only` restore mode, then restore the offloaded segment from the >256 MiB tape.
    let tape_path_seg_only = tape_dir.join("large_dag_offload_seg_only.ttape");
    let archive_rep2 = db.archive_to_tape(&tape_path_seg_only, None, true).unwrap();
    assert!(archive_rep2.healthy);
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap(),
        0
    );
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "ephemeral_user".into(),
        name: "ephemeral-span".into(),
        output_text: "ephemeral-data".into(),
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_001_010_000_000,
        ..Span::default()
    }])
    .unwrap();
    db.flush().unwrap();
    db.query("DELETE USER 'ephemeral_user'").unwrap();
    db.query("VACUUM").unwrap();
    assert!(
        data_dir.join("chunks").join("repacked").exists(),
        "expected GDPR VACUUM to write chunks/repacked and activate segments_only tape restore"
    );

    let rrep_seg_only = db.restore_from_tape(&tape_path_seg_only).unwrap();
    assert!(rrep_seg_only.healthy);
    let restored_spans = db.get_trace_spans_hydrated(&trace_id).unwrap();
    assert_eq!(restored_spans.len(), 1);
    assert_eq!(restored_spans[0].output_text, out_text);
    assert_eq!(restored_spans[0].input_messages.len(), 1);
    assert_eq!(restored_spans[0].input_messages[0].content, msg_text);
}
