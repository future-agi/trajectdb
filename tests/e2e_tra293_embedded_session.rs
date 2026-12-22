//! TRA-293: `trajectdb embedded-session`, the lock holder the Node SDK starts for a
//! `.tdb` on Windows. The subcommand is not platform-gated, so this Unix test (see its
//! `#[cfg(unix)]` registration in suite_storage.rs) drives the same protocol the Windows
//! SDK uses: `res.0` after open, then atomically renamed `req.<n>` / `res.<n>` files
//! carrying `PACK` and `CLOSE`, and stdin EOF when the parent goes away.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use trajectdb::storage::bundle::LockedBundle;
use trajectdb::{pack_dir_to_tdb, unpack_tdb_to_dir, SpanId, TraceId, TrajectDb};

const BIN: &str = env!("CARGO_BIN_EXE_trajectdb");

fn unique_root(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "trajectdb_tra293_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

/// One `embedded-session` child. Never leaves a lock holder running if an assertion fails.
struct Session {
    child: Child,
    ctrl: PathBuf,
    seq: u64,
}

impl Session {
    fn open_managed(target: &Path, ctrl: &Path) -> (Self, String) {
        let child = Command::new(BIN)
            .arg("embedded-session")
            .arg(target)
            .arg(ctrl)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb embedded-session (managed workspace)");
        let mut session = Self {
            child,
            ctrl: ctrl.to_path_buf(),
            seq: 0,
        };
        let reply = session.reply(0);
        (session, reply)
    }

    fn open(target: &Path, work: &Path, ctrl: &Path) -> (Self, String) {
        let child = Command::new(BIN)
            .arg("embedded-session")
            .arg(target)
            .arg(work)
            .arg(ctrl)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb embedded-session");
        let mut session = Self {
            child,
            ctrl: ctrl.to_path_buf(),
            seq: 0,
        };
        let reply = session.reply(0);
        (session, reply)
    }

    fn reply(&mut self, seq: u64) -> String {
        let path = self.ctrl.join(format!("res.{seq}"));
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(reply) = fs::read_to_string(&path) {
                let _ = fs::remove_file(&path);
                return reply.trim().to_string();
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                // Replies are renamed into place before the session exits.
                let reply = fs::read_to_string(&path).unwrap_or_else(|_| {
                    panic!("embedded-session exited ({status}) without reply {seq}")
                });
                let _ = fs::remove_file(&path);
                return reply.trim().to_string();
            }
            assert!(Instant::now() < deadline, "no embedded-session reply {seq}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn send(&mut self, cmd: &str) -> String {
        self.seq += 1;
        let tmp = self.ctrl.join(format!("req.{}.tmp", self.seq));
        fs::write(&tmp, cmd).unwrap();
        fs::rename(&tmp, self.ctrl.join(format!("req.{}", self.seq))).unwrap();
        self.reply(self.seq)
    }

    fn wait_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "embedded-session did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn assert_locked(target: &Path, work: &Path) {
    match LockedBundle::acquire(target, None) {
        Ok(_) => panic!("TRA-293: a second acquire must fail while a session holds the bundle"),
        Err(err) => assert!(err.to_string().contains("already locked"), "{err}"),
    }
    match pack_dir_to_tdb(work, target) {
        Ok(_) => panic!("TRA-293: a standalone pack must be refused while a session holds the bundle"),
        Err(err) => assert!(err.to_string().contains("already locked"), "{err}"),
    }
}

/// Same path as the SDK's `ingestSpans`: the CLI writes and flushes, then exits.
fn ingest(work: &Path, name: &str, scratch: &Path) {
    let file = scratch.join(format!("{name}.jsonl"));
    fs::write(
        &file,
        format!(
            "{{\"trace_id\":\"{}\",\"name\":\"{name}\",\"kind\":\"TOOL\"}}\n",
            TraceId::new_random().to_hex()
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .arg("ingest")
        .arg("--data")
        .arg(work)
        .arg("--file")
        .arg(&file)
        .output()
        .expect("run trajectdb ingest");
    assert!(
        out.status.success(),
        "ingest failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn bundle_names(target: &Path, scratch: &Path) -> Vec<String> {
    let dir = scratch.join(format!("verify_{}", SpanId::new_random().to_hex()));
    unpack_tdb_to_dir(target, &dir).unwrap();
    let db = TrajectDb::open_path(&dir).unwrap();
    let names = db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .iter()
        .map(|r| r[0].as_str().map(str::to_owned).unwrap_or_default())
        .collect();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
    names
}

#[test]
fn tra293_embedded_session_locks_packs_and_releases_on_close_and_stdin_eof() {
    let root = unique_root("session");
    let target = root.join("bundle").join("runs.tdb");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();

    // Open: the session holds the bundle lock before it reports OK.
    let (mut first, reply) = Session::open(&target, &work, &root.join("ctrl"));
    assert_eq!(reply, "OK");
    assert_locked(&target, &work);

    // PACK publishes the workspace and keeps the lock.
    ingest(&work, "first_step", &root);
    assert_eq!(first.send("PACK"), "OK");
    assert_locked(&target, &work);
    assert_eq!(bundle_names(&target, &root), ["first_step"]);

    // CLOSE releases the lock before it replies, so a reopen right after the reply
    // (sequential handles) never sees "already locked".
    assert_eq!(first.send("CLOSE"), "OK");
    match LockedBundle::acquire(&target, None) {
        Ok(reopened) => drop(reopened),
        Err(err) => panic!("TRA-293: the lock must be free once CLOSE replies: {err}"),
    }
    assert!(first.wait_exit().success());

    // A new session unpacks the saved rows and holds the lock again.
    let work2 = root.join("work2");
    fs::create_dir_all(&work2).unwrap();
    let (mut second, reply) = Session::open(&target, &work2, &root.join("ctrl2"));
    assert_eq!(reply, "OK");
    assert_locked(&target, &work2);

    // A rejected open reports the lock error in res.0 and exits on its own.
    let (mut rejected, reply) =
        Session::open(&target, &root.join("work3"), &root.join("ctrl3"));
    assert!(
        reply.starts_with("ERR:") && reply.contains("already locked"),
        "{reply}"
    );
    assert!(!rejected.wait_exit().success());

    // Closing stdin (the parent exited or crashed) ends the session and releases the lock.
    drop(second.child.stdin.take());
    assert!(second.wait_exit().success());
    match LockedBundle::acquire(&target, None) {
        Ok(reopened) => drop(reopened),
        Err(err) => panic!("TRA-293: stdin EOF must release the lock: {err}"),
    }
    assert_eq!(bundle_names(&target, &root), ["first_step"]);

    drop((first, second, rejected));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embedded_session_managed_workspace_recovers_unsaved_write_after_stdin_eof() {
    let root = unique_root("managed_session");
    let bundle_dir = root.join("bundle");
    let target = bundle_dir.join("runs.tdb");

    // 2-arg managed mode prepares a sibling `.runs.tdb.work.ready-v1.<hex>` workspace.
    let (mut first, reply) = Session::open_managed(&target, &root.join("ctrl1"));
    let encoded = reply
        .strip_prefix("OK:")
        .unwrap_or_else(|| panic!("expected OK:<json-work-dir>, got: {reply}"));
    let parsed = trajectdb::codec::json::parse(encoded).expect("valid JSON workspace path");
    let work_dir = PathBuf::from(parsed.as_str().expect("workspace path JSON string"));
    assert!(work_dir.is_dir(), "managed workspace must exist");
    assert_locked(&target, &work_dir);

    // Ingest without PACK or CLOSE, then drop stdin to simulate a process crash.
    ingest(&work_dir, "unsaved_session_span", &root);
    drop(first.child.stdin.take());
    assert!(first.wait_exit().success());

    // Reopening via a fresh managed session must recover the unsaved span automatically.
    let (mut second, reply2) = Session::open_managed(&target, &root.join("ctrl2"));
    let encoded2 = reply2
        .strip_prefix("OK:")
        .unwrap_or_else(|| panic!("expected OK:<json-work-dir>, got: {reply2}"));
    let parsed2 = trajectdb::codec::json::parse(encoded2).expect("valid JSON workspace path");
    let work_dir2 = PathBuf::from(parsed2.as_str().expect("workspace path JSON string"));
    assert_eq!(second.send("PACK"), "OK");
    assert_eq!(bundle_names(&target, &root), ["unsaved_session_span"]);

    // Clean CLOSE must retire the workspace and release the lock before replying.
    assert_eq!(second.send("CLOSE"), "OK");
    assert!(second.wait_exit().success());
    assert!(!work_dir2.exists(), "CLOSE must retire the managed workspace");
    let leftovers: Vec<String> = fs::read_dir(&bundle_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n != "runs.tdb" && n != ".runs.tdb.lock")
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected only bundle and lock sidecar after CLOSE, got {leftovers:?}"
    );
    match LockedBundle::acquire(&target, None) {
        Ok(reopened) => drop(reopened),
        Err(err) => panic!("lock must be free once CLOSE replies: {err}"),
    }

    drop((first, second));
    let _ = fs::remove_dir_all(&root);
}
