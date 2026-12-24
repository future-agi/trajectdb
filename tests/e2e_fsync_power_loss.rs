//! Power-loss fsync durability verification harness.
//!
//! Uses a compiled OS-level syscall interposer (`LD_PRELOAD` on Linux,
//! `DYLD_INSERT_LIBRARIES` on macOS) to observe every real `fsync` / `fdatasync`
//! (and `F_FULLFSYNC` on macOS) issued by the WAL and Raft storage layers.
//!
//! On simulated power loss, the harness discards all file bytes written after the
//! last observed file sync and unlinks any file not present in the parent
//! directory's last observed directory sync. Unlike `drop(db)` or `SIGKILL`,
//! this drops unsynced page-cache state and fails immediately if a required
//! `sync_data()` or directory `sync_all()` call is missing.

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::cluster::raft::RaftNode;
use trajectdb::storage::wal::{WalRecordType, WriteAheadLog};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SyncMode, TraceId, TrajectDb};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra125_{prefix}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const INTERPOSER_C_LINUX: &str = r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void record_sync_fd(int fd) {
    const char *log_path = getenv("FSYNC_LOG_PATH");
    const char *watch_dir = getenv("FSYNC_WATCH_DIR");
    if (!log_path || !watch_dir || !watch_dir[0]) return;

    char proc_fd[64];
    char resolved[PATH_MAX];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc_fd, resolved, sizeof(resolved) - 1);
    if (n <= 0) return;
    resolved[n] = '\0';

    size_t wlen = strlen(watch_dir);
    if (strncmp(resolved, watch_dir, wlen) != 0) return;
    if (resolved[wlen] != '\0' && resolved[wlen] != '/') return;

    struct stat st;
    if (fstat(fd, &st) != 0) return;

    int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (lfd < 0) return;

    if (S_ISDIR(st.st_mode)) {
        char buf[65536];
        int pos = snprintf(buf, sizeof(buf), "SYNC_DIR\t%s\t", resolved);
        DIR *d = opendir(resolved);
        if (d) {
            struct dirent *ent;
            int first = 1;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                int avail = (int)sizeof(buf) - pos - 2;
                if (avail <= 0) break;
                int wrote = snprintf(buf + pos, (size_t)avail, "%s%s", first ? "" : ",", ent->d_name);
                if (wrote > 0 && wrote < avail) pos += wrote;
                first = 0;
            }
            closedir(d);
        }
        if (pos < (int)sizeof(buf) - 1) {
            buf[pos++] = '\n';
        }
        ssize_t ignored = write(lfd, buf, (size_t)pos);
        (void)ignored;
    } else if (S_ISREG(st.st_mode)) {
        char buf[PATH_MAX + 64];
        int pos = snprintf(buf, sizeof(buf), "SYNC_FILE\t%s\t%lld\n", resolved, (long long)st.st_size);
        if (pos > 0) {
            ssize_t ignored = write(lfd, buf, (size_t)pos);
            (void)ignored;
        }
    }
    close(lfd);
}

int fsync(int fd) {
    static int (*real_fsync)(int) = NULL;
    if (!real_fsync) real_fsync = dlsym(RTLD_NEXT, "fsync");
    int rc = real_fsync(fd);
    if (rc == 0) record_sync_fd(fd);
    return rc;
}

int fdatasync(int fd) {
    static int (*real_fdatasync)(int) = NULL;
    if (!real_fdatasync) real_fdatasync = dlsym(RTLD_NEXT, "fdatasync");
    int rc = real_fdatasync(fd);
    if (rc == 0) record_sync_fd(fd);
    return rc;
}

int rename(const char *oldpath, const char *newpath) {
    static int (*real_rename)(const char *, const char *) = NULL;
    if (!real_rename) real_rename = dlsym(RTLD_NEXT, "rename");
    int rc = real_rename(oldpath, newpath);
    if (rc == 0) {
        const char *log_path = getenv("FSYNC_LOG_PATH");
        const char *watch_dir = getenv("FSYNC_WATCH_DIR");
        if (log_path && watch_dir && watch_dir[0] && newpath) {
            size_t wlen = strlen(watch_dir);
            if (strncmp(newpath, watch_dir, wlen) == 0 && (newpath[wlen] == '\0' || newpath[wlen] == '/')) {
                int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
                if (lfd >= 0) {
                    char buf[PATH_MAX * 2 + 32];
                    int pos = snprintf(buf, sizeof(buf), "RENAME\t%s\t%s\n", oldpath, newpath);
                    if (pos > 0) {
                        ssize_t ignored = write(lfd, buf, (size_t)pos);
                        (void)ignored;
                    }
                    close(lfd);
                }
            }
        }
    }
    return rc;
}
"#;

const INTERPOSER_C_MACOS: &str = r#"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void record_sync_fd(int fd) {
    const char *log_path = getenv("FSYNC_LOG_PATH");
    const char *watch_dir = getenv("FSYNC_WATCH_DIR");
    if (!log_path || !watch_dir || !watch_dir[0]) return;

    char resolved[PATH_MAX];
    if (fcntl(fd, F_GETPATH, resolved) != 0) return;

    size_t wlen = strlen(watch_dir);
    if (strncmp(resolved, watch_dir, wlen) != 0) return;
    if (resolved[wlen] != '\0' && resolved[wlen] != '/') return;

    struct stat st;
    if (fstat(fd, &st) != 0) return;

    int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (lfd < 0) return;

    if (S_ISDIR(st.st_mode)) {
        char buf[65536];
        int pos = snprintf(buf, sizeof(buf), "SYNC_DIR\t%s\t", resolved);
        DIR *d = opendir(resolved);
        if (d) {
            struct dirent *ent;
            int first = 1;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                int avail = (int)sizeof(buf) - pos - 2;
                if (avail <= 0) break;
                int wrote = snprintf(buf + pos, (size_t)avail, "%s%s", first ? "" : ",", ent->d_name);
                if (wrote > 0 && wrote < avail) pos += wrote;
                first = 0;
            }
            closedir(d);
        }
        if (pos < (int)sizeof(buf) - 1) {
            buf[pos++] = '\n';
        }
        ssize_t ignored = write(lfd, buf, (size_t)pos);
        (void)ignored;
    } else if (S_ISREG(st.st_mode)) {
        char buf[PATH_MAX + 64];
        int pos = snprintf(buf, sizeof(buf), "SYNC_FILE\t%s\t%lld\n", resolved, (long long)st.st_size);
        if (pos > 0) {
            ssize_t ignored = write(lfd, buf, (size_t)pos);
            (void)ignored;
        }
    }
    close(lfd);
}

int my_fsync(int fd) {
    int rc = fsync(fd);
    if (rc == 0) record_sync_fd(fd);
    return rc;
}

int my_fcntl(int fd, int cmd, ...) {
    va_list ap;
    va_start(ap, cmd);
    uintptr_t arg = va_arg(ap, uintptr_t);
    va_end(ap);
    int rc = fcntl(fd, cmd, arg);
    if (rc == 0 && (cmd == F_FULLFSYNC || cmd == F_BARRIERFSYNC)) {
        record_sync_fd(fd);
    }
    return rc;
}

int my_rename(const char *oldpath, const char *newpath) {
    int rc = rename(oldpath, newpath);
    if (rc == 0) {
        const char *log_path = getenv("FSYNC_LOG_PATH");
        const char *watch_dir = getenv("FSYNC_WATCH_DIR");
        if (log_path && watch_dir && watch_dir[0] && newpath) {
            size_t wlen = strlen(watch_dir);
            if (strncmp(newpath, watch_dir, wlen) == 0 && (newpath[wlen] == '\0' || newpath[wlen] == '/')) {
                int lfd = open(log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
                if (lfd >= 0) {
                    char buf[PATH_MAX * 2 + 32];
                    int pos = snprintf(buf, sizeof(buf), "RENAME\t%s\t%s\n", oldpath, newpath);
                    if (pos > 0) {
                        ssize_t ignored = write(lfd, buf, (size_t)pos);
                        (void)ignored;
                    }
                    close(lfd);
                }
            }
        }
    }
    return rc;
}

__attribute__((used))
static const struct { const void *replacement; const void *replacee; } interposers[]
__attribute__((section("__DATA,__interpose"))) = {
    { (const void *)my_fsync, (const void *)fsync },
    { (const void *)my_fcntl, (const void *)fcntl },
    { (const void *)my_rename, (const void *)rename },
};
"#;

fn compile_interposer(dir: &Path) -> PathBuf {
    let src = dir.join("fsync_interposer.c");
    if cfg!(target_os = "macos") {
        fs::write(&src, INTERPOSER_C_MACOS).expect("write macOS interposer");
        let lib = dir.join("libfsync_interposer.dylib");
        let out = Command::new("cc")
            .args(["-dynamiclib", "-O2", "-o"])
            .arg(&lib)
            .arg(&src)
            .output()
            .expect("compile macOS fsync interposer");
        assert!(
            out.status.success(),
            "cc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        lib
    } else {
        fs::write(&src, INTERPOSER_C_LINUX).expect("write Linux interposer");
        let lib = dir.join("libfsync_interposer.so");
        let out = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&lib)
            .arg(&src)
            .arg("-ldl")
            .output()
            .expect("compile Linux fsync interposer");
        assert!(
            out.status.success(),
            "cc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        lib
    }
}

fn canonical_or_self(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

struct FsyncReplaySummary {
    fsync_count: usize,
    truncated_files: usize,
    unlinked_files: usize,
}

/// Replay a simulated power-loss crash over `watch_dir` using the recorded
/// `fsync`/`fdatasync` log:
/// - Any regular file whose parent directory's latest `SYNC_DIR` snapshot does
///   not contain its filename is unlinked (lost unsynced directory entry).
/// - Any remaining regular file is truncated to its latest `SYNC_FILE` byte
///   offset (or 0 if never synced), discarding unsynced page-cache writes.
fn simulate_power_loss(watch_dir: &Path, log_path: &Path) -> FsyncReplaySummary {
    let raw = fs::read_to_string(log_path).unwrap_or_default();
    let mut synced_dirs: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    let mut synced_files: HashMap<PathBuf, u64> = HashMap::new();
    let mut fsync_count = 0usize;

    for line in raw.lines() {
        let mut parts = line.splitn(3, '\t');
        let kind = parts.next().unwrap_or("");
        let path_str = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        if path_str.is_empty() {
            continue;
        }
        let p = canonical_or_self(Path::new(path_str));
        match kind {
            "SYNC_DIR" => {
                fsync_count += 1;
                let set: HashSet<String> = rest
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
                synced_dirs.insert(p, set);
            }
            "SYNC_FILE" => {
                fsync_count += 1;
                if let Ok(sz) = rest.trim().parse::<u64>() {
                    synced_files.insert(p, sz);
                }
            }
            "RENAME" => {
                let dst = canonical_or_self(Path::new(rest));
                if let Some(sz) = synced_files.remove(&p) {
                    synced_files.insert(dst, sz);
                }
            }
            _ => {}
        }
    }

    let mut truncated_files = 0usize;
    let mut unlinked_files = 0usize;
    let mut stack = vec![canonical_or_self(watch_dir)];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for ent in entries.flatten() {
            let path = ent.path();
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                stack.push(canonical_or_self(&path));
            } else if ft.is_file() {
                let canon_path = canonical_or_self(&path);
                let fname = ent.file_name().to_string_lossy().to_string();
                let dir_synced = synced_dirs
                    .get(&dir)
                    .map(|set| set.contains(&fname))
                    .unwrap_or(false);
                if !dir_synced {
                    fs::remove_file(&canon_path).expect("unlink unsynced file on power loss");
                    unlinked_files += 1;
                } else {
                    let durable_len = synced_files.get(&canon_path).copied().unwrap_or(0);
                    let cur_len = fs::metadata(&canon_path).map(|m| m.len()).unwrap_or(0);
                    if cur_len > durable_len {
                        let f = OpenOptions::new()
                            .write(true)
                            .open(&canon_path)
                            .expect("open file to truncate unsynced tail");
                        f.set_len(durable_len)
                            .expect("truncate unsynced tail on power loss");
                        truncated_files += 1;
                    }
                }
            }
        }
    }

    FsyncReplaySummary {
        fsync_count,
        truncated_files,
        unlinked_files,
    }
}

fn run_interposed_child(
    interposer: &Path,
    child_test_name: &str,
    data_dir: &Path,
    watch_dir: &Path,
    log_path: &Path,
) {
    fs::create_dir_all(watch_dir).expect("create watch dir");
    let watch_canon = canonical_or_self(watch_dir);
    let data_canon = canonical_or_self(data_dir);
    let exe = std::env::current_exe().expect("current_exe");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::{child_test_name}"),
        None => child_test_name.to_string(),
    };
    let mut cmd = Command::new(&exe);
    cmd.args(["--exact", &exact, "--nocapture"])
        .env("TRAJECTDB_FSYNC_CHILD", "1")
        .env("TRAJECTDB_FSYNC_DATA_DIR", &data_canon)
        .env("FSYNC_WATCH_DIR", &watch_canon)
        .env("FSYNC_LOG_PATH", log_path);
    if cfg!(target_os = "macos") {
        cmd.env("DYLD_INSERT_LIBRARIES", interposer);
    } else {
        cmd.env("LD_PRELOAD", interposer);
    }
    let out = cmd.output().expect("spawn interposed child");
    assert!(
        out.status.success(),
        "interposed child {child_test_name} failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_span(i: usize) -> Span {
    Span {
        trace_id: TraceId::from_hex(&format!("aabb{i:028x}")).expect("trace_id"),
        span_id: SpanId::from_hex(&format!("cc{i:014x}")).expect("span_id"),
        name: format!("power_loss_span_{i:04}"),
        kind: SpanKind::Llm,
        model: "test-model".to_string(),
        cost_usd: 0.001 * (i as f64 + 1.0),
        ..Span::default()
    }
}

#[test]
fn child_wal_always_and_rotate() {
    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let data_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    // Minimum segment size is 64 KiB; 30 spans with inline metadata (~3.6 KiB each) force WAL rotation + dir fsync.
    cfg.wal_max_segment_bytes = 64 * 1024;
    let db = TrajectDb::open(cfg).expect("open db");
    for i in 0..30 {
        let mut s = make_span(i);
        s.name = format!("power_loss_span_{i:04}_{}", "a".repeat(1200));
        s.agent_name = format!("agent_{i:04}_{}", "b".repeat(1200));
        s.model = format!("model_{i:04}_{}", "c".repeat(1200));
        db.ingest_span(s).expect("ingest span");
    }
    // Exit immediately without Drop/flush to simulate abrupt power cut.
    std::process::exit(0);
}

#[test]
fn child_wal_group_commit_batch() {
    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let data_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("open db");
    let batch: Vec<Span> = (0..15).map(make_span).collect();
    db.ingest_spans(batch).expect("ingest batch");
    std::process::exit(0);
}

/// Concurrent group-commit writers. Each one calls `ingest_spans` in a loop, so the
/// leader/follower path in `TrajectDb::ingest_spans` coalesces them into shared WAL batches.
const GC_WRITERS: usize = 8;
const GC_SPANS_PER_BATCH: usize = 4;
/// Keeps every writer far below `span_memtable_flush_rows`, so recovery reads only the WAL.
const GC_MAX_BATCHES_PER_WRITER: usize = 512;
/// Acked batches the child must observe before it cuts power.
const GC_MIN_ACKS: u64 = 64;
/// Ack oracle, written next to the data dir and outside the watched WAL dir, so the
/// simulated power loss never truncates it.
const GC_ACK_ORACLE_FILE: &str = "group_commit_acks.log";

fn gc_agent_name(writer: usize) -> String {
    format!("gc_writer_{writer}")
}

fn gc_span_name(writer: usize, batch: usize, k: usize) -> String {
    format!("gc_w{writer}_b{batch}_k{k}")
}

fn gc_span(writer: usize, batch: usize, k: usize) -> Span {
    let mut s = make_span(writer * 100_000 + batch * GC_SPANS_PER_BATCH + k);
    s.name = gc_span_name(writer, batch, k);
    s.agent_name = gc_agent_name(writer);
    s
}

/// A writer appends `ACK <writer> <batch>` to the oracle only after its `ingest_spans` call has
/// returned `Ok`. Once at least `GC_MIN_ACKS` batches are acked and the group-commit counters show
/// coalesced followers, the process exits while the other writers are still inside
/// `ingest_spans`: preparing, queued as followers, or in the leader's WAL write or fsync.
#[test]
fn child_wal_group_commit_concurrent_writers() {
    use std::io::Write as _;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let data_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let oracle_path = data_dir
        .parent()
        .expect("data dir has a parent")
        .join(GC_ACK_ORACLE_FILE);
    let oracle = Mutex::new(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(oracle_path)
            .expect("open ack oracle"),
    );
    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("open db");
    let acked = AtomicU64::new(0);
    let finished = AtomicU64::new(0);
    let failed = AtomicBool::new(false);

    std::thread::scope(|s| {
        for w in 0..GC_WRITERS {
            let (db, oracle, acked, finished, failed) = (&db, &oracle, &acked, &finished, &failed);
            s.spawn(move || {
                for b in 0..GC_MAX_BATCHES_PER_WRITER {
                    let batch: Vec<Span> =
                        (0..GC_SPANS_PER_BATCH).map(|k| gc_span(w, b, k)).collect();
                    let line = match db.ingest_spans(batch) {
                        Ok(_) => format!("ACK {w} {b}\n"),
                        Err(e) => {
                            failed.store(true, Ordering::SeqCst);
                            format!("ERR {w} {b} {}\n", e.to_string().replace('\n', " "))
                        }
                    };
                    oracle
                        .lock()
                        .expect("ack oracle lock")
                        .write_all(line.as_bytes())
                        .expect("write ack oracle");
                    if failed.load(Ordering::SeqCst) {
                        break;
                    }
                    acked.fetch_add(1, Ordering::SeqCst);
                }
                finished.fetch_add(1, Ordering::SeqCst);
            });
        }

        let start = Instant::now();
        let (batches, writers) = loop {
            let (batches, writers) = db.group_commit_stats();
            let acks = acked.load(Ordering::SeqCst);
            // The two counters are read separately, so require a surplus of a whole writer
            // set rather than a single coalesced follower.
            if acks >= GC_MIN_ACKS && writers >= batches + GC_WRITERS as u64 {
                break (batches, writers);
            }
            if failed.load(Ordering::SeqCst)
                || finished.load(Ordering::SeqCst) == GC_WRITERS as u64
                || start.elapsed() >= Duration::from_secs(60)
            {
                eprintln!(
                    "TRA-125 group-commit child: no coalesced group commit before the crash point \
                     (batches={batches} writers={writers} acked={acks} failed={})",
                    failed.load(Ordering::SeqCst)
                );
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        oracle
            .lock()
            .expect("ack oracle lock")
            .write_all(format!("STATS {batches} {writers}\n").as_bytes())
            .expect("write group-commit stats");
        // Cut power now, with no Drop or flush, while the other writers are mid-commit.
        std::process::exit(0);
    });
}

#[test]
fn child_wal_default_everyn64() {
    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let data_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let cfg = DbConfig::new(&data_dir);
    assert_eq!(cfg.wal_sync_mode, SyncMode::EveryN(64));
    let db = TrajectDb::open(cfg).expect("open db with default config");
    for i in 0..100 {
        db.ingest_span(make_span(i)).expect("ingest span");
    }
    std::process::exit(0);
}

#[test]
fn child_raft_hard_state_and_log_persist() {
    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let raft_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let mut node = RaftNode::new(1, vec![], Some(raft_dir)).expect("open raft node");
    node.start_election().expect("start election");
    for i in 1..=5u64 {
        let idx = node
            .propose(format!("raft-durable-cmd-{i}").into_bytes())
            .expect("propose entry");
        assert_eq!(idx, i);
    }
    std::process::exit(0);
}

#[test]
fn child_wal_direct_append_always() {
    if std::env::var("TRAJECTDB_FSYNC_CHILD").as_deref() != Ok("1") {
        return;
    }
    let wal_dir = PathBuf::from(std::env::var("TRAJECTDB_FSYNC_DATA_DIR").unwrap());
    let (mut wal, _, _) =
        WriteAheadLog::open(&wal_dir, 64 * 1024, SyncMode::Always).expect("open wal");
    let payload = vec![0x5Au8; 4096];
    for _ in 0..20 {
        wal.append(WalRecordType::Span, &payload)
            .expect("wal append");
    }
    std::process::exit(0);
}

#[test]
fn test_wal_direct_append_fsync_power_loss() {
    let tmp = TempDirGuard::new("wal_direct_append");
    let interposer = compile_interposer(&tmp.0);
    let wal_dir = tmp.0.join("wal");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_wal_direct_append_always",
        &wal_dir,
        &wal_dir,
        &log_path,
    );

    let summary = simulate_power_loss(&wal_dir, &log_path);
    assert!(
        summary.fsync_count >= 20,
        "expected >=20 fsync/fdatasync calls for 20 SyncMode::Always WAL appends, got {}",
        summary.fsync_count
    );
    assert_eq!(
        summary.unlinked_files, 0,
        "WAL segments must be directory-synced"
    );
    assert_eq!(
        summary.truncated_files, 0,
        "SyncMode::Always WriteAheadLog::append writes must be data-synced"
    );

    let (_wal, entries, _report) =
        WriteAheadLog::open(&wal_dir, 64 * 1024, SyncMode::Always).expect("reopen wal");
    assert_eq!(
        entries.len(),
        20,
        "all 20 SyncMode::Always WriteAheadLog::append entries must survive power loss"
    );
}

#[test]
fn test_wal_always_rotate_and_dir_fsync_power_loss() {
    let tmp = TempDirGuard::new("wal_always");
    let interposer = compile_interposer(&tmp.0);
    let data_dir = tmp.0.join("db");
    let wal_dir = data_dir.join("wal");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_wal_always_and_rotate",
        &data_dir,
        &wal_dir,
        &log_path,
    );

    let seg_count_before = fs::read_dir(&wal_dir)
        .expect("read wal dir")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".log"))
        .count();
    assert!(
        seg_count_before >= 2,
        "expected WAL rotation (>=2 segments), got {seg_count_before}"
    );

    let summary = simulate_power_loss(&wal_dir, &log_path);
    assert!(
        summary.fsync_count >= 20,
        "expected >=20 fsync/fdatasync calls for 20 SyncMode::Always spans + dir syncs, got {}",
        summary.fsync_count
    );
    assert_eq!(
        summary.unlinked_files, 0,
        "SyncMode::Always segments must be directory-synced (unlinked={})",
        summary.unlinked_files
    );
    assert_eq!(
        summary.truncated_files, 0,
        "SyncMode::Always appends must be data-synced (truncated={})",
        summary.truncated_files
    );

    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("reopen after power loss");
    let res = db.query("SELECT COUNT(*) FROM spans").expect("count");
    let count: u64 = res.rows[0][0].to_string().parse().expect("parse count");
    assert_eq!(
        count, 30,
        "all 30 SyncMode::Always spans across rotated WAL segments must survive power loss"
    );
}

#[test]
fn test_wal_group_commit_power_loss() {
    let tmp = TempDirGuard::new("wal_batch");
    let interposer = compile_interposer(&tmp.0);
    let data_dir = tmp.0.join("db");
    let wal_dir = data_dir.join("wal");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_wal_group_commit_batch",
        &data_dir,
        &wal_dir,
        &log_path,
    );

    let summary = simulate_power_loss(&wal_dir, &log_path);
    assert!(
        summary.fsync_count >= 3,
        "expected segment header sync + dir sync + batch sync, got {}",
        summary.fsync_count
    );
    assert_eq!(summary.unlinked_files, 0);
    assert_eq!(summary.truncated_files, 0);

    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("reopen after batch power loss");
    let res = db.query("SELECT COUNT(*) FROM spans").expect("count");
    let count: u64 = res.rows[0][0].to_string().parse().expect("parse count");
    assert_eq!(
        count, 15,
        "all 15 group-commit batch spans must survive power loss"
    );
}

/// Group commit must ack a writer (leader or follower) only after the shared WAL batch is
/// fsynced. Several writers run at once and the child cuts power mid-commit. Every batch in the
/// ack oracle must survive the loss of all bytes that no fsync covered.
#[test]
fn test_wal_concurrent_group_commit_acks_survive_mid_commit_power_loss() {
    let tmp = TempDirGuard::new("wal_gc_concurrent");
    let interposer = compile_interposer(&tmp.0);
    let data_dir = tmp.0.join("db");
    let wal_dir = data_dir.join("wal");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_wal_group_commit_concurrent_writers",
        &data_dir,
        &wal_dir,
        &log_path,
    );

    // Per writer, the number of batches whose `ingest_spans` call returned Ok before the crash.
    let oracle = fs::read_to_string(tmp.0.join(GC_ACK_ORACLE_FILE)).expect("read ack oracle");
    let mut acked_batches: HashMap<usize, usize> = HashMap::new();
    let mut total_acks = 0u64;
    let mut stats: Option<(u64, u64)> = None;
    for line in oracle.split_inclusive('\n') {
        // The crash can cut off only an unterminated final line, which records no ack.
        let Some(line) = line.strip_suffix('\n') else {
            continue;
        };
        let fields: Vec<&str> = line.split(' ').collect();
        match fields.as_slice() {
            ["ACK", w, b] => {
                let w: usize = w.parse().expect("ack writer");
                let b: usize = b.parse().expect("ack batch");
                let next = acked_batches.entry(w).or_insert(0);
                assert_eq!(*next, b, "writer {w} acked batch {b} out of order");
                *next = b + 1;
                total_acks += 1;
            }
            ["STATS", batches, writers] => {
                stats = Some((
                    batches.parse().expect("stats batches"),
                    writers.parse().expect("stats writers"),
                ));
            }
            _ => panic!("unexpected ack oracle line (writer error?): {line:?}"),
        }
    }
    let (batches, writers) =
        stats.expect("child must record the group-commit counters at the crash point");
    assert!(
        writers >= batches + GC_WRITERS as u64,
        "concurrent writers must have been coalesced by the group-commit leader before the crash \
         (batches={batches}, writers={writers})"
    );
    assert!(
        total_acks >= GC_MIN_ACKS,
        "expected >= {GC_MIN_ACKS} acked batches before the crash point, got {total_acks}"
    );

    let summary = simulate_power_loss(&wal_dir, &log_path);
    assert!(
        summary.fsync_count >= 3,
        "expected segment header sync + dir sync + group-commit WAL syncs, got {}",
        summary.fsync_count
    );

    let mut cfg = DbConfig::new(&data_dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("reopen after concurrent group-commit power loss");
    let count = |sql: String| -> u64 {
        let res = db.query(&sql).expect("count query");
        res.rows[0][0].to_string().parse().expect("parse count")
    };
    let per_batch = GC_SPANS_PER_BATCH as u64;
    let mut per_writer: Vec<(usize, usize)> = acked_batches.into_iter().collect();
    per_writer.sort_unstable();
    for (w, n) in per_writer {
        let recovered = count(format!(
            "SELECT COUNT(*) FROM spans WHERE agent_name = '{}'",
            gc_agent_name(w)
        ));
        assert!(
            recovered >= n as u64 * per_batch,
            "writer {w}: {n} acked batches ({} spans) but only {recovered} spans survived power \
             loss; group commit acked a writer before its WAL batch was fsynced",
            n as u64 * per_batch
        );
        // At most one more batch per writer may be durable without an ack: its fsync finished
        // before the crash but its ack was not recorded yet.
        assert!(
            recovered <= (n as u64 + 1) * per_batch,
            "writer {w}: {recovered} spans recovered for {n} acked batches"
        );
        for k in 0..GC_SPANS_PER_BATCH {
            let name = gc_span_name(w, n - 1, k);
            assert_eq!(
                count(format!("SELECT COUNT(*) FROM spans WHERE name = '{name}'")),
                1,
                "last acked span {name} of writer {w} must survive power loss"
            );
        }
    }
}

#[test]
fn test_default_config_everyn64_loss_bound() {
    let tmp = TempDirGuard::new("wal_everyn64");
    let interposer = compile_interposer(&tmp.0);
    let data_dir = tmp.0.join("db");
    let wal_dir = data_dir.join("wal");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_wal_default_everyn64",
        &data_dir,
        &wal_dir,
        &log_path,
    );

    let summary = simulate_power_loss(&wal_dir, &log_path);
    assert!(
        summary.fsync_count >= 3,
        "expected initial segment syncs + EveryN(64) batch sync, got {}",
        summary.fsync_count
    );
    assert_eq!(
        summary.truncated_files, 1,
        "power-loss harness must discard unsynced tail bytes after write #64"
    );

    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("reopen default config db");
    let res = db.query("SELECT COUNT(*) FROM spans").expect("count");
    let recovered: u64 = res.rows[0][0].to_string().parse().expect("parse count");
    let lost = 100u64.saturating_sub(recovered);
    assert_eq!(
        recovered, 64,
        "default EveryN(64) must recover the 64 synced spans and drop the 36 unsynced spans"
    );
    assert!(
        lost < 64,
        "default EveryN(64) loss bound violated: lost {lost} >= 64 spans"
    );
}

#[test]
fn test_raft_persist_fsync_power_loss() {
    let tmp = TempDirGuard::new("raft_persist");
    let interposer = compile_interposer(&tmp.0);
    let raft_dir = tmp.0.join("raft");
    let log_path = tmp.0.join("fsync.log");

    run_interposed_child(
        &interposer,
        "child_raft_hard_state_and_log_persist",
        &raft_dir,
        &raft_dir,
        &log_path,
    );

    let summary = simulate_power_loss(&raft_dir, &log_path);
    assert!(
        summary.fsync_count >= 7,
        "expected meta sync + dir sync + 5 log append syncs, got {}",
        summary.fsync_count
    );
    assert_eq!(
        summary.unlinked_files, 0,
        "Raft state/log files must be directory-synced"
    );
    assert_eq!(
        summary.truncated_files, 0,
        "Raft log appends must be data-synced"
    );

    let recovered = RaftNode::new(1, vec![], Some(raft_dir)).expect("reopen raft node");
    assert_eq!(recovered.current_term, 1, "Raft term must survive power loss");
    assert_eq!(
        recovered.voted_for,
        Some(1),
        "Raft voted_for must survive power loss"
    );
    assert_eq!(
        recovered.last_log_index(),
        5,
        "all 5 Raft log entries must survive power loss"
    );
}
