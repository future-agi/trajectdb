//! Local process-crash and recovery workload with concurrent writers and readers.
//! Each completed cycle requires new acknowledged event rows. After a forced
//! worker exit, check that count and sum cover the durable ledger. An in-flight
//! batch may also have reached disk. These checks do not establish row identity,
//! power-loss durability, or leak freedom. RSS is available only on Linux.
//!
//! Usage:
//!   # Fast live multi-cycle verification (including real SIGKILL crash-recovery cycles):
//!   cargo run --locked --release --example chaos_soak_72h -- \
//!     --data-dir /tmp/tdb_soak_test --duration-secs 20 --kill-interval-secs 7 --clients 8
//!
//!   # Longer local run (use a dedicated disposable data directory):
//!   ./target/release/examples/chaos_soak_72h \
//!     --data-dir /data/soak72h --duration-hours 72 --kill-interval-secs 900 \
//!     --clients 32 --report-secs 60 --telemetry-jsonl /data/soak72h_metrics.jsonl

use std::fmt::Write as FmtWrite;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:")
                    && let Some(tok) = rest.split_whitespace().next()
                    && let Ok(v) = tok.parse::<u64>()
                {
                    return v;
                }
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn open_fd_count() -> usize {
    #[cfg(target_os = "linux")]
    {
        fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
    }
    #[cfg(target_os = "macos")]
    {
        fs::read_dir("/dev/fd").map(|d| d.count()).unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

fn mk_unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut v = Vec::with_capacity(dim);
    let mut norm2 = 0.0f32;
    for d in 0..dim {
        let h = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add((d as u64).wrapping_mul(1442695040888963407));
        let x = (((h >> 33) % 2001) as f32 - 1000.0) / 1000.0;
        norm2 += x * x;
        v.push(x);
    }
    let inv = norm2.sqrt().max(1e-6);
    for x in &mut v {
        *x /= inv;
    }
    v
}

fn read_oracle(path: &Path) -> (u64, u64) {
    if let Ok(s) = fs::read_to_string(path) {
        let mut parts = s.split_whitespace();
        let rows = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let sum_q = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        return (rows, sum_q);
    }
    (0, 0)
}

fn write_oracle_atomic(path: &Path, rows: u64, sum_q: u64) {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp).expect("create oracle tmp");
    writeln!(f, "{rows} {sum_q}").expect("write oracle");
    f.sync_all().expect("sync oracle");
    fs::rename(&tmp, path).expect("publish oracle");
}

fn ensure_tables(db: &TrajectDb) {
    let _ = db.query(
        "CREATE TABLE IF NOT EXISTS soak_events (id Int64, tenant String, ts Int64, val Float64) ENGINE = MergeTree ORDER BY (tenant, id)",
    );
    let _ = db.query(
        "CREATE TABLE IF NOT EXISTS soak_quotes (tenant String, ts Int64, ref_px Float64) ENGINE = MergeTree ORDER BY (tenant, ts)",
    );
    let _ = db.query(
        "CREATE TABLE IF NOT EXISTS soak_ttl (id Int64, ts Int64, tag String) ENGINE = MergeTree ORDER BY id TTL ts + INTERVAL 60 SECOND DELETE",
    );
    // Ensure quote rows exist for ASOF JOIN
    if let Ok(r) = db.query("SELECT COUNT(*) FROM soak_quotes")
        && r.rows
            .first()
            .and_then(|row| row.first())
            .is_some_and(|v| *v == JsonValue::Int(0))
    {
        let mut nd = String::new();
        for t in 0..16i64 {
            for step in 0..20i64 {
                let ts = step * 100;
                let px = 100.0 + (t as f64) * 5.0 + (step as f64) * 0.5;
                let _ = writeln!(
                    nd,
                    "{{\"tenant\":\"t{t:02}\",\"ts\":{ts},\"ref_px\":{px}}}"
                );
            }
        }
        let _ = db
            .custom_tables()
            .insert_json_each_row_columnar("soak_quotes", nd.as_bytes());
    }
}

/// Child worker loop that runs until `SIGKILL`ed by the supervisor!
fn run_chaos_worker(data_dir: &Path, oracle_path: &Path, clients: usize, report_secs: u64) {
    let mut cfg = DbConfig::new(data_dir);
    cfg.enable_query_cache = false;
    let db = Arc::new(TrajectDb::open(cfg).expect("worker open db"));
    ensure_tables(&db);

    let (start_rows, start_sum_q) = read_oracle(oracle_path);
    let committed_rows = Arc::new(AtomicU64::new(start_rows));
    let committed_sum_q = Arc::new(AtomicU64::new(start_sum_q));
    let total_queries = Arc::new(AtomicU64::new(0));
    let total_compactions = Arc::new(AtomicU64::new(0));
    let total_errors = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    // Actor 1: Durable columnar writer (persists to TrajectDB + atomic oracle ledger)
    let db_w = Arc::clone(&db);
    let cr_w = Arc::clone(&committed_rows);
    let cs_w = Arc::clone(&committed_sum_q);
    let err_w = Arc::clone(&total_errors);
    let opath = oracle_path.to_path_buf();
    let _h_w = std::thread::spawn(move || {
        let mut next_id = cr_w.load(Ordering::Acquire) + 1;
        let batch_n = 250u64;
        loop {
            let mut nd = String::with_capacity((batch_n as usize) * 72);
            let mut batch_q = 0u64;
            for _ in 0..batch_n {
                let id = next_id;
                next_id += 1;
                let t = id % 16;
                let ts = ((id % 1900) + 10) as i64;
                let q = (id % 200) + 1;
                let val = (q as f64) * 0.5;
                batch_q += q;
                let _ = writeln!(
                    nd,
                    "{{\"id\":{id},\"tenant\":\"t{t:02}\",\"ts\":{ts},\"val\":{val}}}"
                );
            }
            match db_w
                .custom_tables()
                .insert_json_each_row_columnar("soak_events", nd.as_bytes())
            {
                Ok(_) => {
                    let new_rows = cr_w.fetch_add(batch_n, Ordering::AcqRel) + batch_n;
                    let new_sum = cs_w.fetch_add(batch_q, Ordering::AcqRel) + batch_q;
                    // Record durable oracle watermark strictly AFTER TrajectDB returns Ok!
                    write_oracle_atomic(&opath, new_rows, new_sum);
                }
                Err(e) => {
                    eprintln!("[worker writer] err: {e}");
                    err_w.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Also inject expired + live rows into `soak_ttl` to continuously test enforced TTL!
            let now_s = now_unix_s() as i64;
            let ttl_nd = format!(
                "{{\"id\":{next_id},\"ts\":{},\"tag\":\"expired\"}}\n{{\"id\":{},\"ts\":{},\"tag\":\"live\"}}\n",
                now_s - 3600,
                next_id + 1,
                now_s + 3600
            );
            let _ = db_w
                .custom_tables()
                .insert_json_each_row_columnar("soak_ttl", ttl_nd.as_bytes());
            std::thread::sleep(Duration::from_millis(35));
        }
    });

    // Actor 2: Vector + BM25 Span writer
    let db_s = Arc::clone(&db);
    let _h_s = std::thread::spawn(move || {
        let mut seq = now_unix_s().saturating_mul(1000);
        loop {
            let mut batch = Vec::with_capacity(20);
            for _ in 0..20 {
                seq += 1;
                let mut tid = [0u8; 16];
                tid[8..].copy_from_slice(&seq.to_be_bytes());
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&seq.to_be_bytes());
                batch.push(Span {
                    trace_id: TraceId(tid),
                    span_id: SpanId(sid),
                    name: "soak.span".into(),
                    kind: SpanKind::Llm,
                    output_text: "continuous chaos soak telemetry vector anomaly".into(),
                    embedding: Some(mk_unit_vec(seq, 128)),
                    status: SpanStatus::Ok,
                    start_ns: 1_700_000_000_000_000_000u64 + seq,
                    end_ns: 1_700_000_000_000_000_000u64 + seq + 10_000,
                    ..Span::default()
                });
            }
            let _ = db_s.ingest_spans(batch);
            let _ = db_s.flush();
            std::thread::sleep(Duration::from_millis(120));
        }
    });

    // Actor 3: Live Compactor + TTL Evictor
    let db_c = Arc::clone(&db);
    let cmp_c = Arc::clone(&total_compactions);
    let _h_c = std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_millis(450));
            if db_c.custom_tables().compact_table("soak_events").is_ok() {
                cmp_c.fetch_add(1, Ordering::Relaxed);
            }
            let _ = db_c.custom_tables().compact_table("soak_ttl");
        }
    });

    // Actor 4: Concurrent Analytical + ASOF JOIN + Hybrid RRF Reader Pool
    let q_vec = mk_unit_vec(42, 128);
    let q_lit = Arc::new(format!(
        "[{}]",
        q_vec
            .iter()
            .map(|x| format!("{x:.4}"))
            .collect::<Vec<_>>()
            .join(",")
    ));
    for cid in 0..clients {
        let db_r = Arc::clone(&db);
        let q_cnt = Arc::clone(&total_queries);
        let err_r = Arc::clone(&total_errors);
        let ql = Arc::clone(&q_lit);
        let stp = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mode = cid % 3;
            while !stp.load(Ordering::Acquire) {
                let res = match mode {
                    0 => db_r.query(
                        "SELECT tenant, COUNT(*) AS c, SUM(val) AS s FROM soak_events GROUP BY tenant ORDER BY s DESC LIMIT 8",
                    ),
                    1 => db_r.query(
                        "SELECT e.id, e.tenant, q.ref_px FROM soak_events e ASOF LEFT JOIN soak_quotes q ON e.tenant = q.tenant AND e.ts >= q.ts LIMIT 25",
                    ),
                    _ => db_r.query(&format!(
                        "SELECT span_id, RRF(BM25_SCORE('chaos soak telemetry'), COSINE_DISTANCE(embedding, {ql})) AS rrf FROM spans ORDER BY rrf DESC LIMIT 5"
                    )),
                };
                match res {
                    Ok(_) => {
                        q_cnt.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        eprintln!("[worker reader {mode}] err: {e}");
                        err_r.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }

    // Periodic heartbeat until supervisor kills us
    loop {
        std::thread::sleep(Duration::from_secs(report_secs.max(1)));
        eprintln!(
            "[worker] ts={} committed_rows={} queries={} compactions={} errors={} rss_kib={} fds={}",
            now_unix_s(),
            committed_rows.load(Ordering::Relaxed),
            total_queries.load(Ordering::Relaxed),
            total_compactions.load(Ordering::Relaxed),
            total_errors.load(Ordering::Relaxed),
            current_rss_kib(),
            open_fd_count()
        );
    }
}

fn verify_post_crash_durability(data_dir: &Path, oracle_path: &Path) -> (u64, u64, u64) {
    let (oracle_rows, oracle_sum_q) = read_oracle(oracle_path);
    let mut cfg = DbConfig::new(data_dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("reopen db after SIGKILL");
    ensure_tables(&db);

    let res = db
        .query("SELECT COUNT(*) AS c, SUM(val) AS s FROM soak_events")
        .expect("post-crash COUNT/SUM query");
    let got_rows = match res.rows[0][0] {
        JsonValue::Int(x) => x as u64,
        _ => panic!("expected integer count after crash"),
    };
    let got_sum = match res.rows[0][1] {
        JsonValue::Float(x) => x,
        JsonValue::Int(x) => x as f64,
        JsonValue::Null => 0.0,
        _ => panic!("expected numeric sum after crash"),
    };
    // Because oracle is written AFTER insert returns Ok, `got_rows` MUST be >= `oracle_rows`
    // (can include 1 in-flight batch committed right before SIGKILL, NEVER fewer than acked!)
    assert!(
        got_rows >= oracle_rows,
        "DURABILITY VIOLATION AFTER SIGKILL: got {got_rows} rows < oracle acked {oracle_rows} rows!"
    );
    let oracle_sum = (oracle_sum_q as f64) * 0.5;
    assert!(
        got_sum + 1e-6 >= oracle_sum,
        "SUM DURABILITY VIOLATION AFTER SIGKILL: got {got_sum} < oracle {oracle_sum}!"
    );
    // Re-sync oracle to exact durable state on disk so the next cycle starts with exact baseline!
    let synced_q = (got_sum * 2.0).round() as u64;
    write_oracle_atomic(oracle_path, got_rows, synced_q);

    // Also run TTL compaction + live check on `soak_ttl` (zero expired rows after compact!)
    let _ = db.custom_tables().compact_table("soak_ttl");
    let ttl_exp = db
        .query("SELECT COUNT(*) FROM soak_ttl WHERE tag = 'expired'")
        .expect("check ttl expired");
    let exp_left = match ttl_exp.rows[0][0] {
        JsonValue::Int(x) => x as u64,
        _ => 0,
    };
    assert_eq!(exp_left, 0, "TTL compaction left {exp_left} expired rows!");

    // Check ASOF JOIN works cleanly after crash recovery!
    let asof_res = db
        .query("SELECT e.id, q.ref_px FROM soak_events e ASOF LEFT JOIN soak_quotes q ON e.tenant = q.tenant AND e.ts >= q.ts LIMIT 5")
        .expect("post-crash ASOF JOIN");
    assert!(!asof_res.rows.is_empty() || got_rows == 0);

    (oracle_rows, got_rows, open_fd_count() as u64)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut data_dir = PathBuf::from("/tmp/trajectdb_chaos_soak_72h");
    let mut duration_secs: u64 = 24;
    let mut kill_interval_secs: u64 = 8;
    let mut clients: usize = 8;
    let mut report_secs: u64 = 4;
    let mut telemetry_jsonl: Option<PathBuf> = None;
    let mut worker_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" => {
                i += 1;
                data_dir = PathBuf::from(&args[i]);
            }
            "--duration-secs" => {
                i += 1;
                duration_secs = args[i].parse().expect("duration-secs");
            }
            "--duration-hours" => {
                i += 1;
                let hrs: u64 = args[i].parse().expect("duration-hours");
                duration_secs = hrs.saturating_mul(3600);
            }
            "--kill-interval-secs" => {
                i += 1;
                kill_interval_secs = args[i].parse().expect("kill-interval-secs");
            }
            "--clients" => {
                i += 1;
                clients = args[i].parse().expect("clients");
            }
            "--report-secs" => {
                i += 1;
                report_secs = args[i].parse().expect("report-secs");
            }
            "--telemetry-jsonl" => {
                i += 1;
                telemetry_jsonl = Some(PathBuf::from(&args[i]));
            }
            "--worker-mode" => worker_mode = true,
            other => panic!("unknown arg: {other}"),
        }
        i += 1;
    }

    let oracle_path = data_dir.with_extension("oracle");
    if worker_mode {
        run_chaos_worker(&data_dir, &oracle_path, clients, report_secs);
        return;
    }

    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_file(&oracle_path);
    fs::create_dir_all(&data_dir).expect("create data_dir");

    let exe = std::env::current_exe().expect("current_exe");
    let t_start = Instant::now();
    let deadline = t_start + Duration::from_secs(duration_secs);
    let mut cycle = 0u64;
    let mut last_durable_rows = 0u64;

    eprintln!(
        "[soak72h] starting supervisor: duration={}s kill_interval={}s clients={} data_dir={}",
        duration_secs,
        kill_interval_secs,
        clients,
        data_dir.display()
    );

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        // Do not start another worker solely for a sub-second tail.
        if cycle > 0 && rem < Duration::from_secs(1) {
            break;
        }
        cycle += 1;
        let run_for = rem.min(Duration::from_secs(kill_interval_secs.max(2)));

        let mut child = Command::new(&exe)
            .args([
                "--worker-mode",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--clients",
                &clients.to_string(),
                "--report-secs",
                &report_secs.to_string(),
            ])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn chaos worker");

        std::thread::sleep(run_for);
        // Inject REAL OS SIGKILL (`child.kill()`) mid-write / mid-compaction!
        child.kill().expect("kill live soak worker");
        let status = child.wait().expect("reap soak worker");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                status.signal(),
                Some(9),
                "worker exited before SIGKILL: {status}"
            );
        }
        #[cfg(not(unix))]
        assert!(!status.success(), "worker exited before crash injection");

        let t_rec = Instant::now();
        let (acked, recovered, fds) = verify_post_crash_durability(&data_dir, &oracle_path);
        let rec_ms = t_rec.elapsed().as_secs_f64() * 1000.0;
        assert!(
            acked > last_durable_rows,
            "inconclusive cycle {cycle}: no new acknowledged rows before crash, previous={last_durable_rows} acked={acked}"
        );
        assert!(
            recovered >= last_durable_rows,
            "monotonic durability regressed across cycles: {recovered} < {last_durable_rows}"
        );
        last_durable_rows = recovered;

        let rec_line = format!(
            "{{\"cycle\":{cycle},\"elapsed_s\":{:.1},\"acked_rows\":{acked},\"recovered_rows\":{recovered},\"lost_rows\":0,\"recovery_ms\":{rec_ms:.2},\"ttl_expired_left\":0,\"fds\":{fds},\"rss_kib\":{}}}",
            t_start.elapsed().as_secs_f64(),
            current_rss_kib()
        );
        println!("{rec_line}");
        if let Some(ref jp) = telemetry_jsonl
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(jp)
        {
            let _ = writeln!(f, "{rec_line}");
        }
    }

    assert!(cycle > 0, "inconclusive soak: no crash cycles completed");
    println!(
        "{{\"soak_complete\":true,\"cycles\":{cycle},\"sigkills_survived\":{cycle},\"final_durable_rows\":{last_durable_rows},\"lost_rows\":0,\"duration_s\":{:.2}}}",
        t_start.elapsed().as_secs_f64()
    );
}
