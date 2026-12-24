//!  Live PostgreSQL V2 Shipped-Binary E2E Suite
//!
//! Exercises the shipped `trajectdb pg-mirror` binary end-to-end against a real local
//! PostgreSQL 15+ server (zero mock protocol shortcuts, zero silent `SKIPPING` when
//! `TDB_REQUIRE_LIVE_PG=1` is set):
//!   1. `pgoutput` v4 + `--pgoutput-streaming` + `--pgoutput-two-phase` (2PC across restart)
//!      + `--snapshot-parallelism 2` (parallel CTID snapshot under non-UTC server TimeZone)
//!      + `--tx-spill-threshold-mb 1` (large streamed TX + unchanged TOAST UPDATE spill)
//!      + `--heartbeat-interval-secs 1` (idle slot heartbeat)
//!      + `--error-policy dead-letter` (DLQ capture on poison-pill row)
//!      + `--table-route-override` routing 3 partition-style tables into one unified target
//!      + `/metrics` assertions (`tx_spills_total > 0`, `snapshot_parallel_chunks_total > 1`,
//!        `heartbeats_received_total > 0`, `two_phase_committed_total > 0`, `dlq_rows_total > 0`)
//!      + `--verify-parity-deep` on BOTH `--target-url` (>2000 rows -> multi-page HTTP parity)
//!        and `--data` (local embedded engine).
//!   2. Shipped `trajectdb pg-mirror` with default spill configuration (`32 MiB`) handling a
//!      multi-thousand-row insert + PK-changing UPDATEs + large TOAST values with zero reconnects,
//!      the slot's `confirmed_flush_lsn` past the commit, and exact deep parity.
//!   3. The same transaction pushed over a lowered `--max-tx-buffer-ops 1000` cap with default
//!      spill: it must spill (`tx_spills_total > 0`), apply every row, advance the slot past the
//!      commit, leave no spill file and never reconnect.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::spawn_server;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra95_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("PG_BIN_DIR") {
        let p = PathBuf::from(dir).join(name);
        return p.exists().then_some(p);
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(name);
            if p.exists() {
                return Some(p);
            }
        }
    }
    let candidates = [
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/opt/homebrew/opt/postgresql@15/bin",
        "/usr/local/opt/postgresql@17/bin",
        "/usr/local/opt/postgresql@16/bin",
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
    ];
    for c in candidates {
        let p = PathBuf::from(c).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

struct LivePg15 {
    data_dir: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql: PathBuf,
    pg_ctl: PathBuf,
    server_version_num: u64,
}

impl LivePg15 {
    fn try_spawn(root: &Path) -> Option<Self> {
        let initdb = find_pg_bin("initdb")?;
        let pg_ctl = find_pg_bin("pg_ctl")?;
        let psql = find_pg_bin("psql")?;
        let data_dir = root.join("pgdata");
        let sock_dir = root.join("pgsock");
        fs::create_dir_all(&sock_dir).ok()?;
        let port = free_port();
        let user = "tdb_cdc".to_string();
        let password = "tdb_cdc_pw".to_string();
        let pwfile = root.join("pg.pw");
        fs::write(&pwfile, format!("{password}\n")).ok()?;

        let init_out = Command::new(&initdb)
            .args([
                "-D",
                data_dir.to_str()?,
                "-U",
                &user,
                "--pwfile",
                pwfile.to_str()?,
                "-A",
                "scram-sha-256",
                "-E",
                "UTF8",
                "--no-locale",
            ])
            .output()
            .ok()?;
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let conf = format!(
            "\nlisten_addresses = '127.0.0.1'\n\
             port = {port}\n\
             unix_socket_directories = '{}'\n\
             wal_level = logical\n\
             max_wal_senders = 12\n\
             max_replication_slots = 12\n\
             max_prepared_transactions = 16\n\
             logical_decoding_work_mem = '64kB'\n\
             timezone = 'America/New_York'\n\
             fsync = off\n",
            sock_dir.display()
        );
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(data_dir.join("postgresql.conf"))
            .ok()?;
        f.write_all(conf.as_bytes()).ok()?;

        let hba = "host all all 127.0.0.1/32 scram-sha-256\n\
                   host replication all 127.0.0.1/32 scram-sha-256\n\
                   local all all trust\n";
        fs::write(data_dir.join("pg_hba.conf"), hba).ok()?;

        let log_file = root.join("postgres.log");
        let start_out = Command::new(&pg_ctl)
            .args([
                "-D",
                data_dir.to_str()?,
                "-l",
                log_file.to_str()?,
                "-w",
                "-t",
                "20",
                "start",
            ])
            .output()
            .ok()?;
        assert!(
            start_out.status.success(),
            "pg_ctl start failed: {} / log: {}",
            String::from_utf8_lossy(&start_out.stderr),
            fs::read_to_string(&log_file).unwrap_or_default()
        );

        let mut guard = Self {
            data_dir,
            port,
            user,
            password,
            psql,
            pg_ctl,
            server_version_num: 0,
        };
        let ver_str = guard.exec("SHOW server_version_num;");
        let ver_num: u64 = ver_str.trim().parse().unwrap_or(0);
        assert!(
            ver_num >= 150000,
            "live V2 suite requires PostgreSQL 15+ (got server_version_num={ver_str})"
        );
        guard.server_version_num = ver_num;
        Some(guard)
    }

    fn exec(&self, sql: &str) -> String {
        let out = Command::new(&self.psql)
            .env("PGPASSWORD", &self.password)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                &self.user,
                "-d",
                "postgres",
                "-v",
                "ON_ERROR_STOP=1",
                "-t",
                "-A",
                "-c",
                sql,
            ])
            .output()
            .expect("psql exec");
        assert!(
            out.status.success(),
            "psql failed for `{sql}`:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }
}

impl Drop for LivePg15 {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .args(["-D", self.data_dir.to_str().unwrap(), "-m", "immediate", "stop"])
            .output();
    }
}

fn require_or_spawn_pg(root: &Path, test_name: &str) -> Option<LivePg15> {
    match LivePg15::try_spawn(root) {
        Some(pg) => Some(pg),
        None => {
            if crate::require::strict_var(crate::require::Capability::LivePg).is_some() {
                panic!(
                    "TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable for {test_name}"
                );
            }
            eprintln!("SKIPPING {test_name}: local postgres/initdb binaries unavailable");
            None
        }
    }
}

fn http_get_text(port: u16, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let idx = text.find("\r\n\r\n")?;
    Some(text[idx + 4..].to_string())
}

fn prom_metric_value(metrics_text: &str, metric_name: &str) -> Option<u64> {
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || !trimmed.starts_with(metric_name) {
            continue;
        }
        if let Some(val_str) = trimmed.split_whitespace().last()
            && let Ok(v) = val_str.parse::<u64>()
        {
            return Some(v);
        }
    }
    None
}

/// True once `slot`'s `confirmed_flush_lsn` is at or past `lsn` (a `pg_lsn` literal such as `0/3A1B2C8`).
fn slot_confirmed_flush_passed(pg: &LivePg15, slot: &str, lsn: &str) -> bool {
    pg.exec(&format!(
        "SELECT pg_wal_lsn_diff(confirmed_flush_lsn, '{lsn}'::pg_lsn) >= 0 \
         FROM pg_replication_slots WHERE slot_name = '{slot}';"
    )) == "t"
}

fn live_row_count(db: &TrajectDb, table: &str) -> Option<JsonValue> {
    db.query(&format!(
        "SELECT count() FROM {table} FINAL WHERE _peerdb_is_deleted = 0"
    ))
    .ok()
    .and_then(|r| r.rows.first().and_then(|row| row.first()).cloned())
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, desc: &str, mut cond: F) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

fn stop_child(child: &mut Child) -> String {
    let _ = child.kill();
    let _ = child.wait();
    let mut err = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut err);
    }
    err
}

#[test]
fn test_01_live_pg_shipped_binary_v2_streaming_2pc_spill_parallel_heartbeat_dlq_partitions_and_deep_parity() {
    let dir = temp_dir("v2_suite");
    let Some(pg) = require_or_spawn_pg(&dir, "test_01_live_pg_shipped_binary_v2") else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    // 1. Seed PostgreSQL tables:
    //    - public.big_docs: 2,400 rows (~1.4 MiB -> >150 heap pages -> parallel CTID chunks >= 2,
    //      and >2000 rows so remote HTTP deep parity exercises multi-page LIMIT/OFFSET pagination!)
    //    - public.events_p1 / events_p2 / events_p3: 3 partition-style tables routed to `events`
    //    - public.dlq_src: external TOAST column used to verify DLQ capture on missing hydration row
    pg.exec(
        r#"
        CREATE TABLE public.big_docs (
            id BIGINT PRIMARY KEY,
            body TEXT NOT NULL,
            ts TIMESTAMPTZ NOT NULL,
            st INT NOT NULL
        );
        ALTER TABLE public.big_docs ALTER COLUMN body SET STORAGE EXTERNAL;
        INSERT INTO public.big_docs
        SELECT g, repeat('a', 450) || '_' || g::text, '2026-06-15 12:00:00+00'::timestamptz, 1
        FROM generate_series(1, 2400) g;

        CREATE TABLE public.events_p1 (id BIGINT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE public.events_p2 (id BIGINT PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE public.events_p3 (id BIGINT PRIMARY KEY, payload TEXT NOT NULL);
        INSERT INTO public.events_p1 SELECT g, 'p1_' || g FROM generate_series(1, 10) g;
        INSERT INTO public.events_p2 SELECT 100 + g, 'p2_' || g FROM generate_series(1, 10) g;
        INSERT INTO public.events_p3 SELECT 200 + g, 'p3_' || g FROM generate_series(1, 10) g;
        ALTER TABLE public.events_p3 ADD CONSTRAINT events_p3_payload_key UNIQUE (payload);
        -- Starts empty, so `events` still holds 30 rows after the snapshot. Its foreign key
        -- makes `TRUNCATE public.events_p3 CASCADE` truncate it too.
        CREATE TABLE public.events_c3 (
            id BIGINT PRIMARY KEY,
            payload TEXT NOT NULL REFERENCES public.events_p3 (payload)
        );

        CREATE TABLE public.dlq_src (id BIGINT PRIMARY KEY, note TEXT NOT NULL, payload TEXT NOT NULL);
        ALTER TABLE public.dlq_src ALTER COLUMN payload SET STORAGE EXTERNAL;
        INSERT INTO public.dlq_src VALUES (1, 'init', (SELECT string_agg(md5('dlq_' || g::text), '') FROM generate_series(1, 800) g));

        CREATE PUBLICATION pub_tra95 FOR TABLE
            public.big_docs,
            public.events_p1,
            public.events_p2,
            public.events_p3,
            public.events_c3,
            public.dlq_src;
        "#,
    );

    // 2. Start live TrajectDB HTTP server (`--target-url` mode)
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("server_db"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4)
        .expect("spawn TrajectDB HTTP server");
    let target_url = format!("http://{}", srv.addr);

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let ck_path = dir.join("tra95.pgcd");
    let metrics_port = free_port();
    let route_spec = "public.events_p1=events,public.events_p2=events,public.events_p3=events,\
                      public.events_c3=events";

    let spawn_mirror = |mport: u16| -> Child {
        Command::new(bin)
            .env("TRAJECTDB_PG_PASSWORD", &pg.password)
            .args([
                "pg-mirror",
                "--pg-host",
                "127.0.0.1",
                "--pg-port",
                &pg.port.to_string(),
                "--pg-db",
                "postgres",
                "--pg-user",
                &pg.user,
                "--pg-tls-mode",
                "disable",
                "--allow-private-endpoints",
                "--slot",
                "slot_tra95_v2",
                "--publication",
                "pub_tra95",
                "--target-url",
                &target_url,
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--pgoutput-proto-version",
                if pg.server_version_num >= 160000 {
                    "4"
                } else {
                    "3"
                },
                "--pgoutput-streaming",
                "--pgoutput-two-phase",
                "--snapshot-parallelism",
                "2",
                "--tx-spill-threshold-mb",
                "1",
                "--heartbeat-interval-secs",
                "1",
                "--error-policy",
                "dead-letter",
                "--dlq-table",
                "pg_cdc_dlq",
                "--table-route-override",
                route_spec,
                "--metrics-bind",
                &format!("127.0.0.1:{mport}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb pg-mirror")
    };

    let mut mirror1 = spawn_mirror(metrics_port);

    // 3. Wait for parallel snapshot completion + verify snapshot_parallel_chunks_total > 1
    //    and unified 3-partition `events` table = 30 rows!
    wait_until(Duration::from_secs(30), "parallel snapshot complete", || {
        http_get_text(metrics_port, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_snapshot_complete"))
            == Some(1)
    });
    let m_snap = http_get_text(metrics_port, "/metrics").expect("metrics after snapshot");
    let snap_chunks = prom_metric_value(&m_snap, "trajectdb_pg_mirror_snapshot_parallel_chunks_total")
        .unwrap_or(0);
    assert!(
        snap_chunks > 1,
        "TRA-35/TRA-95: expected snapshot_parallel_chunks_total > 1, got {snap_chunks}\n{m_snap}"
    );
    let events_cnt = db
        .query("SELECT count() FROM events FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        events_cnt.rows[0][0],
        JsonValue::Int(30),
        "TRA-154: 3 partition tables routed to `events` must total 30 rows"
    );

    // 3b. TRUNCATE one routed partition (`public.events_p1`) on the shared destination:
    //     sibling partitions (`events_p2` + `events_p3`, 20 rows) must remain intact!
    pg.exec("TRUNCATE public.events_p1;");
    wait_until(
        Duration::from_secs(20),
        "shared-destination TRUNCATE removes only truncated partition rows (20 remaining)",
        || {
            db.query("SELECT count() FROM events FINAL WHERE _peerdb_is_deleted = 0")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).cloned())
                == Some(JsonValue::Int(20))
        },
    );
    // Re-populate `events_p1` so later parity checks see clean data too.
    pg.exec("INSERT INTO public.events_p1 SELECT g, 'p1_restored' FROM generate_series(1, 10) g;");
    wait_until(
        Duration::from_secs(20),
        "re-inserted events_p1 rows restored to shared destination (30 rows)",
        || {
            db.query("SELECT count() FROM events FINAL WHERE _peerdb_is_deleted = 0")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).cloned())
                == Some(JsonValue::Int(30))
        },
    );

    // 3c. A TRUNCATE supersedes the changes its own transaction made to the truncated source
    //     before it, on the shared destination too, while sibling sources keep theirs.
    let events_ids = || -> Vec<i64> {
        db.query("SELECT id FROM events FINAL WHERE _peerdb_is_deleted = 0 ORDER BY id")
            .ok()
            .map(|r| {
                r.rows
                    .iter()
                    .filter_map(|row| row.first().and_then(JsonValue::as_i64))
                    .collect()
            })
            .unwrap_or_default()
    };
    let with = |extra: &[i64], p2: bool| -> Vec<i64> {
        let mut ids: Vec<i64> = extra.to_vec();
        if p2 {
            ids.extend(101..=110);
        }
        ids.extend(201..=210);
        ids.sort_unstable();
        ids
    };
    let mirror_counter = |name: &str| -> u64 {
        http_get_text(metrics_port, "/metrics")
            .and_then(|m| prom_metric_value(&m, name))
            .unwrap_or(0)
    };
    // The fourth field marks the case that must be streamed in progress by PostgreSQL (this
    // server runs with `logical_decoding_work_mem = 64kB` and the mirror requests streaming) and
    // spilled to disk by the mirror (over `--tx-spill-threshold-mb 1`).
    let same_tx_cases: [(&str, &str, Vec<i64>, bool); 7] = [
        (
            "INSERT then TRUNCATE: the inserted row is gone, siblings intact",
            "BEGIN; INSERT INTO public.events_p1 VALUES (11, 'x'); \
             TRUNCATE public.events_p1; COMMIT;",
            with(&[], true),
            false,
        ),
        (
            "INSERT, TRUNCATE, INSERT: only the row inserted after the TRUNCATE survives",
            "BEGIN; INSERT INTO public.events_p1 VALUES (11, 'x'); TRUNCATE public.events_p1; \
             INSERT INTO public.events_p1 VALUES (12, 'y'); COMMIT;",
            with(&[12], true),
            false,
        ),
        (
            "UPDATE of an existing row then TRUNCATE: the row is gone",
            "BEGIN; UPDATE public.events_p1 SET payload = 'u' WHERE id = 12; \
             TRUNCATE public.events_p1; COMMIT;",
            with(&[], true),
            false,
        ),
        (
            "TRUNCATE rolled back to a savepoint supersedes nothing",
            "BEGIN; INSERT INTO public.events_p1 VALUES (11, 'x'); SAVEPOINT s; \
             TRUNCATE public.events_p1; ROLLBACK TO SAVEPOINT s; COMMIT;",
            with(&[11], true),
            false,
        ),
        (
            "streamed in-progress transaction spilled to disk (over the 1 MiB spill threshold) \
             then TRUNCATE",
            // Hex payloads do not compress, so the decoded changes exceed both limits.
            "BEGIN; INSERT INTO public.events_p1 SELECT 1000 + g, \
             (SELECT string_agg(md5(g::text || '_' || k::text), '') FROM generate_series(1, 40) k) \
             FROM generate_series(1, 1000) g; TRUNCATE public.events_p1; \
             INSERT INTO public.events_p1 VALUES (12, 'y'); COMMIT;",
            with(&[12], true),
            true,
        ),
        (
            "one TRUNCATE listing two sources sets a barrier for each",
            "BEGIN; INSERT INTO public.events_p2 VALUES (111, 'w'); \
             TRUNCATE public.events_p1, public.events_p2; \
             INSERT INTO public.events_p2 VALUES (112, 'v'); COMMIT;",
            with(&[112], false),
            false,
        ),
        (
            "TRUNCATE ... CASCADE supersedes the earlier changes to every routed relation it lists",
            "BEGIN; INSERT INTO public.events_c3 VALUES (301, 'p3_1'); \
             TRUNCATE public.events_p3 CASCADE; \
             INSERT INTO public.events_p3 VALUES (212, 'p3_new'); COMMIT;",
            vec![112, 212],
            false,
        ),
    ];
    for (desc, sql, expected, streamed_and_spilled) in same_tx_cases {
        let spills_before = mirror_counter("trajectdb_pg_mirror_tx_spills_total");
        let streamed_before = mirror_counter("trajectdb_pg_mirror_streamed_tx_committed_total");
        pg.exec(sql);
        wait_until(Duration::from_secs(30), desc, || events_ids() == expected);
        if streamed_and_spilled {
            // Both counters rise before the transaction's rows are applied.
            let spills = mirror_counter("trajectdb_pg_mirror_tx_spills_total");
            let streamed = mirror_counter("trajectdb_pg_mirror_streamed_tx_committed_total");
            assert!(
                spills > spills_before,
                "{desc}: the transaction must spill to disk (tx_spills_total {spills_before} -> \
                 {spills})"
            );
            assert!(
                streamed > streamed_before,
                "{desc}: the transaction must arrive streamed in progress \
                 (streamed_tx_committed_total {streamed_before} -> {streamed})"
            );
        }
    }
    // Restore the three sources to their original 30 rows for the later steps.
    pg.exec(
        "BEGIN; DELETE FROM public.events_p2 WHERE id = 112; \
         DELETE FROM public.events_p3 WHERE id = 212; \
         INSERT INTO public.events_p1 SELECT g, 'p1_restored' FROM generate_series(1, 10) g; \
         INSERT INTO public.events_p2 SELECT 100 + g, 'p2_' || g FROM generate_series(1, 10) g; \
         INSERT INTO public.events_p3 SELECT 200 + g, 'p3_' || g FROM generate_series(1, 10) g; \
         COMMIT;",
    );
    wait_until(
        Duration::from_secs(20),
        "shared destination restored to 30 rows after the same-transaction TRUNCATE cases",
        || events_ids().len() == 30,
    );
    // Baseline for step 4: every spill from the cases above was counted before their rows were
    // applied, so a further increase below comes from the step 4 transaction.
    let spills_before_step4 = mirror_counter("trajectdb_pg_mirror_tx_spills_total");

    // 4. Trigger large streamed TX (>1 MiB -> spills to disk) + unchanged-TOAST UPDATE on big_docs!
    pg.exec(
        r#"
        BEGIN;
        INSERT INTO public.big_docs
        SELECT 10000 + g, (SELECT string_agg(md5('sp_' || g::text || '_' || k::text), '') FROM generate_series(1, 400) k), '2026-06-16 00:00:00+00'::timestamptz, 2
        FROM generate_series(1, 100) g;
        UPDATE public.big_docs SET st = 3 WHERE id = 10001;
        COMMIT;
        "#,
    );
    wait_until(
        Duration::from_secs(30),
        "spilled streamed TX applied + heartbeat received",
        || {
            let m = match http_get_text(metrics_port, "/metrics") {
                Some(t) => t,
                None => return false,
            };
            let spills = prom_metric_value(&m, "trajectdb_pg_mirror_tx_spills_total").unwrap_or(0);
            let hbs = prom_metric_value(&m, "trajectdb_pg_mirror_heartbeats_received_total")
                .unwrap_or(0);
            let st3 = db
                .query("SELECT st FROM big_docs FINAL WHERE id = 10001 AND _peerdb_is_deleted = 0")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).cloned())
                == Some(JsonValue::Int(3));
            spills > spills_before_step4 && hbs > 0 && st3
        },
    );
    let m_phase1 = http_get_text(metrics_port, "/metrics").unwrap();
    let spills_after_step4 =
        prom_metric_value(&m_phase1, "trajectdb_pg_mirror_tx_spills_total").unwrap_or(0);
    assert!(
        spills_after_step4 > spills_before_step4,
        "expected the big_docs transaction to spill: tx_spills_total {spills_before_step4} -> \
         {spills_after_step4}"
    );
    assert!(
        prom_metric_value(&m_phase1, "trajectdb_pg_mirror_heartbeats_received_total").unwrap_or(0)
            > 0,
        "expected heartbeats_received_total > 0"
    );

    // 5. Prepare a 2PC transaction, verify two_phase_prepared_total >= 1, kill & restart mirror!
    pg.exec(
        "BEGIN; \
         INSERT INTO public.big_docs VALUES (20001, 'two_phase_row', '2026-06-17 00:00:00+00'::timestamptz, 7); \
         PREPARE TRANSACTION 'gid_tra95_live';",
    );
    wait_until(Duration::from_secs(20), "2PC prepared", || {
        http_get_text(metrics_port, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_two_phase_prepared_total"))
            .unwrap_or(0)
            >= 1
    });
    let _stderr1 = stop_child(&mut mirror1);

    // Truncate `dlq_src` in TrajectDB while mirror is stopped so fresh mirror has neither
    // cache nor sink row for unchanged-TOAST UPDATE -> triggers DLQ!
    db.query("TRUNCATE TABLE dlq_src").unwrap();

    // Restart mirror on a new metrics port, then COMMIT PREPARED + trigger unchanged-TOAST DLQ row.
    let metrics_port2 = free_port();
    let mut mirror2 = spawn_mirror(metrics_port2);
    wait_until(Duration::from_secs(20), "restarted mirror ready", || {
        http_get_text(metrics_port2, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_ready"))
            == Some(1)
    });
    pg.exec("COMMIT PREPARED 'gid_tra95_live';");
    pg.exec("UPDATE public.dlq_src SET note = 'changed_without_toast' WHERE id = 1;");

    wait_until(
        Duration::from_secs(25),
        "2PC committed + DLQ row recorded",
        || {
            let m = match http_get_text(metrics_port2, "/metrics") {
                Some(t) => t,
                None => return false,
            };
            let tp_c = prom_metric_value(&m, "trajectdb_pg_mirror_two_phase_committed_total")
                .unwrap_or(0);
            let dlq = prom_metric_value(&m, "trajectdb_pg_mirror_dlq_rows_total").unwrap_or(0);
            tp_c > 0 && dlq > 0
        },
    );
    let m_phase2 = http_get_text(metrics_port2, "/metrics").unwrap();
    assert!(
        prom_metric_value(&m_phase2, "trajectdb_pg_mirror_two_phase_committed_total").unwrap_or(0)
            > 0,
        "TRA-35/TRA-95: expected two_phase_committed_total > 0\n{m_phase2}"
    );
    assert!(
        prom_metric_value(&m_phase2, "trajectdb_pg_mirror_dlq_rows_total").unwrap_or(0) > 0,
        "TRA-35/TRA-95: expected dlq_rows_total > 0\n{m_phase2}"
    );
    let _stderr2 = stop_child(&mut mirror2);

    // Verify 2PC row landed in TrajectDB and DLQ table has >= 1 row.
    let tp_row = db
        .query("SELECT body, st FROM big_docs FINAL WHERE id = 20001 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(tp_row.rows.len(), 1);
    assert_eq!(tp_row.rows[0][0], JsonValue::String("two_phase_row".into()));
    let dlq_cnt = db.query("SELECT count() FROM pg_cdc_dlq").unwrap();
    assert!(
        matches!(dlq_cnt.rows[0][0], JsonValue::Int(n) if n >= 1),
        "expected >=1 row in pg_cdc_dlq, got {:?}",
        dlq_cnt.rows
    );

    // 6. Run one-shot `--verify-parity-deep` via shipped binary against `--target-url`
    // (covers >2,500 rows -> multi-page HTTP pagination from the!).
    let parity_http = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            "slot_tra95_v2",
            "--publication",
            "pub_tra95",
            "--tables",
            "public.big_docs",
            "--target-url",
            &target_url,
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--verify-parity-deep",
        ])
        .output()
        .expect("run --verify-parity-deep --target-url");
    assert!(
        parity_http.status.success(),
        "TRA-29/TRA-35: --verify-parity-deep on --target-url failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&parity_http.stdout),
        String::from_utf8_lossy(&parity_http.stderr)
    );

    drop(srv);

    // 7. Also verify `--verify-parity-deep` via shipped binary against `--data` (local engine)!
    let local_data = dir.join("local_data");
    let local_ck = dir.join("local.pgcd");
    let local_mport = free_port();
    let mut local_mirror = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            "slot_tra95_local",
            "--publication",
            "pub_tra95",
            "--tables",
            "public.events_p1",
            "--data",
            local_data.to_str().unwrap(),
            "--checkpoint",
            local_ck.to_str().unwrap(),
            "--metrics-bind",
            &format!("127.0.0.1:{local_mport}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn local pg-mirror");
    wait_until(Duration::from_secs(20), "local snapshot complete", || {
        http_get_text(local_mport, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_snapshot_complete"))
            == Some(1)
    });
    let _ = stop_child(&mut local_mirror);

    let parity_local = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            "slot_tra95_local",
            "--publication",
            "pub_tra95",
            "--tables",
            "public.events_p1",
            "--data",
            local_data.to_str().unwrap(),
            "--checkpoint",
            local_ck.to_str().unwrap(),
            "--verify-parity-deep",
        ])
        .output()
        .expect("run --verify-parity-deep --data");
    assert!(
        parity_local.status.success(),
        "TRA-35: --verify-parity-deep on --data failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&parity_local.stdout),
        String::from_utf8_lossy(&parity_local.stderr)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_02_live_pg_shipped_binary_default_spill_pk_updates_and_large_toast() {
    let dir = temp_dir("tra32_defaults");
    let Some(pg) = require_or_spawn_pg(&dir, "test_02_live_pg_shipped_binary_default_spill") else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec(
        r#"
        CREATE TABLE public.bulk_items (
            id BIGINT PRIMARY KEY,
            payload TEXT NOT NULL
        );
        ALTER TABLE public.bulk_items ALTER COLUMN payload SET STORAGE EXTERNAL;
        CREATE PUBLICATION pub_tra32_def FOR TABLE public.bulk_items;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("server_db"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).expect("spawn HTTP server");
    let target_url = format!("http://{}", srv.addr);
    let ck_path = dir.join("tra32_def.pgcd");
    let mport = free_port();
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // Launch shipped `trajectdb pg-mirror` with DEFAULT spill settings (no --tx-spill-threshold-mb override!).
    let mut mirror = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            "slot_tra32_def",
            "--publication",
            "pub_tra32_def",
            "--target-url",
            &target_url,
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--metrics-bind",
            &format!("127.0.0.1:{mport}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn default-flags pg-mirror");

    wait_until(Duration::from_secs(20), "default mirror ready", || {
        http_get_text(mport, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_ready"))
            == Some(1)
    });

    // Single transaction with 2,500 inserts + 500 PK-changing UPDATEs + 64 x 64 KiB TOAST rows (~4 MiB)
    pg.exec(
        r#"
        BEGIN;
        INSERT INTO public.bulk_items SELECT g, 'row_' || g FROM generate_series(1, 2500) g;
        UPDATE public.bulk_items SET id = id + 100000 WHERE id <= 500;
        INSERT INTO public.bulk_items
        SELECT 200000 + g, repeat(md5(g::text), 2048) FROM generate_series(1, 64) g;
        COMMIT;
        "#,
    );
    // Read after COMMIT returned, so this WAL position is at or past the bulk TX's commit record.
    let bulk_commit_lsn = pg.exec("SELECT pg_current_wal_insert_lsn();");

    wait_until(Duration::from_secs(30), "bulk tx mirrored", || {
        live_row_count(&db, "bulk_items") == Some(JsonValue::Int(2564))
    });

    // the slot must advance past the bulk TX, not only the rows. A later one-row marker TX
    // makes the mirror apply and acknowledge a commit whose WAL lies after `bulk_commit_lsn`.
    pg.exec("INSERT INTO public.bulk_items VALUES (900001, 'post_bulk_marker');");
    wait_until(
        Duration::from_secs(30),
        "marker mirrored and slot confirmed_flush_lsn past the bulk commit",
        || {
            live_row_count(&db, "bulk_items") == Some(JsonValue::Int(2565))
                && slot_confirmed_flush_passed(&pg, "slot_tra32_def", &bulk_commit_lsn)
        },
    );

    let metrics = http_get_text(mport, "/metrics").unwrap();
    assert_eq!(
        prom_metric_value(&metrics, "trajectdb_pg_mirror_reconnects_total").unwrap_or(99),
        0,
        "TRA-32: default spill settings must mirror large TX with zero reconnects\n{metrics}"
    );
    let _ = stop_child(&mut mirror);

    // Confirm exact cryptographic deep parity!
    let parity = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            "slot_tra32_def",
            "--publication",
            "pub_tra32_def",
            "--target-url",
            &target_url,
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--verify-parity-deep",
        ])
        .output()
        .expect("run --verify-parity-deep");
    assert!(
        parity.status.success(),
        "TRA-32: deep parity failed after bulk insert + PK updates + TOAST:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&parity.stdout),
        String::from_utf8_lossy(&parity.stderr)
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

/// the same mixed transaction as test_02 (3,564 buffered ops: 2,500 inserts, 500
/// PK-changing UPDATEs at 2 ops each, 64 TOAST rows), but with `--max-tx-buffer-ops 1000` so the
/// transaction is over the ops cap while every other flag stays at the shipped default (spill on at
/// 32 MiB). The cap is lowered rather than the load raised so the test stays CI-sized; the
/// default-cap run (1M rows, 300k ops, ~100 MiB TOAST) is the VM acceptance run.
///
/// Before the fix the CLI had no spill, so the over-cap transaction returned `PayloadTooLarge`,
/// reconnected and replayed forever: no rows, frozen slot. Now it must spill to disk, apply every
/// row, advance the slot past the commit, leave no spill file and not reconnect.
#[test]
fn test_03_live_pg_shipped_binary_over_ops_cap_spills_and_advances_slot() {
    let dir = temp_dir("tra32_over_cap");
    let Some(pg) = require_or_spawn_pg(&dir, "test_03_live_pg_shipped_binary_over_ops_cap") else {
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec(
        r#"
        CREATE TABLE public.cap_items (
            id BIGINT PRIMARY KEY,
            payload TEXT NOT NULL
        );
        ALTER TABLE public.cap_items ALTER COLUMN payload SET STORAGE EXTERNAL;
        CREATE PUBLICATION pub_tra32_cap FOR TABLE public.cap_items;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("server_db"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).expect("spawn HTTP server");
    let target_url = format!("http://{}", srv.addr);
    let ck_path = dir.join("tra32_cap.pgcd");
    let mport = free_port();
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let slot = "slot_tra32_cap";

    let mut mirror = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            slot,
            "--publication",
            "pub_tra32_cap",
            "--target-url",
            &target_url,
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--max-tx-buffer-ops",
            "1000",
            "--metrics-bind",
            &format!("127.0.0.1:{mport}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn over-cap pg-mirror");

    wait_until(Duration::from_secs(20), "over-cap mirror ready", || {
        http_get_text(mport, "/metrics")
            .and_then(|m| prom_metric_value(&m, "trajectdb_pg_mirror_ready"))
            == Some(1)
    });
    let m_before = http_get_text(mport, "/metrics").unwrap();
    assert_eq!(
        prom_metric_value(&m_before, "trajectdb_pg_mirror_tx_spills_total").unwrap_or(99),
        0,
        "no transaction may have spilled before the over-cap TX\n{m_before}"
    );

    pg.exec(
        r#"
        BEGIN;
        INSERT INTO public.cap_items SELECT g, 'row_' || g FROM generate_series(1, 2500) g;
        UPDATE public.cap_items SET id = id + 100000 WHERE id <= 500;
        INSERT INTO public.cap_items
        SELECT 200000 + g, repeat(md5(g::text), 2048) FROM generate_series(1, 64) g;
        COMMIT;
        "#,
    );
    // Read after COMMIT returned, so this WAL position is at or past the over-cap TX's commit record.
    let bulk_commit_lsn = pg.exec("SELECT pg_current_wal_insert_lsn();");

    wait_until(Duration::from_secs(60), "over-cap tx mirrored", || {
        live_row_count(&db, "cap_items") == Some(JsonValue::Int(2564))
    });
    let moved = db
        .query(
            "SELECT count() FROM cap_items FINAL WHERE _peerdb_is_deleted = 0 \
             AND id > 100000 AND id <= 100500",
        )
        .unwrap();
    assert_eq!(
        moved.rows[0][0],
        JsonValue::Int(500),
        "TRA-32: all 500 PK-changed rows must be live under their new ids"
    );
    let old_ids = db
        .query("SELECT count() FROM cap_items FINAL WHERE _peerdb_is_deleted = 0 AND id <= 500")
        .unwrap();
    assert_eq!(
        old_ids.rows[0][0],
        JsonValue::Int(0),
        "TRA-32: the 500 pre-UPDATE ids must be tombstoned"
    );

    pg.exec("INSERT INTO public.cap_items VALUES (900001, 'post_cap_marker');");
    wait_until(
        Duration::from_secs(30),
        "marker mirrored and slot confirmed_flush_lsn past the over-cap commit",
        || {
            live_row_count(&db, "cap_items") == Some(JsonValue::Int(2565))
                && slot_confirmed_flush_passed(&pg, slot, &bulk_commit_lsn)
        },
    );

    let metrics = http_get_text(mport, "/metrics").unwrap();
    assert!(
        prom_metric_value(&metrics, "trajectdb_pg_mirror_tx_spills_total").unwrap_or(0) > 0,
        "TRA-32: the over-cap TX must spill under the default CLI spill setting\n{metrics}"
    );
    assert_eq!(
        prom_metric_value(&metrics, "trajectdb_pg_mirror_reconnects_total").unwrap_or(99),
        0,
        "TRA-32: the over-cap TX must apply without a reconnect/replay loop\n{metrics}"
    );
    let _ = stop_child(&mut mirror);

    let leaked: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".spill."))
        .collect();
    assert!(
        leaked.is_empty(),
        "TRA-32: spill files must be removed after the commit is applied: {leaked:?}"
    );

    let parity = Command::new(bin)
        .env("TRAJECTDB_PG_PASSWORD", &pg.password)
        .args([
            "pg-mirror",
            "--pg-host",
            "127.0.0.1",
            "--pg-port",
            &pg.port.to_string(),
            "--pg-db",
            "postgres",
            "--pg-user",
            &pg.user,
            "--pg-tls-mode",
            "disable",
            "--allow-private-endpoints",
            "--slot",
            slot,
            "--publication",
            "pub_tra32_cap",
            "--target-url",
            &target_url,
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--verify-parity-deep",
        ])
        .output()
        .expect("run --verify-parity-deep");
    assert!(
        parity.status.success(),
        "TRA-32: deep parity failed after the over-cap TX:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&parity.stdout),
        String::from_utf8_lossy(&parity.stderr)
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}
