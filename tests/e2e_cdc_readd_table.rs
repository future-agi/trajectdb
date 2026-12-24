//! Live-PostgreSQL integration tests:
//! table removed from publication or `--tables` and later re-added must reconcile cleanly
//! (no stale deleted rows, no missed gap inserts/updates, and no TOAST hydration stall).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::streaming::pg_cdc::PgMirrorCheckpoint;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra248_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    l.local_addr().unwrap().port()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for prefix in [
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/lib/postgresql/14/bin",
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/opt/homebrew/opt/postgresql@15/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ] {
        let cand = Path::new(prefix).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_trajectdb_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_trajectdb") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors() {
        let cand = ancestor.join("trajectdb");
        if cand.is_file() {
            return cand;
        }
    }
    panic!("trajectdb binary not found (run `cargo build --bin trajectdb` first)");
}

struct LivePg {
    pgdata: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql: PathBuf,
    pg_ctl: PathBuf,
}

impl LivePg {
    fn spawn(root: &Path) -> Self {
        let initdb = find_pg_bin("initdb")
            .expect("PostgreSQL initdb binary required for live TRA-248 tests");
        let pg_ctl = find_pg_bin("pg_ctl")
            .expect("PostgreSQL pg_ctl binary required for live TRA-248 tests");
        let psql =
            find_pg_bin("psql").expect("PostgreSQL psql binary required for live TRA-248 tests");

        let pgdata = root.join("pgdata");
        let sock_dir = root.join("pgsock");
        let _ = fs::create_dir_all(&sock_dir);
        let user = "tdb_cdc_readd".to_string();
        let password = "tdb_cdc_readd_pw".to_string();
        let pwfile = root.join("pgpw.txt");
        fs::write(&pwfile, format!("{password}\n")).unwrap();

        let init_out = Command::new(&initdb)
            .arg("-D")
            .arg(&pgdata)
            .arg("-U")
            .arg(&user)
            .arg("--pwfile")
            .arg(&pwfile)
            .arg("-A")
            .arg("scram-sha-256")
            .arg("--encoding=UTF8")
            .arg("--no-locale")
            .output()
            .expect("run initdb");
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let port = free_port();
        let mut conf = fs::OpenOptions::new()
            .append(true)
            .open(pgdata.join("postgresql.conf"))
            .unwrap();
        writeln!(
            conf,
            "listen_addresses = '127.0.0.1'\n\
             port = {port}\n\
             unix_socket_directories = '{}'\n\
             wal_level = logical\n\
             max_wal_senders = 10\n\
             max_replication_slots = 10\n\
             fsync = off\n\
             synchronous_commit = off\n",
            sock_dir.display()
        )
        .unwrap();

        let log_file = root.join("pg.log");
        let start_out = Command::new(&pg_ctl)
            .arg("-D")
            .arg(&pgdata)
            .arg("-l")
            .arg(&log_file)
            .arg("-w")
            .arg("start")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("pg_ctl start");
        assert!(
            start_out.status.success(),
            "pg_ctl start failed: {} / {}",
            String::from_utf8_lossy(&start_out.stderr),
            fs::read_to_string(&log_file).unwrap_or_default()
        );

        Self {
            pgdata,
            port,
            user,
            password,
            psql,
            pg_ctl,
        }
    }

    fn dsn(&self) -> String {
        format!(
            "postgres://{}:{}@127.0.0.1:{}/postgres?sslmode=disable",
            self.user, self.password, self.port
        )
    }

    fn exec_sql(&self, sql: &str) {
        let out = Command::new(&self.psql)
            .env("PGPASSWORD", &self.password)
            .arg("-h")
            .arg("127.0.0.1")
            .arg("-p")
            .arg(self.port.to_string())
            .arg("-U")
            .arg(&self.user)
            .arg("-d")
            .arg("postgres")
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-c")
            .arg(sql)
            .output()
            .expect("run psql");
        assert!(
            out.status.success(),
            "psql failed for SQL `{sql}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for LivePg {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .arg("-D")
            .arg(&self.pgdata)
            .arg("-m")
            .arg("immediate")
            .arg("stop")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn http_get(addr: &str, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(addr).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).ok()?;
    let (head, body) = buf.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((status, body.to_string()))
}

fn read_child_pipes(child: &mut Child) -> (String, String) {
    let mut out = String::new();
    if let Some(mut s) = child.stdout.take() {
        let _ = s.read_to_string(&mut out);
    }
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    (out, err)
}

fn wait_readyz(maddr: &str, child: &mut Child, tag: &str) {
    let dl = Instant::now() + Duration::from_secs(30);
    while Instant::now() < dl {
        if let Some(st) = child.try_wait().expect("try_wait") {
            let (stdout, stderr) = read_child_pipes(child);
            panic!("pg-mirror exited early during {tag} with {st}: stdout={stdout} stderr={stderr}");
        }
        if let Some((200, _)) = http_get(maddr, "/readyz") {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("timed out waiting for /readyz during {tag}");
}

fn wait_metric_ge(maddr: &str, metric: &str, min_val: u64) {
    let dl = Instant::now() + Duration::from_secs(30);
    let mut last_body = String::new();
    while Instant::now() < dl {
        if let Some((200, body)) = http_get(maddr, "/metrics") {
            for line in body.lines() {
                if line.starts_with(metric)
                    && let Some(val) = line.split_whitespace().last().and_then(|v| v.parse::<u64>().ok())
                    && val >= min_val
                {
                    return;
                }
            }
            last_body = body;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let status_body = http_get(maddr, "/status").map(|(_, b)| b).unwrap_or_default();
    panic!("timed out waiting for {metric} >= {min_val}; status={status_body}; metrics={last_body}");
}

fn assert_status_clean(maddr: &str, label: &str) {
    let (code, body) = http_get(maddr, "/status").expect("GET /status");
    assert_eq!(code, 200, "{label}: /status code={code}");
    assert!(
        body.contains("\"errors_total\":0") && body.contains("\"has_error\":false"),
        "{label}: expected clean /status, got: {body}"
    );
}

fn stop_graceful(child: &mut Child) -> (String, String) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < dl {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(40));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    read_child_pipes(child)
}

fn verify_reconciled_t(data_dir: &Path, expected_total: i64, check_id1200_n: i64, label: &str) {
    let db = TrajectDb::open(DbConfig::new(data_dir)).unwrap();
    let cnt = db
        .query("SELECT count() FROM t FINAL WHERE _peerdb_is_deleted = 0")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, expected_total, "{label}: expected {expected_total} rows in t, got {cnt}");

    let deleted_live = db
        .query("SELECT count() FROM t FINAL WHERE _peerdb_is_deleted = 0 AND id <= 100")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        deleted_live, 0,
        "{label}: rows id<=100 deleted during removal window MUST NOT stay live"
    );

    let updated_901_1000 = db
        .query("SELECT count() FROM t FINAL WHERE _peerdb_is_deleted = 0 AND id > 900 AND id <= 1000 AND n = 5")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        updated_901_1000, 100,
        "{label}: all 100 rows id 901..1000 must reflect n=5 from removal window"
    );

    let inserted_1001_1500 = db
        .query("SELECT count() FROM t FINAL WHERE _peerdb_is_deleted = 0 AND id >= 1001 AND id <= 1500")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        inserted_1001_1500, 500,
        "{label}: all 500 rows id 1001..1500 inserted during removal window must be present"
    );

    let row1200 = db
        .query("SELECT n, length(v) FROM t FINAL WHERE id = 1200 AND _peerdb_is_deleted = 0")
        .unwrap();
    assert_eq!(
        row1200.rows,
        vec![vec![JsonValue::Int(check_id1200_n), JsonValue::Int(5000)]],
        "{label}: row id=1200 must have n={check_id1200_n} and intact 5000-byte TOAST v"
    );
}

fn seed_tables(pg: &LivePg) {
    pg.exec_sql("DROP PUBLICATION IF EXISTS p_readd;");
    pg.exec_sql("DROP TABLE IF EXISTS public.t, public.o, public.brand_new;");
    pg.exec_sql(
        "CREATE TABLE public.t (id int primary key, n int, v text); \
         ALTER TABLE public.t ALTER COLUMN v SET STORAGE EXTERNAL; \
         INSERT INTO public.t SELECT g, 0, repeat('x', 5000) FROM generate_series(1, 1000) g; \
         CREATE TABLE public.o (id int primary key, tag text); \
         INSERT INTO public.o VALUES (1, 'init'); \
         CREATE PUBLICATION p_readd FOR TABLE public.t, public.o;",
    );
}

#[test]
fn test_live_postgres_readd_all_paths_and_controls() {
    let dir = temp_dir("all_paths");
    let pg = LivePg::spawn(&dir);
    let bin = find_trajectdb_bin();
    let dsn = pg.dsn();

    // =========================================================================
    // Check 1 + Check 4 + Check 5: Publication DROP/DML/ADD inside ONE streaming session
    // =========================================================================
    {
        seed_tables(&pg);
        let data_dir = dir.join("case1_data");
        let ck_path = dir.join("case1.pgcd");
        let maddr = format!("127.0.0.1:{}", free_port());

        let mut child = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_1",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--status-interval-secs",
                "1",
                "--flush-interval-ms",
                "50",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pg-mirror case1");
        wait_readyz(&maddr, &mut child, "case1_boot");

        // While mirror is running: DROP t from publication, mutate t during gap, then ADD t back!
        pg.exec_sql("ALTER PUBLICATION p_readd DROP TABLE public.t;");
        pg.exec_sql("DELETE FROM public.t WHERE id <= 100;");
        pg.exec_sql("UPDATE public.t SET n = 5 WHERE id > 900;");
        pg.exec_sql("INSERT INTO public.t SELECT g, 0, repeat('y', 5000) FROM generate_series(1001, 1500) g;");
        // Control: table `o` keeps streaming untouched!
        pg.exec_sql("INSERT INTO public.o VALUES (2, 'during_gap');");
        // Re-add `t` + insert row 2000; wait for the re-copy backfill (1401 rows) to finish,
        // THEN run an unchanged-TOAST UPDATE on gap-inserted row 1200 so it streams over WAL!
        pg.exec_sql("ALTER PUBLICATION p_readd ADD TABLE public.t;");
        pg.exec_sql("INSERT INTO public.t VALUES (2000, 0, 'z');");
        wait_metric_ge(&maddr, "trajectdb_pg_mirror_snapshot_rows_total", 1001 + 1401);
        pg.exec_sql("UPDATE public.t SET n = 1 WHERE id = 1200;");

        // Positive control 5b: brand-new table added dynamically while streaming!
        pg.exec_sql("CREATE TABLE public.brand_new (id int primary key, v text);");
        pg.exec_sql("INSERT INTO public.brand_new SELECT g, 'bn_' || g FROM generate_series(1, 25) g;");
        pg.exec_sql("ALTER PUBLICATION p_readd ADD TABLE public.brand_new;");
        pg.exec_sql("INSERT INTO public.brand_new VALUES (26, 'bn_live');");

        // Wait until the live TOAST UPDATE on id=1200 and brand_new backfill (26 rows) complete!
        wait_metric_ge(&maddr, "trajectdb_pg_mirror_rows_updated_total", 1);
        wait_metric_ge(
            &maddr,
            "trajectdb_pg_mirror_snapshot_rows_total",
            1001 + 1401 + 25,
        );
        thread::sleep(Duration::from_millis(500));
        assert_status_clean(&maddr, "case1_after_readd_and_toast");
        let _ = stop_graceful(&mut child);

        // --verify-parity MUST exit 0 across t (1401), o (2), brand_new (26)!
        let vp = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_1",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("verify-parity case1");
        assert!(
            vp.status.success(),
            "case1 --verify-parity failed: stdout={} stderr={}",
            String::from_utf8_lossy(&vp.stdout),
            String::from_utf8_lossy(&vp.stderr)
        );
        verify_reconciled_t(&data_dir, 1401, 1, "case1_live_pub_readd");
        {
            let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
            let o_cnt = db
                .query("SELECT count() FROM o FINAL WHERE _peerdb_is_deleted = 0")
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap();
            assert_eq!(o_cnt, 2, "control table o must remain matched");
            let bn_cnt = db
                .query("SELECT count() FROM brand_new FINAL WHERE _peerdb_is_deleted = 0")
                .unwrap()
                .rows[0][0]
                .as_i64()
                .unwrap();
            assert_eq!(bn_cnt, 26, "brand-new dynamically added table must backfill cleanly");
        }

        // Positive control 5c: plain restart with unchanged table set MUST NOT re-copy!
        let ck_before = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .unwrap();
        let t_snap_rows_before = ck_before.tables["public.t"].snapshot_rows;
        let maddr_ctrl = format!("127.0.0.1:{}", free_port());
        let mut child_ctrl = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_1",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr_ctrl,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn plain restart control");
        wait_readyz(&maddr_ctrl, &mut child_ctrl, "case1_plain_restart");
        let (_, mbody) = http_get(&maddr_ctrl, "/metrics").unwrap();
        let snap_rows_metric = mbody
            .lines()
            .find(|l| l.starts_with("trajectdb_pg_mirror_snapshot_rows_total"))
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(999);
        assert_eq!(
            snap_rows_metric, 0,
            "plain restart with unchanged table set must NOT re-copy any table"
        );
        let _ = stop_graceful(&mut child_ctrl);
        let ck_after = PgMirrorCheckpoint::load(&ck_path, None, None)
            .unwrap()
            .unwrap();
        assert_eq!(ck_after.tables["public.t"].snapshot_rows, t_snap_rows_before);
    }

    // =========================================================================
    // Check 2: `--tables` narrowed, DML during gap, then `--tables` widened (and unset)
    // =========================================================================
    {
        seed_tables(&pg);
        let data_dir = dir.join("case2_data");
        let ck_path = dir.join("case2.pgcd");

        // 2a. Start with --tables public.o,public.t
        let maddr1 = format!("127.0.0.1:{}", free_port());
        let mut c1 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_2",
                "--publication",
                "p_readd",
                "--tables",
                "public.o,public.t",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr1,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn case2a");
        wait_readyz(&maddr1, &mut c1, "case2a");
        let _ = stop_graceful(&mut c1);

        // 2b. Narrow to --tables public.o, run gap DML on t + marker on o, let flush, stop.
        let maddr2 = format!("127.0.0.1:{}", free_port());
        let mut c2 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_2",
                "--publication",
                "p_readd",
                "--tables",
                "public.o",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--flush-interval-ms",
                "50",
                "--metrics-bind",
                &maddr2,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn case2b");
        wait_readyz(&maddr2, &mut c2, "case2b");
        pg.exec_sql("DELETE FROM public.t WHERE id <= 100;");
        pg.exec_sql("UPDATE public.t SET n = 5 WHERE id > 900;");
        pg.exec_sql("INSERT INTO public.t SELECT g, 0, repeat('y', 5000) FROM generate_series(1001, 1500) g;");
        pg.exec_sql("INSERT INTO public.o VALUES (2, 'narrowed');");
        wait_metric_ge(&maddr2, "trajectdb_pg_mirror_rows_inserted_total", 1);
        thread::sleep(Duration::from_millis(200));
        let _ = stop_graceful(&mut c2);

        // 2c. Widen back to --tables public.o,public.t -> MUST truncate & re-copy t cleanly!
        let maddr3 = format!("127.0.0.1:{}", free_port());
        let mut c3 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_2",
                "--publication",
                "p_readd",
                "--tables",
                "public.o,public.t",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--flush-interval-ms",
                "50",
                "--metrics-bind",
                &maddr3,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn case2c");
        wait_readyz(&maddr3, &mut c3, "case2c");
        pg.exec_sql("INSERT INTO public.t VALUES (2000, 0, 'z');");
        pg.exec_sql("UPDATE public.t SET n = 1 WHERE id = 1200;");
        wait_metric_ge(&maddr3, "trajectdb_pg_mirror_rows_updated_total", 1);
        thread::sleep(Duration::from_millis(250));
        assert_status_clean(&maddr3, "case2c_widened_toast");
        let _ = stop_graceful(&mut c3);

        let vp2 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_2",
                "--publication",
                "p_readd",
                "--tables",
                "public.o,public.t",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("verify-parity case2");
        assert!(
            vp2.status.success(),
            "case2 --verify-parity failed: stdout={} stderr={}",
            String::from_utf8_lossy(&vp2.stdout),
            String::from_utf8_lossy(&vp2.stderr)
        );
        verify_reconciled_t(&data_dir, 1401, 1, "case2_tables_narrow_widen");
    }

    // =========================================================================
    // Check 3: Publication DROP, stop, DML, start, ADD (across a restart)
    // =========================================================================
    {
        seed_tables(&pg);
        let data_dir = dir.join("case3_data");
        let ck_path = dir.join("case3.pgcd");

        let maddr1 = format!("127.0.0.1:{}", free_port());
        let mut c1 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_3",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr1,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn case3a");
        wait_readyz(&maddr1, &mut c1, "case3a");
        pg.exec_sql("ALTER PUBLICATION p_readd DROP TABLE public.t;");
        let _ = stop_graceful(&mut c1);

        // DML while stopped and t is out of publication
        pg.exec_sql("DELETE FROM public.t WHERE id <= 100;");
        pg.exec_sql("UPDATE public.t SET n = 5 WHERE id > 900;");
        pg.exec_sql("INSERT INTO public.t SELECT g, 0, repeat('y', 5000) FROM generate_series(1001, 1500) g;");

        // Restart while t is STILL dropped, then ADD t back while running!
        let maddr2 = format!("127.0.0.1:{}", free_port());
        let mut c2 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_3",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--flush-interval-ms",
                "50",
                "--metrics-bind",
                &maddr2,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn case3b");
        wait_readyz(&maddr2, &mut c2, "case3b");

        pg.exec_sql("ALTER PUBLICATION p_readd ADD TABLE public.t;");
        pg.exec_sql("INSERT INTO public.t VALUES (2000, 0, 'z');");
        wait_metric_ge(&maddr2, "trajectdb_pg_mirror_snapshot_rows_total", 1401);
        pg.exec_sql("UPDATE public.t SET n = 1 WHERE id = 1200;");
        wait_metric_ge(&maddr2, "trajectdb_pg_mirror_rows_updated_total", 1);
        thread::sleep(Duration::from_millis(250));
        assert_status_clean(&maddr2, "case3b_restart_pub_readd");
        let _ = stop_graceful(&mut c2);

        let vp3 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_3",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("verify-parity case3");
        assert!(
            vp3.status.success(),
            "case3 --verify-parity failed: stdout={} stderr={}",
            String::from_utf8_lossy(&vp3.stdout),
            String::from_utf8_lossy(&vp3.stderr)
        );
        verify_reconciled_t(&data_dir, 1401, 1, "case3_pub_drop_restart_add");
    }

    // =========================================================================
    // Check 6: Relation-path re-add with a 60s flush window and buffered pre-DROP DML
    // =========================================================================
    {
        seed_tables(&pg);
        let data_dir = dir.join("case6_large_flush_data");
        let ck_path = dir.join("case6.pgcd");
        let maddr = format!("127.0.0.1:{}", free_port());

        let mut child = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_6",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--status-interval-secs",
                "1",
                "--flush-interval-ms",
                "60000",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pg-mirror case6");
        wait_readyz(&maddr, &mut child, "case6_boot");

        // Pre-DROP DML sits inside pending_batches under the 60s flush window, then DROP, gap
        // mutations (update id=950 -> n=5 and delete id=3000), ADD, and post-ADD insert arrive!
        pg.exec_sql("UPDATE public.t SET n = 3 WHERE id = 950;");
        pg.exec_sql("INSERT INTO public.t VALUES (3000, 1, 'pre_drop');");
        thread::sleep(Duration::from_millis(200));
        pg.exec_sql("ALTER PUBLICATION p_readd DROP TABLE public.t;");
        pg.exec_sql("UPDATE public.t SET n = 5 WHERE id > 900;");
        pg.exec_sql("DELETE FROM public.t WHERE id = 3000;");
        pg.exec_sql("ALTER PUBLICATION p_readd ADD TABLE public.t;");
        pg.exec_sql("INSERT INTO public.t VALUES (2000, 0, 'post_add');");

        // Wait for Relation-triggered re-copy backfill (1001 rows) + graceful flush on stop.
        wait_metric_ge(&maddr, "trajectdb_pg_mirror_snapshot_rows_total", 1001 + 1001);
        thread::sleep(Duration::from_millis(400));
        assert_status_clean(&maddr, "case6_large_flush_window");
        let _ = stop_graceful(&mut child);

        let vp6 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_readd_6",
                "--publication",
                "p_readd",
                "--checkpoint",
                ck_path.to_str().unwrap(),
                "--data",
                data_dir.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ])
            .output()
            .expect("verify-parity case6");
        assert!(
            vp6.status.success(),
            "case6 --verify-parity failed: stdout={} stderr={}",
            String::from_utf8_lossy(&vp6.stdout),
            String::from_utf8_lossy(&vp6.stderr)
        );
        let db6 = TrajectDb::open(DbConfig::new(&data_dir)).expect("open case6 db");
        let n950 = db6
            .query("SELECT n FROM t FINAL WHERE id = 950 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(
            n950.rows.first().and_then(|r| r.first()).and_then(|v| v.as_i64()),
            Some(5),
            "case6: pre-DROP buffered UPDATE must not revert gap UPDATE (expected id=950 n=5)"
        );
        let live3000 = db6
            .query("SELECT count() FROM t FINAL WHERE id = 3000 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(
            live3000.rows[0][0].as_i64(),
            Some(0),
            "case6: pre-DROP buffered INSERT must not resurrect gap-deleted id=3000"
        );
        let live2000 = db6
            .query("SELECT count() FROM t FINAL WHERE id = 2000 AND _peerdb_is_deleted = 0")
            .unwrap();
        assert_eq!(
            live2000.rows[0][0].as_i64(),
            Some(1),
            "case6: post-ADD INSERT id=2000 must be live"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Pre-DROP changes that are committed and decoded but still buffered (not yet flushed) when the
/// post-ADD Relation message triggers the truncate-and-recopy must be applied BEFORE the re-copy,
/// never on top of it: otherwise a row deleted during the gap comes back live and a row updated
/// during the gap is reverted. A long flush interval plus a large unpublished transaction committed
/// first (which keeps the walsender busy decoding, so no keepalive flush lands in between) puts the
/// pre-DROP update, the DROP, the gap DML, the ADD and the post-ADD insert into one decoded burst.
#[test]
fn test_live_postgres_buffered_pre_drop_change_not_applied_after_recopy() {
    let dir = temp_dir("buffered_pre_drop");
    let pg = LivePg::spawn(&dir);
    let bin = find_trajectdb_bin();
    let dsn = pg.dsn();

    pg.exec_sql("DROP PUBLICATION IF EXISTS p_readd_buf;");
    pg.exec_sql("DROP TABLE IF EXISTS public.tb, public.filler_unpublished;");
    pg.exec_sql(
        "CREATE TABLE public.tb (id int primary key, n int); \
         INSERT INTO public.tb SELECT g, 0 FROM generate_series(1, 50) g; \
         CREATE TABLE public.filler_unpublished (id bigint primary key, pad text); \
         CREATE PUBLICATION p_readd_buf FOR TABLE public.tb;",
    );

    let data_dir = dir.join("buf_data");
    let ck_path = dir.join("buf.pgcd");
    let maddr = format!("127.0.0.1:{}", free_port());
    let mut child = Command::new(&bin)
        .args([
            "pg-mirror",
            "--pg-dsn",
            &dsn,
            "--slot",
            "s_readd_buf",
            "--publication",
            "p_readd_buf",
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--data",
            data_dir.to_str().unwrap(),
            "--allow-private-endpoints",
            "--status-interval-secs",
            "1",
            "--flush-interval-ms",
            "600000",
            "--flush-max-rows",
            "1000000",
            "--metrics-bind",
            &maddr,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn pg-mirror buffered_pre_drop");
    wait_readyz(&maddr, &mut child, "buffered_pre_drop_boot");

    // Prime: the Relation message for `tb` is sent and applied in this session, so the pre-DROP
    // update below is decoded under it and buffered.
    pg.exec_sql("UPDATE public.tb SET n = 1 WHERE id = 50;");
    wait_metric_ge(&maddr, "trajectdb_pg_mirror_rows_updated_total", 1);

    pg.exec_sql(
        "BEGIN; INSERT INTO public.filler_unpublished \
           SELECT g, repeat('f', 64) FROM generate_series(1, 300000) g; COMMIT; \
         BEGIN; UPDATE public.tb SET n = 7 WHERE id IN (1, 2); COMMIT; \
         BEGIN; ALTER PUBLICATION p_readd_buf DROP TABLE public.tb; COMMIT; \
         BEGIN; DELETE FROM public.tb WHERE id = 1; UPDATE public.tb SET n = 9 WHERE id = 2; COMMIT; \
         BEGIN; ALTER PUBLICATION p_readd_buf ADD TABLE public.tb; COMMIT; \
         BEGIN; INSERT INTO public.tb VALUES (100, 0); COMMIT;",
    );
    // Initial snapshot (50 rows) + the re-copy (49 surviving rows + id 100).
    wait_metric_ge(&maddr, "trajectdb_pg_mirror_snapshot_rows_total", 100);
    pg.exec_sql("INSERT INTO public.tb VALUES (101, 0);");
    wait_metric_ge(&maddr, "trajectdb_pg_mirror_rows_inserted_total", 1);
    thread::sleep(Duration::from_millis(300));
    assert_status_clean(&maddr, "buffered_pre_drop_after_readd");
    let _ = stop_graceful(&mut child);

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let live = |sql: &str| -> i64 {
        db.query(sql).unwrap().rows[0][0].as_i64().unwrap()
    };
    assert_eq!(
        live("SELECT count() FROM tb FINAL WHERE _peerdb_is_deleted = 0 AND id = 1"),
        0,
        "row deleted during the publication gap must not come back from a buffered pre-DROP update"
    );
    assert_eq!(
        live("SELECT count() FROM tb FINAL WHERE _peerdb_is_deleted = 0 AND id = 2 AND n = 9"),
        1,
        "row updated during the publication gap must keep n=9, not the buffered pre-DROP n=7"
    );
    assert_eq!(
        live("SELECT count() FROM tb FINAL WHERE _peerdb_is_deleted = 0 AND n = 7"),
        0,
        "no buffered pre-DROP value may survive the re-copy"
    );
    assert_eq!(
        live("SELECT count() FROM tb FINAL WHERE _peerdb_is_deleted = 0"),
        51,
        "tb must match PostgreSQL: ids 2..=50, 100 and 101"
    );
    let _ = fs::remove_dir_all(&dir);
}
