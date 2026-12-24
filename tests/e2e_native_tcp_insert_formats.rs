//! ClickHouse Native TCP `INSERT INTO <table> [(cols)] FORMAT <name>` against the shipped
//! `trajectdb serve` with a real Native TCP client (`clickhouse-driver`).
//!
//! The client sends the rows as Native data blocks whatever the format name is, so the server
//! must answer every `FORMAT <name>` INSERT with the header block, as it does for `VALUES`.
//!
//! 1. `FORMAT JSONEachRow` writes exactly its rows.
//! 2. `FORMAT CSV`, `FORMAT TSV`, `FORMAT TabSeparated` and `(id, name) FORMAT CSV` each write
//!    exactly their rows.
//! 3. The NDJSON example in docs/interfaces/clickhouse-native-tcp.md loads every line. When
//!    `clickhouse-client` is on PATH, the documented command runs as written
//!    (`CLICKHOUSE_PASSWORD=<ingestor key> clickhouse-client ... --user ingestor ... < file`) and
//!    must exit 0; a ProfileEvents block the client rejects fails it with code 102 after the rows
//!    are stored. Without `clickhouse-client` the driver sends the same query with the file's rows,
//!    unless `TRAJECTDB_REQUIRE_CLICKHOUSE_CLIENT=1` is set, in which case the test fails.
//! 4. A read-only role gets ACCESS_DENIED (497), not a syntax error (62), and writes nothing.
//! 5. Controls: streaming `VALUES` and `FORMAT Native` still stream, and inline `VALUES (...)` and
//!    `INSERT ... SELECT` still go through SQL.
//! 6. New behaviour: inline data after `FORMAT <name>` is rejected with BAD_ARGUMENTS (36) and a
//!    clear message instead of Code 62.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::model::ids::SpanId;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra172_{label}_{}",
        SpanId::new_random().to_hex()
    ));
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

#[test]
fn test_native_tcp_insert_any_format_name_real_client() {
    let data_dir = temp_dir("data");
    let work_dir = temp_dir("work");
    let http_port = free_port();
    let tcp_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let admin_key = format!("tra172admin{}", SpanId::new_random().to_hex());
    let ingestor_key = format!("tra172ingestor{}", SpanId::new_random().to_hex());
    let reader_key = format!("tra172reader{}", SpanId::new_random().to_hex());
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--clickhouse-tcp-port",
            &tcp_port.to_string(),
        ])
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .env_remove("TRAJECTDB_API_KEY")
        .env(
            "TRAJECTDB_API_KEYS",
            format!("admin:{admin_key},ingestor:{ingestor_key},reader:{reader_key}"),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut s) = TcpStream::connect(&http_addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let req = format!(
                "GET /healthz HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200")
                && TcpStream::connect(("127.0.0.1", tcp_port)).is_ok()
            {
                break;
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("trajectdb serve did not become ready");
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    // The two-line file from the documented example.
    let ndjson = work_dir.join("billing_events.ndjson");
    fs::write(
        &ndjson,
        "{\"event_id\":1,\"tokens\":400}\n{\"event_id\":2,\"tokens\":100}\n",
    )
    .unwrap();
    let ndjson_path = ndjson.display();

    let py_script = format!(
        r#"
import json
import os
import shutil
import subprocess
from clickhouse_driver import Client
from clickhouse_driver.errors import ServerException

PORT = {tcp_port}
ADMIN_KEY = '{admin_key}'
INGESTOR_KEY = '{ingestor_key}'
READER_KEY = '{reader_key}'
NDJSON = '{ndjson_path}'
REQUIRE_CLI = os.environ.get('TRAJECTDB_REQUIRE_CLICKHOUSE_CLIENT') == '1'


def client(user, key):
    return Client(host='127.0.0.1', port=PORT, user=user, password=key,
                  connect_timeout=10, send_receive_timeout=30)


def server_error(run):
    try:
        run()
    except ServerException as exc:
        return exc.code, str(exc)
    return None, ''


admin = client('admin', ADMIN_KEY)
reader = client('reader', READER_KEY)


def create(table):
    admin.execute(f'CREATE TABLE {{table}} (id UInt64, name String) ENGINE = MergeTree ORDER BY id')


def rows(table):
    return admin.execute(f'SELECT id, name FROM {{table}} ORDER BY id')


try:
    # Checks 1 and 2: every format name streams the client's Native blocks.
    cases = [
        ('t_json', 'INSERT INTO t_json FORMAT JSONEachRow',
         [{{'id': 1, 'name': 'a'}}, {{'id': 2, 'name': 'b'}}], [(1, 'a'), (2, 'b')]),
        ('t_csv', 'INSERT INTO t_csv FORMAT CSV', [(3, 'c'), (4, 'd')], [(3, 'c'), (4, 'd')]),
        ('t_tsv', 'INSERT INTO t_tsv FORMAT TSV', [(5, 'e'), (6, 'f')], [(5, 'e'), (6, 'f')]),
        ('t_tabsep', 'INSERT INTO t_tabsep FORMAT TabSeparated', [(7, 'g'), (8, 'h')],
         [(7, 'g'), (8, 'h')]),
        ('t_cols', 'INSERT INTO t_cols (id, name) FORMAT CSV', [(9, 'i'), (10, 'j')],
         [(9, 'i'), (10, 'j')]),
    ]
    for table, query, data, expected in cases:
        create(table)
        admin.execute(query, data)
        got = rows(table)
        assert got == expected, f'{{query}}: expected {{expected}}, got {{got}}'

    # Check 3: the documented NDJSON load into billing_events.
    admin.execute('CREATE TABLE billing_events (event_id UInt64, tokens UInt64) '
                  'ENGINE = MergeTree ORDER BY event_id')
    with open(NDJSON) as fh:
        lines = [line for line in fh.read().splitlines() if line.strip()]
    cli = shutil.which('clickhouse-client')
    if cli is None and REQUIRE_CLI:
        raise SystemExit('TRAJECTDB_REQUIRE_CLICKHOUSE_CLIENT=1 but clickhouse-client is not on PATH')
    if cli:
        # The documented command: the ingestor key in CLICKHOUSE_PASSWORD, --user ingestor and
        # the file on stdin. It must exit 0 (code 102 = a ProfileEvents block the client rejects).
        with open(NDJSON, 'rb') as fh:
            done = subprocess.run(
                [cli, '--host', '127.0.0.1', '--port', str(PORT), '--user', 'ingestor',
                 '--query', 'INSERT INTO billing_events FORMAT JSONEachRow'],
                stdin=fh, env=dict(os.environ, CLICKHOUSE_PASSWORD=INGESTOR_KEY),
                capture_output=True, timeout=60)
        err = done.stderr.decode('utf-8', 'replace')
        assert done.returncode == 0, f'clickhouse-client exited {{done.returncode}}: {{err}}'
        print('ran the documented clickhouse-client upload')
    else:
        admin.execute('INSERT INTO billing_events FORMAT JSONEachRow',
                      [json.loads(line) for line in lines])
    count = admin.execute('SELECT count() FROM billing_events')
    assert count == [(len(lines),)], f'billing_events count {{count}} != {{len(lines)}} lines'
    loaded = admin.execute('SELECT event_id, tokens FROM billing_events ORDER BY event_id')
    assert loaded == [(1, 400), (2, 100)], loaded

    # Check 4: a read-only role is denied before any data is accepted.
    create('t_ro')
    code, msg = server_error(lambda: reader.execute('INSERT INTO t_ro FORMAT CSV', [(11, 'k')]))
    assert code == 497, f'read-only INSERT ... FORMAT CSV: expected 497, got {{code}}: {{msg}}'
    assert admin.execute('SELECT count() FROM t_ro') == [(0,)], rows('t_ro')

    # Check 5: positive controls.
    create('t_ctl')
    admin.execute('INSERT INTO t_ctl VALUES', [(12, 'l')])
    admin.execute('INSERT INTO t_ctl FORMAT Native', [(13, 'm')])
    admin.execute("INSERT INTO t_ctl VALUES (14, 'n')")
    expected = [(12, 'l'), (13, 'm'), (14, 'n')]
    assert rows('t_ctl') == expected, rows('t_ctl')

    # INSERT ... SELECT keeps its SQL-path outcome. A streaming capture would answer with a
    # header block (driver timeout) or an unknown-table error for "t_ctl select ...".
    code, msg = server_error(lambda: admin.execute("INSERT INTO t_ctl SELECT 15, 'o'"))
    if code is None:
        expected = expected + [(15, 'o')]
    else:
        assert code == 62, f'INSERT ... SELECT left the SQL path: {{code}}: {{msg}}'
    assert rows('t_ctl') == expected, rows('t_ctl')

    # Check 6 (new behaviour, not a control): inline data after FORMAT <name> gets a clear
    # BAD_ARGUMENTS rejection instead of Code 62 and writes nothing.
    for query in ['INSERT INTO t_ctl FORMAT JSONEachRow {{"id": 16, "name": "p"}}',
                  'INSERT INTO t_ctl FORMAT CSV 16,p']:
        code, msg = server_error(lambda: admin.execute(query))
        assert code == 36 and 'not supported over Native TCP' in msg, f'{{query}}: {{code}}: {{msg}}'
    assert rows('t_ctl') == expected, rows('t_ctl')
finally:
    admin.disconnect()
    reader.disconnect()
print('TRA172_NATIVE_TCP_FORMATS_OK')
"#
    );

    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    let output = if has_uv {
        Command::new("uv")
            .args(["run", "--with", "clickhouse-driver", "python3", "-c", &py_script])
            .output()
            .expect("invoke uv python3 with clickhouse-driver")
    } else {
        Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("invoke python3 with clickhouse-driver (driver must be installed)")
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&work_dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA172_NATIVE_TCP_FORMATS_OK"),
        "TRA-172 Native TCP INSERT ... FORMAT test failed!\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}
