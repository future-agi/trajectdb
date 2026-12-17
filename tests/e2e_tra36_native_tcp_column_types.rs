//! Regression tests for TRA-36:
//! Native TCP (:9000) SELECT and HTTP FORMAT Native must use declared column types as
//! authoritative on non-empty results so header and data blocks carry the exact declared wire
//! types identically for 0-row and non-empty results across all CustomColType variants.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;
use trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra36_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_tra36_native_tcp_declared_types_match_zero_row_and_decode_python_types() {
    let dir = temp_dir("py_driver");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    db.query(
        "CREATE TABLE all_types (\
            c_i8 Int8, \
            c_i16 Int16, \
            c_i32 Int32, \
            c_i64 Int64, \
            c_i128 Int128, \
            c_u8 UInt8, \
            c_u16 UInt16, \
            c_u32 UInt32, \
            c_u64 UInt64, \
            c_u128 UInt128, \
            c_f32 Float32, \
            c_f64 Float64, \
            c_bool Bool, \
            c_str String, \
            c_fstr FixedString(8), \
            c_date Date, \
            c_date32 Date32, \
            c_dt DateTime, \
            c_dt64 DateTime64(6), \
            c_uuid UUID, \
            c_dec Decimal(18, 4), \
            c_ipv4 IPv4, \
            c_ipv6 IPv6, \
            c_e8 Enum8('red' = 1, 'green' = 2), \
            c_e16 Enum16('alpha' = 10, 'beta' = 20), \
            c_lc LowCardinality(String), \
            c_null_i32 Nullable(Int32), \
            c_arr Array(Int32), \
            c_map Map(String, Int32), \
            c_tup Tuple(String, Int32), \
            c_json JSON, \
            c_dyn Dynamic, \
            c_var Variant(String, Int64), \
            c_agg AggregateFunction(sum, UInt64), \
            c_sagg SimpleAggregateFunction(sum, UInt64), \
            c_vec Vector(2)\
        ) ENGINE = MergeTree() ORDER BY c_i32",
    )
    .unwrap();

    let mut row = BTreeMap::new();
    row.insert("c_i8".into(), JsonValue::Int(-7));
    row.insert("c_i16".into(), JsonValue::Int(-300));
    row.insert("c_i32".into(), JsonValue::Int(42));
    row.insert("c_i64".into(), JsonValue::Int(100_000_000_000));
    row.insert("c_i128".into(), JsonValue::String("1234567890123456789012345".into()));
    row.insert("c_u8".into(), JsonValue::Int(7));
    row.insert("c_u16".into(), JsonValue::Int(300));
    row.insert("c_u32".into(), JsonValue::Int(42_000));
    row.insert("c_u64".into(), JsonValue::Int(9_000_000_000_000));
    row.insert("c_u128".into(), JsonValue::String("9876543210987654321098765".into()));
    row.insert("c_f32".into(), JsonValue::Float(1.5));
    row.insert("c_f64".into(), JsonValue::Float(2.25));
    row.insert("c_bool".into(), JsonValue::Bool(true));
    row.insert("c_str".into(), JsonValue::String("hello".into()));
    row.insert("c_fstr".into(), JsonValue::String("abcd1234".into()));
    row.insert("c_date".into(), JsonValue::String("2024-01-15".into()));
    row.insert("c_date32".into(), JsonValue::String("2024-01-15".into()));
    row.insert("c_dt".into(), JsonValue::String("2024-01-15 12:30:00".into()));
    row.insert("c_dt64".into(), JsonValue::String("2024-01-15 12:30:00.123456".into()));
    row.insert(
        "c_uuid".into(),
        JsonValue::String("61f0c404-5cb3-11e7-907b-a6006ad3dba0".into()),
    );
    row.insert("c_dec".into(), JsonValue::Float(123.4567));
    row.insert("c_ipv4".into(), JsonValue::String("192.168.1.42".into()));
    row.insert("c_ipv6".into(), JsonValue::String("2001:db8::1".into()));
    row.insert("c_e8".into(), JsonValue::String("green".into()));
    row.insert("c_e16".into(), JsonValue::String("beta".into()));
    row.insert("c_lc".into(), JsonValue::String("low_card_val".into()));
    row.insert("c_null_i32".into(), JsonValue::Int(99));
    row.insert(
        "c_arr".into(),
        JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2), JsonValue::Int(3)]),
    );
    let mut map_v = BTreeMap::new();
    map_v.insert("k1".into(), JsonValue::Int(10));
    map_v.insert("k2".into(), JsonValue::Int(20));
    row.insert("c_map".into(), JsonValue::Object(map_v));
    row.insert(
        "c_tup".into(),
        JsonValue::Array(vec![JsonValue::String("tup_s".into()), JsonValue::Int(77)]),
    );
    let mut json_v = BTreeMap::new();
    json_v.insert("k".into(), JsonValue::Int(1));
    row.insert("c_json".into(), JsonValue::Object(json_v));
    row.insert("c_dyn".into(), JsonValue::String("dyn_val".into()));
    row.insert("c_var".into(), JsonValue::String("var_s".into()));
    row.insert("c_agg".into(), JsonValue::String("agg_state".into()));
    row.insert("c_sagg".into(), JsonValue::Int(42));
    row.insert(
        "c_vec".into(),
        JsonValue::Array(vec![JsonValue::Float(0.5), JsonValue::Float(0.25)]),
    );
    db.custom_tables().insert_rows("all_types", vec![row]).unwrap();

    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let tcp_port = tcp.addr().port();

    let py_script = format!(
        r#"
import datetime, decimal, ipaddress, json, uuid
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port})
try:
    rows_full, types_full = c.execute('SELECT * FROM all_types', with_column_types=True)
    rows_empty, types_empty = c.execute('SELECT * FROM all_types WHERE 1=0', with_column_types=True)

    assert len(rows_full) == 1, f'expected 1 row, got {{len(rows_full)}}'
    assert rows_empty == [], f'expected 0 rows, got {{rows_empty}}'

    expected_types = [
        ('c_i8', 'Int8'),
        ('c_i16', 'Int16'),
        ('c_i32', 'Int32'),
        ('c_i64', 'Int64'),
        ('c_i128', 'Int128'),
        ('c_u8', 'UInt8'),
        ('c_u16', 'UInt16'),
        ('c_u32', 'UInt32'),
        ('c_u64', 'UInt64'),
        ('c_u128', 'UInt128'),
        ('c_f32', 'Float32'),
        ('c_f64', 'Float64'),
        ('c_bool', 'Bool'),
        ('c_str', 'String'),
        ('c_fstr', 'FixedString(8)'),
        ('c_date', 'Date'),
        ('c_date32', 'Date32'),
        ('c_dt', 'DateTime'),
        ('c_dt64', 'DateTime64(6)'),
        ('c_uuid', 'UUID'),
        ('c_dec', 'Decimal(18, 4)'),
        ('c_ipv4', 'IPv4'),
        ('c_ipv6', 'IPv6'),
        ('c_e8', "Enum8('red' = 1, 'green' = 2)"),
        ('c_e16', "Enum16('alpha' = 10, 'beta' = 20)"),
        ('c_lc', 'LowCardinality(String)'),
        ('c_null_i32', 'Nullable(Int32)'),
        ('c_arr', 'Array(Int32)'),
        ('c_map', 'Map(String, Int32)'),
        ('c_tup', 'Tuple(String, Int32)'),
        # Wire forms documented in docs/reference/data-types.md: JSON, Dynamic, Variant and
        # AggregateFunction states go out as String, SimpleAggregateFunction as its value
        # type, Vector as Array(Float32).
        ('c_json', 'String'),
        ('c_dyn', 'String'),
        ('c_var', 'String'),
        ('c_agg', 'String'),
        ('c_sagg', 'UInt64'),
        ('c_vec', 'Array(Float32)'),
    ]

    assert types_full == types_empty, f'non-empty types != 0-row types:\n  full={{types_full}}\n  empty={{types_empty}}'
    assert types_full == expected_types, f'types_full != expected:\n  got={{types_full}}\n  exp={{expected_types}}'

    row = dict(zip([n for n, _ in types_full], rows_full[0]))
    assert row['c_i8'] == -7
    assert row['c_i16'] == -300
    assert row['c_i32'] == 42
    assert row['c_i64'] == 100000000000
    assert row['c_i128'] == 1234567890123456789012345, f"bad c_i128: {{row['c_i128']!r}}"
    assert row['c_u8'] == 7
    assert row['c_u16'] == 300, f"bad c_u16: {{row['c_u16']!r}}"
    assert row['c_u32'] == 42000
    assert row['c_u64'] == 9000000000000, f"bad c_u64: {{row['c_u64']!r}}"
    assert row['c_u128'] == 9876543210987654321098765, f"bad c_u128: {{row['c_u128']!r}}"
    assert row['c_fstr'] == 'abcd1234', f"bad c_fstr: {{row['c_fstr']!r}}"
    assert abs(row['c_f32'] - 1.5) < 1e-6
    assert abs(row['c_f64'] - 2.25) < 1e-12
    assert row['c_bool'] is True
    assert row['c_str'] == 'hello'
    assert isinstance(row['c_date'], datetime.date) and row['c_date'] == datetime.date(2024, 1, 15), f"bad c_date: {{row['c_date']!r}}"
    assert isinstance(row['c_date32'], datetime.date) and row['c_date32'] == datetime.date(2024, 1, 15), f"bad c_date32: {{row['c_date32']!r}}"
    assert isinstance(row['c_dt'], datetime.datetime) and row['c_dt'].year == 2024 and row['c_dt'].month == 1 and row['c_dt'].day == 15, f"bad c_dt: {{row['c_dt']!r}}"
    assert isinstance(row['c_dt64'], datetime.datetime) and row['c_dt64'].year == 2024, f"bad c_dt64: {{row['c_dt64']!r}}"
    assert isinstance(row['c_uuid'], uuid.UUID) and str(row['c_uuid']) == '61f0c404-5cb3-11e7-907b-a6006ad3dba0', f"bad c_uuid: {{row['c_uuid']!r}}"
    assert isinstance(row['c_dec'], decimal.Decimal) and row['c_dec'] == decimal.Decimal('123.4567'), f"bad c_dec: {{row['c_dec']!r}}"
    assert isinstance(row['c_ipv4'], ipaddress.IPv4Address) and str(row['c_ipv4']) == '192.168.1.42', f"bad c_ipv4: {{row['c_ipv4']!r}}"
    assert isinstance(row['c_ipv6'], ipaddress.IPv6Address) and str(row['c_ipv6']) == '2001:db8::1', f"bad c_ipv6: {{row['c_ipv6']!r}}"
    assert row['c_e8'] == 'green'
    assert row['c_e16'] == 'beta'
    assert row['c_lc'] == 'low_card_val'
    assert row['c_null_i32'] == 99
    assert row['c_arr'] == [1, 2, 3]
    assert row['c_map'] == {{'k1': 10, 'k2': 20}}
    assert row['c_tup'] == ('tup_s', 77)
    assert json.loads(row['c_json']) == {{'k': 1}}, f"bad c_json: {{row['c_json']!r}}"
    assert row['c_dyn'] == 'dyn_val', f"bad c_dyn: {{row['c_dyn']!r}}"
    assert row['c_var'] == 'var_s', f"bad c_var: {{row['c_var']!r}}"
    assert row['c_agg'] == 'agg_state', f"bad c_agg: {{row['c_agg']!r}}"
    assert row['c_sagg'] == 42, f"bad c_sagg: {{row['c_sagg']!r}}"
    assert row['c_vec'] == [0.5, 0.25], f"bad c_vec: {{row['c_vec']!r}}"
finally:
    c.disconnect()
print('TRA36_TCP_ALL_TYPES_OK')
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
            .expect("failed to invoke uv python3 with clickhouse-driver")
    } else {
        Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("failed to invoke python3 with clickhouse-driver (driver must be installed)")
    };

    tcp.stop();
    let _ = fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA36_TCP_ALL_TYPES_OK"),
        "TRA-36 clickhouse_driver verification failed!\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

#[test]
fn test_tra36_shipped_binary_tz_small_ns_and_http_native() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dir = temp_dir("shipped_bin_tz_http");
    let http_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let tcp_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--clickhouse-tcp-port",
            &tcp_port.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut s) = TcpStream::connect(&http_addr) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200") && TcpStream::connect(("127.0.0.1", tcp_port)).is_ok() {
                break;
            }
        }
        assert!(Instant::now() < deadline, "trajectdb serve did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    let py_script = format!(
        r#"
import datetime
import http.client
from clickhouse_driver import Client

def http_post(path, body):
    conn = http.client.HTTPConnection('127.0.0.1', {http_port}, timeout=10)
    try:
        conn.request('POST', path, body)
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()

c = Client(host='127.0.0.1', port={tcp_port})
try:
    c.execute("CREATE TABLE ts_tz (id UInt32, dt DateTime('UTC'), dt64 DateTime64(6, 'UTC'), dt9 DateTime64(9)) ENGINE = MergeTree ORDER BY id")
    # Insert via Native TCP with a small near-epoch timestamp (1970-01-01 00:00:01.000001)
    # to ensure DateTime/DateTime64 never misclassify small nanosecond values as seconds/ms.
    epoch_plus_1s = datetime.datetime(1970, 1, 1, 0, 0, 1, tzinfo=datetime.timezone.utc)
    epoch_plus_1s_us = datetime.datetime(1970, 1, 1, 0, 0, 1, 123456, tzinfo=datetime.timezone.utc)
    epoch_plus_1s_naive = datetime.datetime(1970, 1, 1, 0, 0, 1, 500000)
    c.execute(
        "INSERT INTO ts_tz (id, dt, dt64, dt9) VALUES",
        [(1, epoch_plus_1s, epoch_plus_1s_us, epoch_plus_1s_naive)],
    )

    rows, cols = c.execute("SELECT id, dt, dt64, dt9 FROM ts_tz ORDER BY id", with_column_types=True)
    assert cols == [
        ('id', 'UInt32'),
        ('dt', "DateTime('UTC')"),
        ('dt64', "DateTime64(6, 'UTC')"),
        ('dt9', 'DateTime64(9)'),
    ], f"unexpected TCP types: {{cols}}"
    assert len(rows) == 1
    assert rows[0][0] == 1
    assert int(rows[0][1].timestamp()) == 1, f"DateTime near-epoch shifted: {{rows[0][1]}}"
    assert abs(rows[0][2].timestamp() - 1.123456) < 1e-6, f"DateTime64(6, 'UTC') near-epoch shifted: {{rows[0][2]}}"
    assert rows[0][3].year == 1970 and rows[0][3].second == 1 and rows[0][3].microsecond == 500000, f"DateTime64(9) near-epoch shifted: {{rows[0][3]}}"

    # Verify HTTP FORMAT Native preserves the exact same wire type descriptors!
    st, raw = http_post('/', b"SELECT id, dt, dt64, dt9 FROM ts_tz ORDER BY id FORMAT Native")
    assert st == 200, (st, raw[:200])
    assert b"DateTime('UTC')" in raw, f"HTTP FORMAT Native missing DateTime('UTC'): {{raw!r}}"
    assert b"DateTime64(6, 'UTC')" in raw, f"HTTP FORMAT Native missing DateTime64(6, 'UTC'): {{raw!r}}"
    assert b"DateTime64(9)" in raw, f"HTTP FORMAT Native missing DateTime64(9): {{raw!r}}"

    # Verify >53-bit Decimal(18, 4) and Decimal(38, 10) preserve exact digits over Native TCP.
    from decimal import Decimal
    dec_rows, dec_cols = c.execute(
        "SELECT CAST('12345678901234.5678' AS Decimal(18, 4)) AS d18, "
        "CAST('12345678901234567890123456.7890123456' AS Decimal(38, 10)) AS d38",
        with_column_types=True,
    )
    assert dec_cols == [('d18', 'Decimal(18, 4)'), ('d38', 'Decimal(38, 10)')], f"unexpected decimal cols: {{dec_cols}}"
    assert dec_rows == [(Decimal('12345678901234.5678'), Decimal('12345678901234567890123456.7890123456'))], f"Decimal >53-bit precision lost: {{dec_rows}}"
finally:
    c.disconnect()
print('TRA36_SHIPPED_TZ_HTTP_NATIVE_OK')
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
            .expect("invoke uv python3")
    } else {
        Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("invoke python3")
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA36_SHIPPED_TZ_HTTP_NATIVE_OK"),
        "TRA-36 shipped-binary TZ/small-ns/HTTP Native test failed!\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

#[test]
fn test_tra36_wire_type_inference_regressions_tcp_and_http_native() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dir = temp_dir("wire_regressions");
    let http_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let tcp_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let mut child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--clickhouse-tcp-port",
            &tcp_port.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut s) = TcpStream::connect(&http_addr) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200") && TcpStream::connect(("127.0.0.1", tcp_port)).is_ok() {
                break;
            }
        }
        assert!(Instant::now() < deadline, "trajectdb serve did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    let py_script = format!(
        r#"
import http.client
import struct
from clickhouse_driver import Client

def http_native(sql):
    conn = http.client.HTTPConnection('127.0.0.1', {http_port}, timeout=10)
    try:
        conn.request('POST', '/', (sql + ' FORMAT Native').encode('utf-8'))
        r = conn.getresponse()
        body = r.read()
        assert r.status == 200, f'HTTP Native failed ({{r.status}}): {{body[:300]!r}} for SQL={{sql}}'
        return body
    finally:
        conn.close()

def read_varuint(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7

def read_ch_str(buf, pos):
    n, pos = read_varuint(buf, pos)
    return buf[pos:pos + n].decode('utf-8'), pos + n

def decode_http_native_block(buf):
    pos = 0
    ncols, pos = read_varuint(buf, pos)
    nrows, pos = read_varuint(buf, pos)
    cols = []
    col_data = []
    for _ in range(ncols):
        name, pos = read_ch_str(buf, pos)
        ty, pos = read_ch_str(buf, pos)
        cols.append((name, ty))
        vals = []
        if ty == 'UInt8':
            for _ in range(nrows):
                vals.append(struct.unpack_from('<B', buf, pos)[0]); pos += 1
        elif ty == 'Int32':
            for _ in range(nrows):
                vals.append(struct.unpack_from('<i', buf, pos)[0]); pos += 4
        elif ty == 'Int64':
            for _ in range(nrows):
                vals.append(struct.unpack_from('<q', buf, pos)[0]); pos += 8
        elif ty == 'UInt64':
            for _ in range(nrows):
                vals.append(struct.unpack_from('<Q', buf, pos)[0]); pos += 8
        elif ty == 'Float64':
            for _ in range(nrows):
                vals.append(struct.unpack_from('<d', buf, pos)[0]); pos += 8
        elif ty == 'String':
            for _ in range(nrows):
                s, pos = read_ch_str(buf, pos)
                vals.append(s)
        else:
            raise AssertionError(f'unexpected Native type {{ty}} for col {{name}}')
        col_data.append(vals)
    rows = [tuple(col_data[c][r] for c in range(ncols)) for r in range(nrows)]
    return rows, cols

c = Client(host='127.0.0.1', port={tcp_port})
try:
    c.execute("CREATE TABLE nums (c_i32 Int32, c_u8 UInt8, c_i64 Int64) ENGINE = MergeTree ORDER BY c_i32")
    c.execute(
        "INSERT INTO nums (c_i32, c_u8, c_i64) VALUES",
        [(1, 200, 1700000000000000001), (2, 100, 1700000000000000003)],
    )

    # (a.1) toHour(..) AS hour MUST be UInt8 (not DateTime64(9))!
    sql_hour = "SELECT toHour(1710506096000000000) AS hour"
    rows, cols = c.execute(sql_hour, with_column_types=True)
    assert cols == [('hour', 'UInt8')], f'TCP toHour AS hour wrong type: {{cols}}'
    assert rows == [(12,)], f'TCP toHour AS hour wrong value: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_hour))
    assert h_cols == [('hour', 'UInt8')], f'HTTP Native toHour AS hour wrong type: {{h_cols}}'
    assert h_rows == [(12,)], f'HTTP Native toHour AS hour wrong value: {{h_rows}}'

    # (a.2) SELECT version FROM (SELECT '1.2.3' AS version) MUST stay String (not UInt64 0)!
    sql_ver = "SELECT version FROM (SELECT '1.2.3' AS version)"
    rows, cols = c.execute(sql_ver, with_column_types=True)
    assert cols == [('version', 'String')], f'TCP subquery version wrong type: {{cols}}'
    assert rows == [('1.2.3',)], f'TCP subquery version wrong value: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_ver))
    assert h_cols == [('version', 'String')], f'HTTP Native subquery version wrong type: {{h_cols}}'
    assert h_rows == [('1.2.3',)], f'HTTP Native subquery version wrong value: {{h_rows}}'

    # (b) Custom-table column lookup MUST use source column (not output alias):
    #     avg(c_i32) AS c_i32 -> Float64 (1.5, never truncated to Int32 1)
    #     sum(c_u8) AS c_u8 -> UInt64 (300, never wraps to UInt8 44)
    #     c_i32 AS my_alias -> Int32
    #     MIN(c_i32) / MAX(c_i32) -> Int32
    sql_agg = "SELECT avg(c_i32) AS c_i32, sum(c_u8) AS c_u8, MIN(c_i32) AS min_v, MAX(c_i32) AS max_v FROM nums"
    rows, cols = c.execute(sql_agg, with_column_types=True)
    assert cols == [
        ('c_i32', 'Float64'),
        ('c_u8', 'UInt64'),
        ('min_v', 'Int32'),
        ('max_v', 'Int32'),
    ], f'TCP custom agg wrong types: {{cols}}'
    assert abs(rows[0][0] - 1.5) < 1e-12 and rows[0][1] == 300 and rows[0][2] == 1 and rows[0][3] == 2, f'TCP custom agg wrong values: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_agg))
    assert h_cols == [
        ('c_i32', 'Float64'),
        ('c_u8', 'UInt64'),
        ('min_v', 'Int32'),
        ('max_v', 'Int32'),
    ], f'HTTP Native custom agg wrong types: {{h_cols}}'
    assert abs(h_rows[0][0] - 1.5) < 1e-12 and h_rows[0][1] == 300 and h_rows[0][2] == 1 and h_rows[0][3] == 2, f'HTTP Native custom agg wrong values: {{h_rows}}'

    sql_alias = "SELECT c_i32 AS my_alias FROM nums ORDER BY c_i32"
    rows, cols = c.execute(sql_alias, with_column_types=True)
    assert cols == [('my_alias', 'Int32')], f'TCP alias wrong type: {{cols}}'
    assert rows == [(1,), (2,)], f'TCP alias wrong values: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_alias))
    assert h_cols == [('my_alias', 'Int32')], f'HTTP Native alias wrong type: {{h_cols}}'
    assert h_rows == [(1,), (2,)], f'HTTP Native alias wrong values: {{h_rows}}'

    # (c) UNION ALL supertype: Int64 + Float64 -> Float64 (never truncating 0.25 to 0)!
    sql_union = "SELECT 1 AS metric UNION ALL SELECT 0.25 AS metric"
    rows, cols = c.execute(sql_union, with_column_types=True)
    assert cols == [('metric', 'Float64')], f'TCP UNION ALL wrong type: {{cols}}'
    assert sorted(r[0] for r in rows) == [0.25, 1.0], f'TCP UNION ALL wrong values: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_union))
    assert h_cols == [('metric', 'Float64')], f'HTTP Native UNION ALL wrong type: {{h_cols}}'
    assert sorted(r[0] for r in h_rows) == [0.25, 1.0], f'HTTP Native UNION ALL wrong values: {{h_rows}}'

    # (d) Integer binary arithmetic (+, -, *) preserves Int64 (zero 53-bit Float64 precision loss on nanosecond timestamps)!
    sql_arith = "SELECT 1700000000000000001 + 2 AS lit_add, c_i64 + 2 AS col_add, c_i64 - 1 AS col_sub, c_i32 * 3 AS col_mul FROM nums ORDER BY c_i32"
    rows, cols = c.execute(sql_arith, with_column_types=True)
    assert cols == [
        ('lit_add', 'Int64'),
        ('col_add', 'Int64'),
        ('col_sub', 'Int64'),
        ('col_mul', 'Int64'),
    ], f'TCP Int64 arithmetic wrong types: {{cols}}'
    assert rows == [
        (1700000000000000003, 1700000000000000003, 1700000000000000000, 3),
        (1700000000000000003, 1700000000000000005, 1700000000000000002, 6),
    ], f'TCP Int64 arithmetic lost precision: {{rows}}'
    h_rows, h_cols = decode_http_native_block(http_native(sql_arith))
    assert h_cols == [
        ('lit_add', 'Int64'),
        ('col_add', 'Int64'),
        ('col_sub', 'Int64'),
        ('col_mul', 'Int64'),
    ], f'HTTP Native Int64 arithmetic wrong types: {{h_cols}}'
    assert h_rows == [
        (1700000000000000003, 1700000000000000003, 1700000000000000000, 3),
        (1700000000000000003, 1700000000000000005, 1700000000000000002, 6),
    ], f'HTTP Native Int64 arithmetic lost precision: {{h_rows}}'
finally:
    c.disconnect()
print('TRA36_WIRE_REGRESSIONS_OK')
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
            .expect("invoke uv python3")
    } else {
        Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("invoke python3")
    };

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA36_WIRE_REGRESSIONS_OK"),
        "TRA-36 wire regressions test failed!\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}

fn tra36_result(columns: &[&str], rows: Vec<Vec<JsonValue>>) -> trajectdb::query::executor::QueryResult {
    trajectdb::query::executor::QueryResult {
        columns: columns.iter().map(|c| c.to_string()).collect(),
        rows,
        elapsed_ms: 0.0,
        segments_scanned: 0,
        segments_pruned: 0,
        text_output: None,
        extra_json: None,
    }
}

fn tra36_nums_schema() -> Vec<(String, String)> {
    [
        ("c_i32", "Int32"),
        ("c_u8", "UInt8"),
        ("c_i64", "Int64"),
        ("c_f64", "Float64"),
        ("c_str", "String"),
    ]
    .iter()
    .map(|(n, t)| (n.to_string(), t.to_string()))
    .collect()
}

/// Single node: arithmetic with an operand of unknown type uses the row values instead of
/// a guessed Float64, and `%` of integers stays an integer type.
#[test]
fn test_tra36_arithmetic_unknown_operand_and_mod_wire_types() {
    let dir = temp_dir("arith_hints");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE nums (c_i32 Int32, c_u8 UInt8, c_i64 Int64, c_f64 Float64, c_str String) \
         ENGINE = MergeTree ORDER BY c_i32",
    )
    .unwrap();
    let types = |sql: &str, rows: Vec<Vec<JsonValue>>, col: &str| {
        tra36_result(&[col], rows).clickhouse_column_types_with_db(&db, Some(sql))
    };

    // Known operand types decide the type for 0-row and non-empty results alike.
    for (sql, col, row, expected) in [
        ("SELECT c_i64 + 2 AS a FROM nums", "a", JsonValue::Int(1_700_000_000_000_000_003), "Int64"),
        ("SELECT c_i64 % 7 AS m FROM nums", "m", JsonValue::Int(3), "Int64"),
        ("SELECT c_i32 % c_u8 AS m2 FROM nums", "m2", JsonValue::Int(1), "Int64"),
        ("SELECT c_f64 % 2 AS fm FROM nums", "fm", JsonValue::Float(0.5), "Float64"),
        ("SELECT c_i32 + c_f64 AS mix FROM nums", "mix", JsonValue::Float(3.5), "Float64"),
    ] {
        assert_eq!(types(sql, vec![vec![row]], col), vec![expected.to_string()], "{sql}");
        assert_eq!(types(sql, Vec::new(), col), vec![expected.to_string()], "0-row {sql}");
    }

    // An operand with no known type (an unlisted function) falls back to the row values.
    // Before the fix both went out as Float64, losing Int64 precision.
    let unknown = "SELECT JSONExtractInt(c_str, 'k') + 1 AS j FROM nums";
    assert_eq!(types(unknown, vec![vec![JsonValue::Int(5)]], "j"), vec!["Int64".to_string()]);
    let unknown_float = "SELECT JSONExtractFloat(c_str, 'k') + 1 AS jf FROM nums";
    assert_eq!(
        types(unknown_float, vec![vec![JsonValue::Float(5.5)]], "jf"),
        vec!["Float64".to_string()]
    );
    let unknown_mul = "SELECT JSONExtractInt(c_str, 'k') * c_i64 AS jm FROM nums";
    assert_eq!(
        types(unknown_mul, vec![vec![JsonValue::Int(1_700_000_000_000_000_001)]], "jm"),
        vec!["Int64".to_string()]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Coordinator hint rules with a remote schema: types follow each projection's source
/// expression, never an output label that matches another column.
#[test]
fn test_tra36_remote_schema_hints_follow_source_not_label() {
    let schema = tra36_nums_schema();
    for (sql, col, row, expected) in [
        ("SELECT c_i64 + 2 AS col_add FROM nums", "col_add", JsonValue::Int(1_700_000_000_000_000_003), "Int64"),
        ("SELECT sum(c_u8) AS c_u8 FROM nums", "c_u8", JsonValue::Int(300), "UInt64"),
        ("SELECT avg(c_i32) AS c_i32 FROM nums", "c_i32", JsonValue::Float(1.5), "Float64"),
        ("SELECT c_str AS c_i32 FROM nums", "c_i32", JsonValue::String("a".into()), "String"),
        ("SELECT MIN(c_i32) AS c_u8 FROM nums", "c_u8", JsonValue::Int(1), "Int32"),
        ("SELECT MAX(c_f64) AS b FROM nums", "b", JsonValue::Float(2.5), "Float64"),
        ("SELECT c_i32 AS zz FROM nums", "zz", JsonValue::Int(1), "Int32"),
        ("SELECT c_i64 % 3 AS m FROM nums", "m", JsonValue::Int(1), "Int64"),
    ] {
        let full = tra36_result(&[col], vec![vec![row]]);
        let empty = tra36_result(&[col], Vec::new());
        assert_eq!(
            full.clickhouse_column_types_with_table_schema(Some(sql), "nums", &schema),
            vec![expected.to_string()],
            "{sql}"
        );
        assert_eq!(
            empty.clickhouse_column_types_with_table_schema(Some(sql), "nums", &schema),
            vec![expected.to_string()],
            "0-row {sql}"
        );
    }
    let cols = ["c_i32", "c_u8", "c_i64", "c_f64", "c_str"];
    let star = tra36_result(&cols, Vec::new());
    assert_eq!(
        star.clickhouse_column_types_with_table_schema(Some("SELECT * FROM nums"), "nums", &schema),
        ["Int32", "UInt8", "Int64", "Float64", "String"].map(String::from).to_vec()
    );
}

/// The coordinator :9000 handler reads declared types from a shard (`TRA-36`).
#[test]
fn test_tra36_coordinator_tcp_types_follow_declared_source_columns() {
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorClickHouseHandler, CoordinatorConfig,
    };
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
    use trajectdb::server::http::spawn_server;

    let dir = temp_dir("coord_hints");
    let shard_db = TrajectDb::open(DbConfig::new(dir.join("shard0"))).unwrap();
    shard_db
        .query(
            "CREATE TABLE nums (c_i32 Int32, c_u8 UInt8, c_i64 Int64, c_f64 Float64, c_str String) \
             ENGINE = MergeTree ORDER BY c_i32",
        )
        .unwrap();
    shard_db
        .query(
            "INSERT INTO nums VALUES (1, 200, 1700000000000000001, 0.5, 'a'), \
             (2, 100, 1700000000000000003, 2.5, 'b')",
        )
        .unwrap();
    let shard_srv = spawn_server(shard_db.clone(), "127.0.0.1:0", 4).unwrap();
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", shard_srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    let principal = handler.authenticate(None).expect("open coordinator");

    let declared = |c: &str| match c {
        "c_i32" => "Int32",
        "c_u8" => "UInt8",
        "c_i64" => "Int64",
        "c_f64" => "Float64",
        "c_str" => "String",
        other => panic!("unexpected column {other}"),
    };
    let cases: [(&str, &[&str]); 6] = [
        ("SELECT c_i64 + 2 AS col_add FROM nums", &["Int64"]),
        ("SELECT sum(c_u8) AS c_u8 FROM nums", &["UInt64"]),
        ("SELECT c_str AS c_i32 FROM nums", &["String"]),
        ("SELECT MIN(c_i32) AS c_u8 FROM nums", &["Int32"]),
        ("SELECT c_i32 AS zz FROM nums", &["Int32"]),
        ("SELECT * FROM nums", &[]),
    ];
    for (sql, expected) in cases {
        let empty_sql = format!("{sql} WHERE 1 = 0");
        let full = handler
            .execute_query(sql, &principal)
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        let empty = handler
            .execute_query(&empty_sql, &principal)
            .unwrap_or_else(|e| panic!("{empty_sql}: {e}"));
        // An ungrouped aggregate still returns one row for `WHERE 1 = 0`; every other
        // case returns none. Either way the wire type must not depend on the rows.
        assert!(!full.rows.is_empty(), "{sql} returned no rows");
        assert!(empty.rows.len() <= 1, "{empty_sql} returned rows");
        assert_eq!(empty.columns, full.columns, "{sql}");
        let expected: Vec<String> = if expected.is_empty() {
            full.columns.iter().map(|c| declared(c.as_str()).to_string()).collect()
        } else {
            expected.iter().map(|t| t.to_string()).collect()
        };
        assert_eq!(handler.column_types_hint(&full, Some(sql)), expected, "{sql}");
        assert_eq!(
            handler.column_types_hint(&empty, Some(empty_sql.as_str())),
            expected,
            "{empty_sql}"
        );
    }

    coord.stop();
    shard_srv.stop();
    drop(shard_db);
    let _ = fs::remove_dir_all(&dir);
}

/// The coordinator :9000 handler reads declared types with the caller's forwarded key and the
/// session database (`TRA-36`). The shard requires an API key and the table exists only in a
/// non-default database, so a DESCRIBE sent without either fails and the types would fall back
/// to row inference (`Int64`, or a name guess on 0 rows).
#[test]
fn test_tra36_coordinator_tcp_types_use_forwarded_key_and_session_database() {
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorClickHouseHandler, CoordinatorConfig,
    };
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::clickhouse_tcp::{
        spawn_clickhouse_tcp_server_with_handler, ClickHouseTcpConfig, ClickHouseTcpHandler,
    };
    use trajectdb::server::http::spawn_server;

    const KEY: &str = "tra36-shard-key";
    let dir = temp_dir("coord_keyed_db");
    let mut cfg = DbConfig::new(dir.join("shard0"));
    cfg.api_keys = vec![KEY.into()];
    let shard_db = TrajectDb::open(cfg).unwrap();
    shard_db.query("CREATE DATABASE tra36db").unwrap();
    shard_db
        .query(
            "CREATE TABLE tra36db.wide (c_i32 Int32, c_u8 UInt8, c_f64 Float64, c_str String) \
             ENGINE = MergeTree ORDER BY c_i32",
        )
        .unwrap();
    shard_db
        .query("INSERT INTO tra36db.wide VALUES (1, 200, 0.5, 'a'), (2, 100, 2.5, 'b')")
        .unwrap();
    let shard_srv = spawn_server(shard_db.clone(), "127.0.0.1:0", 4).unwrap();
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", shard_srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let handler = CoordinatorClickHouseHandler::new(coord.state().clone());
    // The coordinator has no keys of its own; it forwards the caller's key to the shards.
    let principal = handler.authenticate(Some(KEY)).expect("forwarded key");

    let declared = |c: &str| match c {
        "c_i32" => "Int32",
        "c_u8" => "UInt8",
        "c_f64" => "Float64",
        "c_str" => "String",
        other => panic!("unexpected column {other}"),
    };
    // An empty expectation means each column's declared type, by output name.
    let cases: [(&str, &[&str]); 3] = [
        ("SELECT c_i32 AS zz, c_u8 FROM wide", &["Int32", "UInt8"]),
        ("SELECT * FROM wide", &[]),
        ("SELECT sum(c_u8) AS c_i32 FROM wide", &["UInt64"]),
    ];
    for (sql, expected) in cases {
        let empty_sql = format!("{sql} WHERE 1 = 0");
        let full = handler
            .execute_query_in_database(sql, &principal, "tra36-session", "tra36db")
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
        let empty = handler
            .execute_query_in_database(&empty_sql, &principal, "tra36-session", "tra36db")
            .unwrap_or_else(|e| panic!("{empty_sql}: {e}"));
        assert!(!full.rows.is_empty(), "{sql} returned no rows");
        assert_eq!(empty.columns, full.columns, "{sql}");
        let expected: Vec<String> = if expected.is_empty() {
            assert_eq!(full.columns.len(), 4, "{sql}: {:?}", full.columns);
            full.columns.iter().map(|c| declared(c.as_str()).to_string()).collect()
        } else {
            expected.iter().map(|t| t.to_string()).collect()
        };
        assert_eq!(
            handler.column_types_hint_in_database(&full, Some(sql), &principal, "tra36db"),
            expected,
            "{sql}"
        );
        assert_eq!(
            handler.column_types_hint_in_database(
                &empty,
                Some(empty_sql.as_str()),
                &principal,
                "tra36db"
            ),
            expected,
            "{empty_sql}"
        );
    }

    // The same through a real coordinator :9000 listener and `clickhouse_driver`: the session
    // database comes from the client Hello and the key from its password, so this covers the
    // server's call into the handler, not only the handler.
    let tcp = spawn_clickhouse_tcp_server_with_handler(
        std::sync::Arc::new(CoordinatorClickHouseHandler::new(coord.state().clone())),
        ClickHouseTcpConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let tcp_port = tcp.addr().port();
    let py_script = format!(
        r#"
from clickhouse_driver import Client

c = Client(host='127.0.0.1', port={tcp_port}, database='tra36db', password='{KEY}')
try:
    cases = [
        ('SELECT c_i32 AS zz, c_u8 FROM wide', [('zz', 'Int32'), ('c_u8', 'UInt8')]),
        ('SELECT * FROM wide', [('c_i32', 'Int32'), ('c_u8', 'UInt8'), ('c_f64', 'Float64'), ('c_str', 'String')]),
    ]
    for sql, types in cases:
        rows, cols = c.execute(sql, with_column_types=True)
        empty, empty_cols = c.execute(sql + ' WHERE 1 = 0', with_column_types=True)
        assert sorted(cols) == sorted(types), (sql, cols)
        assert empty_cols == cols, (sql, cols, empty_cols)
        assert empty == [], (sql, empty)
        assert len(rows) == 2, (sql, rows)
    assert sorted(c.execute('SELECT c_i32 AS zz, c_u8 FROM wide')) == [(1, 200), (2, 100)]
    rows, cols = c.execute('SELECT sum(c_u8) AS c_i32 FROM wide', with_column_types=True)
    assert cols == [('c_i32', 'UInt64')], cols
    assert rows == [(300,)], rows
finally:
    c.disconnect()
print('TRA36_COORD_TCP_OK')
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
            .expect("failed to invoke uv python3 with clickhouse-driver")
    } else {
        Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .expect("failed to invoke python3 with clickhouse-driver (driver must be installed)")
    };
    tcp.stop();

    coord.stop();
    shard_srv.stop();
    drop(shard_db);
    let _ = fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TRA36_COORD_TCP_OK"),
        "TRA-36 coordinator :9000 types failed\nstatus={:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
}
