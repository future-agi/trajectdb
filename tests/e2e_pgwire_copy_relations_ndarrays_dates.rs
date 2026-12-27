//! End-to-end regression tests for PGwire COPY round-trips & malformed input handling,
//! relational table column coercion & PK normalization, PGwire N-D array binary/text
//! encoding & decoding, unified PGwire temporal formatting, and array membership/search
//! temporal normalization.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_pgwire_r6_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn pg_write_msg(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let len = (body.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(body).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head).unwrap();
    let tag = head[0];
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes());
    payload.extend_from_slice(b"user\0trajectdb\0database\0default\0\0");
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

struct PgResp {
    cols: Vec<(String, u32, i16)>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    command_tag: String,
    error_code: Option<String>,
    error_msg: Option<String>,
}

fn pg_parse_row_desc(body: &[u8]) -> Vec<(String, u32, i16)> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let z = body[pos..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        let typ_oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
        let fmt = i16::from_be_bytes(body[pos + 16..pos + 18].try_into().unwrap());
        pos += 18;
        out.push((name, typ_oid, fmt));
    }
    out
}

fn pg_parse_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let ulen = len as usize;
            row.push(Some(body[pos..pos + ulen].to_vec()));
            pos += ulen;
        }
    }
    row
}

fn pg_extract_err(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
    }
    (code, msg)
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

fn pg_ext(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_fmts: &[i16],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
) -> PgResp {
    let mut parse = Vec::new();
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
    for &oid in param_oids {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    pg_write_msg(stream, b'P', &parse);

    let mut bind = Vec::new();
    bind.push(0);
    bind.push(0);
    bind.extend_from_slice(&(param_fmts.len() as u16).to_be_bytes());
    for &f in param_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for pv in param_vals {
        match pv {
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                bind.extend_from_slice(bytes);
            }
        }
    }
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &f in result_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);
    pg_write_msg(stream, b'D', b"P\0");
    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => break,
            _ => {}
        }
    }
    resp
}

/// Extended query using `Describe('S')` (server-prepared statement, as used by `pgx`, `asyncpg`,
/// and `pgjdbc`), optionally followed by `Describe('P')`.
fn pg_ext_with_describe_stmt(
    stream: &mut TcpStream,
    stmt_name: &str,
    sql: &str,
    result_fmts: &[i16],
    send_describe_portal: bool,
) -> (Vec<(String, u32, i16)>, PgResp) {
    let mut parse = Vec::new();
    parse.extend_from_slice(stmt_name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    let mut desc_s = Vec::new();
    desc_s.push(b'S');
    desc_s.extend_from_slice(stmt_name.as_bytes());
    desc_s.push(0);
    pg_write_msg(stream, b'D', &desc_s);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut stmt_cols = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => stmt_cols = pg_parse_row_desc(&body),
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                panic!("Describe('S') failed for `{sql}`: {c} {m}");
            }
            b'Z' => break,
            _ => {}
        }
    }

    let mut bind = Vec::new();
    bind.push(0); // unnamed portal
    bind.extend_from_slice(stmt_name.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&0u16.to_be_bytes()); // param formats
    bind.extend_from_slice(&0u16.to_be_bytes()); // param values
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &f in result_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);
    if send_describe_portal {
        pg_write_msg(stream, b'D', b"P\0");
    }
    pg_write_msg(stream, b'E', &[0, 0, 0, 0, 0]);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut resp = PgResp {
        cols: Vec::new(),
        rows: Vec::new(),
        command_tag: String::new(),
        error_code: None,
        error_msg: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => {
                let (c, m) = pg_extract_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => break,
            _ => {}
        }
    }
    (stmt_cols, resp)
}

fn cell_text(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_ref()
        .map(|b| String::from_utf8_lossy(b).to_string())
}

fn encode_pg_bin_nd_i64_array(dims: &[i32], elems: &[Option<i64>]) -> Vec<u8> {
    let has_null = i32::from(elems.iter().any(Option::is_none));
    let mut buf = Vec::new();
    buf.extend_from_slice(&(dims.len() as i32).to_be_bytes());
    buf.extend_from_slice(&has_null.to_be_bytes());
    buf.extend_from_slice(&20u32.to_be_bytes()); // OID_INT8
    for &d in dims {
        buf.extend_from_slice(&d.to_be_bytes());
        buf.extend_from_slice(&1i32.to_be_bytes());
    }
    for el in elems {
        match el {
            None => buf.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(v) => {
                buf.extend_from_slice(&8i32.to_be_bytes());
                buf.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
    buf
}

type DecodedNdI64Array = (i32, i32, u32, Vec<(i32, i32)>, Vec<Option<i64>>);

fn decode_pg_bin_nd_i64_array(raw: &[u8]) -> DecodedNdI64Array {
    let ndim = i32::from_be_bytes(raw[0..4].try_into().unwrap());
    let has_null = i32::from_be_bytes(raw[4..8].try_into().unwrap());
    let elem_oid = u32::from_be_bytes(raw[8..12].try_into().unwrap());
    let mut pos = 12usize;
    let mut dims = Vec::new();
    let mut total = if ndim == 0 { 0usize } else { 1usize };
    for _ in 0..ndim {
        let d = i32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
        let lb = i32::from_be_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        pos += 8;
        dims.push((d, lb));
        total *= d as usize;
    }
    let mut vals = Vec::with_capacity(total);
    for _ in 0..total {
        let len = i32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len == -1 {
            vals.push(None);
        } else {
            assert_eq!(len, 8, "expected 8-byte int8 element");
            let v = i64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap());
            pos += 8;
            vals.push(Some(v));
        }
    }
    assert_eq!(pos, raw.len(), "unexpected trailing bytes in binary array");
    (ndim, has_null, elem_oid, dims, vals)
}

#[test]
fn pgwire_copy_csv_tsv_jsonl_roundtrip_malformed_and_command_tag() {
    let dir = temp_dir("copy_rt");
    let exports_dir = dir.join("exports");
    std::fs::create_dir_all(&exports_dir).unwrap();
    let mut cfg = DbConfig::new(&dir);
    cfg.copy_allowed_dir = Some(exports_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE copy_src (id INT PRIMARY KEY, s TEXT, n INT, f FLOAT, b BOOL)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (1, '007', 10, 1.5, true)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (2, '', 20, 2.5, false)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (3, NULL, NULL, NULL, NULL)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (4, 'line1\nline2', 30, 3.0, true)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (5, 'true', 40, 4.0, false)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (6, '1e3', 50, 5.0, true)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (7, 'NaN', 60, 6.0, false)")
        .unwrap();
    db.query("INSERT INTO copy_src VALUES (8, 'a,b\"c\td\\N', 70, 7.0, true)")
        .unwrap();

    let expected = db
        .query("SELECT id, s, n, f, b FROM copy_src ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(expected.len(), 8);

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut conn = pg_connect(&pg.addr);

    for (fmt, dst, fname) in [
        ("CSV", "copy_dst_csv", "rt.csv"),
        ("TSV", "copy_dst_tsv", "rt.tsv"),
        ("JSONL", "copy_dst_jsonl", "rt.jsonl"),
    ] {
        db.query(&format!(
            "CREATE TABLE {dst} (id INT PRIMARY KEY, s TEXT, n INT, f FLOAT, b BOOL)"
        ))
        .unwrap();
        let fpath = exports_dir.join(fname);

        let exp = pg_simple(
            &mut conn,
            &format!("COPY copy_src TO '{}' (FORMAT {fmt})", fpath.display()),
        );
        assert_eq!(
            exp.error_code, None,
            "COPY TO {fmt} failed: {:?}",
            exp.error_msg
        );
        assert_eq!(
            exp.command_tag, "COPY 8",
            "COPY TO {fmt} must report exact row count"
        );

        let imp = pg_simple(
            &mut conn,
            &format!("COPY {dst} FROM '{}' (FORMAT {fmt})", fpath.display()),
        );
        assert_eq!(
            imp.error_code, None,
            "COPY FROM {fmt} failed: {:?}",
            imp.error_msg
        );
        assert_eq!(
            imp.command_tag, "COPY 8",
            "COPY FROM {fmt} must report exact row count"
        );

        let got = db
            .query(&format!("SELECT id, s, n, f, b FROM {dst} ORDER BY id"))
            .unwrap()
            .rows;
        assert_eq!(got, expected, "{fmt} round-trip mismatch");
    }

    // Malformed inputs MUST fail with failing line number and NEVER return COPY 1!
    db.query("CREATE TABLE copy_bad (id INT PRIMARY KEY, s TEXT)")
        .unwrap();
    let bad_cases = [
        ("bad_jsonl_arr.jsonl", "JSONL", "{\"id\":1,\"s\":\"ok\"}\n[1,2,3]\n", "2"),
        ("bad_jsonl_scalar.jsonl", "JSONL", "42\n", "1"),
        ("bad_csv_quote.csv", "CSV", "id,s\n1,\"unterminated\n", "2"),
        ("bad_csv_short.csv", "CSV", "id,s\n1\n", "2"),
        ("bad_csv_wide.csv", "CSV", "id,s\n1,a,extra\n", "2"),
        ("bad_tsv_short.tsv", "TSV", "id\ts\n1\n", "2"),
    ];
    for (fname, fmt, contents, expected_line) in bad_cases {
        let p = exports_dir.join(fname);
        std::fs::write(&p, contents).unwrap();
        let resp = pg_simple(
            &mut conn,
            &format!("COPY copy_bad FROM '{}' (FORMAT {fmt})", p.display()),
        );
        assert!(
            resp.error_code.is_some(),
            "malformed {fname} MUST fail, instead returned tag={}",
            resp.command_tag
        );
        let msg = resp.error_msg.unwrap_or_default();
        assert!(
            msg.contains(expected_line),
            "malformed {fname} error must mention line {expected_line}, got: {msg}"
        );
        assert_eq!(
            db.query("SELECT COUNT(*) FROM copy_bad").unwrap().rows[0][0],
            JsonValue::Int(0),
            "failed COPY {fname} must leave table empty"
        );
    }

    drop(conn);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn relational_column_coercion_pk_normalization_and_pgwire_reads() {
    let dir = temp_dir("rel_coercion");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE rel_typed (id INT PRIMARY KEY, v INT, score FLOAT, active BOOL, name TEXT)")
        .unwrap();

    db.query("INSERT INTO rel_typed VALUES (1, 10, 1.25, true, 'first')")
        .unwrap();
    // 1, 1.0, and '1' normalize to the same INT primary key -> duplicate-key error!
    assert!(
        db.query("INSERT INTO rel_typed VALUES (1.0, 20, 2.0, false, 'dup_float')")
            .is_err(),
        "1.0 must collide with INT PK 1"
    );
    assert!(
        db.query("INSERT INTO rel_typed VALUES ('1', 30, 3.0, false, 'dup_str')")
            .is_err(),
        "'1' must collide with INT PK 1"
    );

    // PostgreSQL rounds 1.5 -> 2 for INT columns.
    db.query("INSERT INTO rel_typed VALUES (1.5, 2.5, 4.0, true, 'rounded')")
        .unwrap();
    assert!(
        db.query("INSERT INTO rel_typed VALUES (2, 0, 0.0, false, 'dup_rounded')")
            .is_err(),
        "2 must collide with rounded PK 1.5 -> 2"
    );

    // Invalid strings & INT32 overflow (2^40) must be rejected on INSERT.
    for bad_insert in [
        "INSERT INTO rel_typed VALUES (3, 'not_an_int', 1.0, true, 'bad')",
        "INSERT INTO rel_typed VALUES (1099511627776, 1, 1.0, true, 'overflow_pk')",
        "INSERT INTO rel_typed VALUES (3, 1099511627776, 1.0, true, 'overflow_v')",
        "INSERT INTO rel_typed VALUES (3, 1, 'not_a_float', true, 'bad_f')",
        "INSERT INTO rel_typed VALUES (3, 1, 1.0, 'not_a_bool', 'bad_b')",
    ] {
        assert!(db.query(bad_insert).is_err(), "must reject: {bad_insert}");
    }

    // UPDATE must also coerce values, reject invalid/overflow, and enforce normalized PK uniqueness.
    for bad_update in [
        "UPDATE rel_typed SET v = 'bad' WHERE id = 1",
        "UPDATE rel_typed SET v = 1099511627776 WHERE id = 1",
        "UPDATE rel_typed SET id = 1 WHERE id = 2",
        "UPDATE rel_typed SET id = '1' WHERE id = 2",
        "UPDATE rel_typed SET id = 1.0 WHERE id = 2",
    ] {
        assert!(db.query(bad_update).is_err(), "must reject: {bad_update}");
    }
    db.query("UPDATE rel_typed SET v = 4.5 WHERE id = 1").unwrap();

    // Multi-row UPDATE attempting to collapse distinct PKs onto an existing key MUST fail.
    db.query("CREATE TABLE rel_multi_pk (id INT PRIMARY KEY, note TEXT)")
        .unwrap();
    db.query("INSERT INTO rel_multi_pk VALUES (5, 'five'), (6, 'six')")
        .unwrap();
    assert!(
        db.query("UPDATE rel_multi_pk SET id = 5").is_err(),
        "unfiltered UPDATE collapsing 6 onto existing PK 5 must fail"
    );
    assert!(
        db.query("UPDATE rel_multi_pk SET id = 5 WHERE id IN (5, 6)")
            .is_err(),
        "filtered multi-row UPDATE collapsing 6 onto existing PK 5 must fail"
    );
    assert_eq!(
        db.query("SELECT id FROM rel_multi_pk ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(5)], vec![JsonValue::Int(6)]]
    );

    // WHERE, COUNT(*), and PGwire text + binary reads must all succeed cleanly.
    assert_eq!(
        db.query("SELECT COUNT(*) FROM rel_typed").unwrap().rows[0][0],
        JsonValue::Int(2)
    );
    let rows = db
        .query("SELECT id, v FROM rel_typed ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(5)],
            vec![JsonValue::Int(2), JsonValue::Int(3)],
        ]
    );

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut conn = pg_connect(&pg.addr);

    let text_res = pg_simple(&mut conn, "SELECT id, v, name FROM rel_typed WHERE id = 2");
    assert_eq!(text_res.error_code, None, "{:?}", text_res.error_msg);
    assert_eq!(text_res.rows.len(), 1);
    assert_eq!(cell_text(&text_res.rows[0][0]).as_deref(), Some("2"));
    assert_eq!(cell_text(&text_res.rows[0][1]).as_deref(), Some("3"));
    assert_eq!(cell_text(&text_res.rows[0][2]).as_deref(), Some("rounded"));

    let bin_res = pg_ext(
        &mut conn,
        "SELECT id, v FROM rel_typed ORDER BY id",
        &[],
        &[],
        &[],
        &[1, 1],
    );
    assert_eq!(bin_res.error_code, None, "{:?}", bin_res.error_msg);
    assert_eq!(bin_res.rows.len(), 2);
    let id_col_bytes = bin_res.rows[1][0].as_ref().unwrap();
    let v_col_bytes = bin_res.rows[1][1].as_ref().unwrap();
    let decode_int = |b: &[u8]| -> i64 {
        match b.len() {
            4 => i32::from_be_bytes(b.try_into().unwrap()) as i64,
            8 => i64::from_be_bytes(b.try_into().unwrap()),
            n => panic!("unexpected int binary width {n}"),
        }
    };
    assert_eq!(decode_int(id_col_bytes), 2);
    assert_eq!(decode_int(v_col_bytes), 3);

    drop(conn);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_multidimensional_arrays_binary_and_text_roundtrip() {
    let dir = temp_dir("nd_arrays");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE nd_arrs (id Int64, mat Array(Array(Int64)), cube Array(Array(Array(Int64)))) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut conn = pg_connect(&pg.addr);

    // 1. Binary INSERT of 2-D [[10, 20], [30, 40]] and 3-D [[[1, 2], [3, 4]], [[5, 6], [7, 8]]]
    let id1 = 1i64.to_be_bytes();
    let mat_bin = encode_pg_bin_nd_i64_array(&[2, 2], &[Some(10), Some(20), Some(30), Some(40)]);
    let cube_bin = encode_pg_bin_nd_i64_array(
        &[2, 2, 2],
        &[
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
            Some(8),
        ],
    );
    let ins_bin = pg_ext(
        &mut conn,
        "INSERT INTO nd_arrs (id, mat, cube) VALUES ($1, $2, $3)",
        &[20, 1016, 1016],
        &[1, 1, 1],
        &[Some(&id1), Some(&mat_bin), Some(&cube_bin)],
        &[0],
    );
    assert_eq!(ins_bin.error_code, None, "{:?}", ins_bin.error_msg);

    // Verify storage preserved 2-D and 3-D nesting instead of flattening.
    let stored = db
        .query("SELECT mat, cube FROM nd_arrs WHERE id = 1")
        .unwrap();
    assert_eq!(
        stored.rows[0][0],
        JsonValue::Array(vec![
            JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
            JsonValue::Array(vec![JsonValue::Int(30), JsonValue::Int(40)]),
        ])
    );
    assert_eq!(
        stored.rows[0][1],
        JsonValue::Array(vec![
            JsonValue::Array(vec![
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::Int(2)]),
                JsonValue::Array(vec![JsonValue::Int(3), JsonValue::Int(4)]),
            ]),
            JsonValue::Array(vec![
                JsonValue::Array(vec![JsonValue::Int(5), JsonValue::Int(6)]),
                JsonValue::Array(vec![JsonValue::Int(7), JsonValue::Int(8)]),
            ]),
        ])
    );

    // 2. Text-mode parameter INSERT of 2-D array
    let ins_txt = pg_ext(
        &mut conn,
        "INSERT INTO nd_arrs (id, mat, cube) VALUES ($1, $2, $3)",
        &[20, 1016, 1016],
        &[0, 0, 0],
        &[
            Some(b"2"),
            Some(b"{{100,200},{300,400}}"),
            Some(b"{{{9,10},{11,12}}}"),
        ],
        &[0],
    );
    assert_eq!(ins_txt.error_code, None, "{:?}", ins_txt.error_msg);

    // 3. PGwire text read: exact OID 1016 (_int8, NEVER 1009 _text) and proper nested braces!
    let txt_read = pg_simple(&mut conn, "SELECT mat, cube FROM nd_arrs WHERE id = 1");
    assert_eq!(txt_read.error_code, None, "{:?}", txt_read.error_msg);
    assert_eq!(txt_read.cols[0].1, 1016, "mat must use OID_INT8_ARRAY");
    assert_eq!(txt_read.cols[1].1, 1016, "cube must use OID_INT8_ARRAY");
    assert_eq!(
        cell_text(&txt_read.rows[0][0]).as_deref(),
        Some("{{10,20},{30,40}}")
    );
    assert_eq!(
        cell_text(&txt_read.rows[0][1]).as_deref(),
        Some("{{{1,2},{3,4}},{{5,6},{7,8}}}")
    );

    // 4. PGwire binary read: exact ndim, dim lengths, and inner elem_oid = 20 (OID_INT8)!
    let bin_read = pg_ext(
        &mut conn,
        "SELECT mat, cube FROM nd_arrs WHERE id = 1",
        &[],
        &[],
        &[],
        &[1, 1],
    );
    assert_eq!(bin_read.error_code, None, "{:?}", bin_read.error_msg);
    assert_eq!(bin_read.cols[0].1, 1016);
    assert_eq!(bin_read.cols[1].1, 1016);
    let (m_ndim, m_null, m_oid, m_dims, m_vals) =
        decode_pg_bin_nd_i64_array(bin_read.rows[0][0].as_ref().unwrap());
    assert_eq!((m_ndim, m_null, m_oid), (2, 0, 20));
    assert_eq!(m_dims, vec![(2, 1), (2, 1)]);
    assert_eq!(m_vals, vec![Some(10), Some(20), Some(30), Some(40)]);
    let (c_ndim, c_null, c_oid, c_dims, c_vals) =
        decode_pg_bin_nd_i64_array(bin_read.rows[0][1].as_ref().unwrap());
    assert_eq!((c_ndim, c_null, c_oid), (3, 0, 20));
    assert_eq!(c_dims, vec![(2, 1), (2, 1), (2, 1)]);
    assert_eq!(
        c_vals,
        vec![
            Some(1),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
            Some(8)
        ]
    );

    // 5. Jagged [[1, 2], [3]], empty-inner [[1, 2], []], and [[]] nested arrays must succeed
    //    in both text and binary SELECT via JSONB (OID 3802) chosen before RowDescription,
    //    while rectangular [[10, 20], [30, 40]] keeps OID 1016 N-D encoding.
    db.query("INSERT INTO nd_arrs (id, mat, cube) VALUES (3, [[1, 2], [3]], [[[1]]])")
        .unwrap();
    db.query("INSERT INTO nd_arrs (id, mat, cube) VALUES (4, [[1, 2], []], [[[1]]])")
        .unwrap();
    db.query("INSERT INTO nd_arrs (id, mat, cube) VALUES (5, [[]], [[[1]]])")
        .unwrap();

    for (row_id, expected_json) in [
        (3, "[[1,2],[3]]"),
        (4, "[[1,2],[]]"),
        (5, "[[]]"),
    ] {
        let sql = format!("SELECT mat FROM nd_arrs WHERE id = {row_id}");
        let txt = pg_simple(&mut conn, &sql);
        assert_eq!(txt.error_code, None, "text SELECT failed for id={row_id}: {:?}", txt.error_msg);
        assert_eq!(txt.cols[0].1, 3802, "jagged/empty-inner array must advertise JSONB (3802)");
        assert_eq!(cell_text(&txt.rows[0][0]).as_deref(), Some(expected_json));

        let bin = pg_ext(&mut conn, &sql, &[], &[], &[], &[1]);
        assert_eq!(bin.error_code, None, "binary SELECT failed for id={row_id}: {:?}", bin.error_msg);
        assert_eq!(bin.cols[0].1, 3802, "jagged/empty-inner binary SELECT must advertise JSONB (3802)");
        let raw = bin.rows[0][0].as_ref().expect("non-null binary cell");
        assert_eq!(raw[0], 1u8, "PostgreSQL binary JSONB must start with version byte 1");
        assert_eq!(std::str::from_utf8(&raw[1..]).unwrap(), expected_json);
    }

    // Mixed result set (rectangular row 1 + jagged row 3 + empty-inner row 4) must also succeed
    // in binary mode because RowDescription checks every row, not only the first non-null row.
    let mixed_bin = pg_ext(
        &mut conn,
        "SELECT mat FROM nd_arrs WHERE id IN (1, 3, 4) ORDER BY id",
        &[],
        &[],
        &[],
        &[1],
    );
    assert_eq!(mixed_bin.error_code, None, "{:?}", mixed_bin.error_msg);
    assert_eq!(mixed_bin.cols[0].1, 3802);
    assert_eq!(mixed_bin.rows.len(), 3);
    assert_eq!(
        std::str::from_utf8(&mixed_bin.rows[0][0].as_ref().unwrap()[1..]).unwrap(),
        "[[10,20],[30,40]]"
    );
    assert_eq!(
        std::str::from_utf8(&mixed_bin.rows[1][0].as_ref().unwrap()[1..]).unwrap(),
        "[[1,2],[3]]"
    );
    assert_eq!(
        std::str::from_utf8(&mixed_bin.rows[2][0].as_ref().unwrap()[1..]).unwrap(),
        "[[1,2],[]]"
    );

    // Array(Array(String)) token lists with jagged and empty inner arrays also succeed in binary.
    db.query("CREATE TABLE nd_tokens (id Int64, toks Array(Array(String))) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO nd_tokens VALUES (1, [['a', 'b'], ['c']]), (2, [['x'], []])")
        .unwrap();
    let tok_bin = pg_ext(
        &mut conn,
        "SELECT toks FROM nd_tokens ORDER BY id",
        &[],
        &[],
        &[],
        &[1],
    );
    assert_eq!(tok_bin.error_code, None, "{:?}", tok_bin.error_msg);
    assert_eq!(tok_bin.cols[0].1, 3802);
    assert_eq!(
        std::str::from_utf8(&tok_bin.rows[0][0].as_ref().unwrap()[1..]).unwrap(),
        "[[\"a\",\"b\"],[\"c\"]]"
    );
    assert_eq!(
        std::str::from_utf8(&tok_bin.rows[1][0].as_ref().unwrap()[1..]).unwrap(),
        "[[\"x\"],[]]"
    );

    // 6. Server-prepared statements using Describe('S') (with and without Describe('P'), as used
    //    by pgx, asyncpg, and pgjdbc) must announce JSONB (3802) for nested Array(Array(...))
    //    columns and succeed in binary mode for rectangular, jagged, empty-inner, and [[]] rows.
    for (idx, (sql, expected_rows)) in [
        (
            "SELECT mat FROM nd_arrs WHERE id = 1",
            vec!["[[10,20],[30,40]]"],
        ),
        (
            "SELECT mat FROM nd_arrs WHERE id = 3",
            vec!["[[1,2],[3]]"],
        ),
        (
            "SELECT mat FROM nd_arrs WHERE id = 4",
            vec!["[[1,2],[]]"],
        ),
        ("SELECT mat FROM nd_arrs WHERE id = 5", vec!["[[]]"]),
        (
            "SELECT mat FROM nd_arrs WHERE id IN (1, 3, 4) ORDER BY id",
            vec!["[[10,20],[30,40]]", "[[1,2],[3]]", "[[1,2],[]]"],
        ),
        (
            "SELECT toks FROM nd_tokens ORDER BY id",
            vec!["[[\"a\",\"b\"],[\"c\"]]", "[[\"x\"],[]]"],
        ),
        (
            "SELECT ARRAY[ARRAY[1, 2], ARRAY[3]]",
            vec!["[[1,2],[3]]"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for send_desc_p in [false, true] {
            let sname = format!("nd_s_{idx}_{}", u8::from(send_desc_p));
            let (stmt_cols, resp) =
                pg_ext_with_describe_stmt(&mut conn, &sname, sql, &[1], send_desc_p);
            assert_eq!(
                resp.error_code, None,
                "Describe('S') binary SELECT failed (desc_p={send_desc_p}) for `{sql}`: {:?}",
                resp.error_msg
            );
            assert_eq!(
                stmt_cols[0].1, 3802,
                "Describe('S') must advertise JSONB (3802) for nested array `{sql}`"
            );
            if send_desc_p {
                assert_eq!(
                    resp.cols[0].1, 3802,
                    "Describe('P') must also advertise JSONB (3802) for nested array `{sql}`"
                );
            }
            assert_eq!(resp.rows.len(), expected_rows.len(), "{sql}");
            for (r, exp) in resp.rows.iter().zip(expected_rows.iter()) {
                let raw = r[0].as_ref().expect("non-null binary JSONB cell");
                assert_eq!(raw[0], 1u8, "binary JSONB version byte for `{sql}`");
                assert_eq!(std::str::from_utf8(&raw[1..]).unwrap(), *exp, "{sql}");
            }
        }
    }

    // SELECT * over nd_arrs with Describe('S') and no Describe('P') must also encode mat & cube as JSONB.
    let (star_cols, star_resp) = pg_ext_with_describe_stmt(
        &mut conn,
        "nd_star_s",
        "SELECT * FROM nd_arrs WHERE id IN (1, 3, 4) ORDER BY id",
        &[1, 1, 1],
        false,
    );
    assert_eq!(star_resp.error_code, None, "{:?}", star_resp.error_msg);
    assert_eq!(star_cols[0].1, 20);
    assert_eq!(star_cols[1].1, 3802);
    assert_eq!(star_cols[2].1, 3802);
    assert_eq!(star_resp.rows.len(), 3);
    assert_eq!(
        std::str::from_utf8(&star_resp.rows[1][1].as_ref().unwrap()[1..]).unwrap(),
        "[[1,2],[3]]"
    );

    drop(conn);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_unified_temporal_formatting_text_binary_and_arrays() {
    let dir = temp_dir("temporal_fmt");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE temp_fmt (id Int64, d Date, dt DateTime64(3), da Array(Date), dta Array(DateTime64(3))) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO temp_fmt VALUES (1, '2000-01-01', '2024-01-02 03:04:05.125', ['2000-01-01', '2024-01-02'], ['2024-01-02 03:04:05.125', '2024-01-02 04:05:06'])",
    )
    .unwrap();
    db.query(
        "INSERT INTO temp_fmt VALUES (2, toDate('2000-01-01'), toDateTime64('2024-01-02 03:04:05.125', 3), [toDate('2000-01-01'), toDate('2024-01-02')], [toDateTime64('2024-01-02 03:04:05.125', 3), toDateTime64('2024-01-02 04:05:06', 3)])",
    )
    .unwrap();
    db.query(
        "INSERT INTO temp_fmt VALUES (3, toDate('2024-06-15'), now64(3), [toDate('2024-06-15')], [now64(3)])",
    )
    .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut conn = pg_connect(&pg.addr);

    // Text mode: string-written and function-written rows format identically, never raw ns integers.
    let txt = pg_simple(&mut conn, "SELECT d, dt, da, dta FROM temp_fmt ORDER BY id");
    assert_eq!(txt.error_code, None, "{:?}", txt.error_msg);
    assert_eq!(
        txt.cols.iter().map(|c| c.1).collect::<Vec<_>>(),
        vec![1082, 1184, 1182, 1185],
        "expected OIDs [date, timestamptz, _date, _timestamptz]"
    );
    assert_eq!(txt.rows.len(), 3);
    for row_idx in [0usize, 1usize] {
        assert_eq!(
            cell_text(&txt.rows[row_idx][0]).as_deref(),
            Some("2000-01-01"),
            "row {row_idx} Date must format as YYYY-MM-DD"
        );
        assert_eq!(
            cell_text(&txt.rows[row_idx][1]).as_deref(),
            Some("2024-01-02 03:04:05.125+00"),
            "row {row_idx} DateTime64 must format as ISO timestamptz"
        );
        assert_eq!(
            cell_text(&txt.rows[row_idx][2]).as_deref(),
            Some("{2000-01-01,2024-01-02}"),
            "row {row_idx} Array(Date) must format elements as YYYY-MM-DD"
        );
        assert_eq!(
            cell_text(&txt.rows[row_idx][3]).as_deref(),
            Some("{\"2024-01-02 03:04:05.125+00\",\"2024-01-02 04:05:06+00\"}"),
            "row {row_idx} Array(DateTime64) must format elements as ISO timestamptz"
        );
    }
    let now_dt = cell_text(&txt.rows[2][1]).unwrap();
    assert!(
        now_dt.contains('-') && now_dt.contains(':') && now_dt.ends_with("+00"),
        "now64() DateTime64 text must be formatted timestamp, got: {now_dt}"
    );
    let now_arr = cell_text(&txt.rows[2][3]).unwrap();
    assert!(
        now_arr.starts_with("{\"") && now_arr.ends_with("+00\"}"),
        "Array(DateTime64) with now64() must be formatted timestamp array, got: {now_arr}"
    );

    // Binary mode: string-written and function-written rows produce identical binary payloads.
    let bin = pg_ext(
        &mut conn,
        "SELECT d, dt, da, dta FROM temp_fmt WHERE id IN (1, 2) ORDER BY id",
        &[],
        &[],
        &[],
        &[1, 1, 1, 1],
    );
    assert_eq!(bin.error_code, None, "{:?}", bin.error_msg);
    assert_eq!(bin.rows.len(), 2);
    assert_eq!(
        bin.rows[0], bin.rows[1],
        "string-written and function-written temporal rows must encode identically in binary"
    );
    // 2000-01-01 is PostgreSQL epoch day 0 (4 bytes of zero).
    assert_eq!(bin.rows[0][0].as_deref(), Some(&0i32.to_be_bytes()[..]));
    // Array(Date) binary header carries elem_oid = 1082 (OID_DATE).
    let da_bin = bin.rows[0][2].as_ref().unwrap();
    assert_eq!(u32::from_be_bytes(da_bin[8..12].try_into().unwrap()), 1082);
    // Array(DateTime64) binary header carries elem_oid = 1184 (OID_TIMESTAMPTZ).
    let dta_bin = bin.rows[0][3].as_ref().unwrap();
    assert_eq!(u32::from_be_bytes(dta_bin[8..12].try_into().unwrap()), 1184);

    drop(conn);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn array_membership_and_search_temporal_normalization() {
    let dir = temp_dir("array_temporal");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query(
        "CREATE TABLE temporal_arr_ops (id Int64, d Array(Date), ts Array(DateTime64(3))) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO temporal_arr_ops VALUES (1, ['2024-01-01', '2024-01-02', '2024-01-02'], ['2024-01-02 03:04:05.125', '2024-01-02 04:05:06'])",
    )
    .unwrap();
    db.query(
        "INSERT INTO temporal_arr_ops VALUES (2, [toDate('2024-01-01'), toDate('2024-01-02'), toDate('2024-01-02')], [toDateTime64('2024-01-02 03:04:05.125', 3), toDateTime64('2024-01-02 04:05:06', 3)])",
    )
    .unwrap();

    let res = db
        .query(
            "SELECT \
                id, \
                d[2] = toDate('2024-01-02'), \
                has(d, toDate('2024-01-02')), \
                has(d, toDate('2024-01-09')), \
                has(d, '2024-01-02'), \
                hasAll(d, [toDate('2024-01-01'), toDate('2024-01-02')]), \
                hasAll(d, [toDate('2024-01-01'), toDate('2024-01-09')]), \
                hasAny(d, [toDate('2024-01-09'), toDate('2024-01-02')]), \
                hasAny(d, [toDate('2024-01-09')]), \
                indexOf(d, toDate('2024-01-02')), \
                indexOf(d, '2024-01-02'), \
                indexOf(d, toDate('2024-01-09')), \
                countEqual(d, toDate('2024-01-02')), \
                countEqual(d, '2024-01-02'), \
                countEqual(d, toDate('2024-01-09')), \
                has(ts, toDateTime64('2024-01-02 03:04:05.125', 3)), \
                has(ts, '2024-01-02T03:04:05.125Z'), \
                indexOf(ts, toDateTime64('2024-01-02 03:04:05.125', 3)), \
                countEqual(ts, toDateTime64('2024-01-02 03:04:05.125', 3)) \
             FROM temporal_arr_ops ORDER BY id",
        )
        .unwrap();
    assert_eq!(res.rows.len(), 2);
    for (idx, row) in res.rows.iter().enumerate() {
        let id = (idx + 1) as i64;
        assert_eq!(
            row,
            &vec![
                JsonValue::Int(id),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Int(2),
                JsonValue::Int(2),
                JsonValue::Int(0),
                JsonValue::Int(2),
                JsonValue::Int(2),
                JsonValue::Int(0),
                JsonValue::Bool(true),
                JsonValue::Bool(true),
                JsonValue::Int(1),
                JsonValue::Int(1),
            ],
            "temporal array ops mismatch on row id={id}"
        );
    }

    let where_rows = db
        .query("SELECT id FROM temporal_arr_ops WHERE has(d, toDate('2024-01-02')) ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(
        where_rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_ieee_float_row(row: &[JsonValue], expected: &[f64], ctx: &str) {
    assert_eq!(row.len(), expected.len(), "{ctx}: row width mismatch");
    for (i, (got, &exp)) in row.iter().zip(expected.iter()).enumerate() {
        match got {
            JsonValue::Float(f) => {
                if exp.is_nan() {
                    assert!(f.is_nan(), "{ctx} col {i}: expected NaN, got {f}");
                } else {
                    assert_eq!(*f, exp, "{ctx} col {i}: expected {exp}, got {f}");
                }
            }
            other => panic!("{ctx} col {i}: expected IEEE Float({exp}), got {other:?}"),
        }
    }
}

#[test]
fn ieee_float_specials_persistence_reopen_and_copy_roundtrip() {
    let dir = temp_dir("ieee_floats");
    let exports_dir = dir.join("exports");
    std::fs::create_dir_all(&exports_dir).unwrap();
    let make_cfg = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.copy_allowed_dir = Some(exports_dir.clone());
        cfg
    };

    {
        let db = TrajectDb::open(make_cfg()).unwrap();
        db.query(
            "CREATE TABLE t (id INT PRIMARY KEY, x FLOAT NOT NULL, y DOUBLE, k FLOAT)",
        )
        .unwrap();
        db.query("INSERT INTO t VALUES (1, 'NaN', 'Infinity', 'NaN'), (2, '-Infinity', '-inf', 1.0)")
            .unwrap();

        let rows = db.query("SELECT x, y, k FROM t ORDER BY id").unwrap().rows;
        assert_eq!(rows.len(), 2);
        assert_ieee_float_row(&rows[0], &[f64::NAN, f64::INFINITY, f64::NAN], "rel before reopen row 0");
        assert_ieee_float_row(&rows[1], &[f64::NEG_INFINITY, f64::NEG_INFINITY, 1.0], "rel before reopen row 1");

        // NaN / ±Infinity FLOAT primary keys persist and reject duplicate NaN.
        db.query("CREATE TABLE fp (k FLOAT PRIMARY KEY, tag TEXT)")
            .unwrap();
        db.query("INSERT INTO fp VALUES ('NaN', 'n'), ('Infinity', 'p'), ('-Infinity', 'm')")
            .unwrap();
        assert!(
            db.query("INSERT INTO fp VALUES ('NaN', 'dup')").is_err(),
            "duplicate NaN FLOAT primary key must be rejected"
        );

        // MergeTree Float64 with NaN / ±Infinity.
        db.query(
            "CREATE TABLE mt_f (id Int64, x Float64, y Float64) ENGINE = MergeTree ORDER BY id",
        )
        .unwrap();
        db.query("INSERT INTO mt_f VALUES (1, 'NaN', 'Infinity'), (2, '-Infinity', 1.5)")
            .unwrap();
        let mt_rows = db.query("SELECT x, y FROM mt_f ORDER BY id").unwrap().rows;
        assert_ieee_float_row(&mt_rows[0], &[f64::NAN, f64::INFINITY], "mt before reopen row 0");
        assert_ieee_float_row(&mt_rows[1], &[f64::NEG_INFINITY, 1.5], "mt before reopen row 1");
    }

    // Reopen the same directory and confirm every IEEE special survived persistence.
    let db = TrajectDb::open(make_cfg()).unwrap();
    let reopened = db.query("SELECT x, y, k FROM t ORDER BY id").unwrap().rows;
    assert_eq!(reopened.len(), 2);
    assert_ieee_float_row(&reopened[0], &[f64::NAN, f64::INFINITY, f64::NAN], "rel after reopen row 0");
    assert_ieee_float_row(&reopened[1], &[f64::NEG_INFINITY, f64::NEG_INFINITY, 1.0], "rel after reopen row 1");

    let fp_rows = db.query("SELECT tag, k FROM fp ORDER BY tag").unwrap().rows;
    assert_eq!(fp_rows.len(), 3);
    assert_ieee_float_row(&fp_rows[0][1..], &[f64::NEG_INFINITY], "fp -Inf");
    assert_ieee_float_row(&fp_rows[1][1..], &[f64::NAN], "fp NaN");
    assert_ieee_float_row(&fp_rows[2][1..], &[f64::INFINITY], "fp +Inf");

    let mt_reopened = db.query("SELECT x, y FROM mt_f ORDER BY id").unwrap().rows;
    assert_ieee_float_row(&mt_reopened[0], &[f64::NAN, f64::INFINITY], "mt after reopen row 0");
    assert_ieee_float_row(&mt_reopened[1], &[f64::NEG_INFINITY, 1.5], "mt after reopen row 1");

    // COPY FROM direct CSV and TSV with NaN, inf, -Infinity into relational table.
    let csv_in = exports_dir.join("float_in.csv");
    std::fs::write(&csv_in, "id,x,y,k\n1,NaN,inf,NaN\n2,-Infinity,-inf,2.5\n").unwrap();
    let tsv_in = exports_dir.join("float_in.tsv");
    std::fs::write(&tsv_in, "id\tx\ty\tk\n1\tNaN\tinf\tNaN\n2\t-Infinity\t-inf\t2.5\n").unwrap();
    for (tbl, fmt, path) in [
        ("t_csv_in", "CSV", &csv_in),
        ("t_tsv_in", "TSV", &tsv_in),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (id INT PRIMARY KEY, x FLOAT NOT NULL, y DOUBLE, k FLOAT)"
        ))
        .unwrap();
        db.query(&format!("COPY {tbl} FROM '{}' (FORMAT {fmt})", path.display()))
            .unwrap();
        let rows = db
            .query(&format!("SELECT x, y, k FROM {tbl} ORDER BY id"))
            .unwrap()
            .rows;
        assert_ieee_float_row(&rows[0], &[f64::NAN, f64::INFINITY, f64::NAN], &format!("{tbl} row 0"));
        assert_ieee_float_row(&rows[1], &[f64::NEG_INFINITY, f64::NEG_INFINITY, 2.5], &format!("{tbl} row 1"));
    }

    // COPY TO -> COPY FROM round-trip in CSV, TSV, and JSONL for both relational FLOAT/DOUBLE
    // and MergeTree Float64 tables.
    for (fmt, ext) in [("CSV", "csv"), ("TSV", "tsv"), ("JSONL", "jsonl")] {
        let rel_file = exports_dir.join(format!("rel_ieee.{ext}"));
        let rel_dst = format!("rel_ieee_dst_{ext}");
        db.query(&format!(
            "CREATE TABLE {rel_dst} (id INT PRIMARY KEY, x FLOAT NOT NULL, y DOUBLE, k FLOAT)"
        ))
        .unwrap();
        db.query(&format!("COPY t TO '{}' (FORMAT {fmt})", rel_file.display()))
            .unwrap();
        db.query(&format!("COPY {rel_dst} FROM '{}' (FORMAT {fmt})", rel_file.display()))
            .unwrap();
        let rows = db
            .query(&format!("SELECT x, y, k FROM {rel_dst} ORDER BY id"))
            .unwrap()
            .rows;
        assert_ieee_float_row(&rows[0], &[f64::NAN, f64::INFINITY, f64::NAN], &format!("rel {fmt} rt row 0"));
        assert_ieee_float_row(&rows[1], &[f64::NEG_INFINITY, f64::NEG_INFINITY, 1.0], &format!("rel {fmt} rt row 1"));

        let mt_file = exports_dir.join(format!("mt_ieee.{ext}"));
        let mt_dst = format!("mt_ieee_dst_{ext}");
        db.query(&format!(
            "CREATE TABLE {mt_dst} (id Int64, x Float64, y Float64) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("COPY mt_f TO '{}' (FORMAT {fmt})", mt_file.display()))
            .unwrap();
        db.query(&format!("COPY {mt_dst} FROM '{}' (FORMAT {fmt})", mt_file.display()))
            .unwrap();
        let mt_rt = db
            .query(&format!("SELECT x, y FROM {mt_dst} ORDER BY id"))
            .unwrap()
            .rows;
        assert_ieee_float_row(&mt_rt[0], &[f64::NAN, f64::INFINITY], &format!("mt {fmt} rt row 0"));
        assert_ieee_float_row(&mt_rt[1], &[f64::NEG_INFINITY, 1.5], &format!("mt {fmt} rt row 1"));
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exact_numeric_and_mergetree_decimal_copy_roundtrip() {
    let dir = temp_dir("exact_numeric_copy");
    let exports_dir = dir.join("exports");
    std::fs::create_dir_all(&exports_dir).unwrap();
    let mut cfg = DbConfig::new(&dir);
    cfg.copy_allowed_dir = Some(exports_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    let csv_in = exports_dir.join("num_in.csv");
    std::fs::write(&csv_in, "id,a\n1,9007199254740993\n2,12345678901234567.25\n").unwrap();
    let tsv_in = exports_dir.join("num_in.tsv");
    std::fs::write(&tsv_in, "id\ta\n1\t9007199254740993\n2\t12345678901234567.25\n").unwrap();

    let expected = vec![
        vec![JsonValue::Int(1), JsonValue::Int(9_007_199_254_740_993)],
        vec![
            JsonValue::Int(2),
            JsonValue::String("12345678901234567.25".into()),
        ],
    ];

    // Load relational NUMERIC and MergeTree Decimal(38,2) via CSV and TSV COPY FROM.
    for (fmt, path, rel_tbl, mt_tbl) in [
        ("CSV", &csv_in, "rel_num_csv", "mt_dec_csv"),
        ("TSV", &tsv_in, "rel_num_tsv", "mt_dec_tsv"),
    ] {
        db.query(&format!("CREATE TABLE {rel_tbl} (id INT PRIMARY KEY, a NUMERIC)"))
            .unwrap();
        db.query(&format!("COPY {rel_tbl} FROM '{}' (FORMAT {fmt})", path.display()))
            .unwrap();
        assert_eq!(
            db.query(&format!("SELECT id, a FROM {rel_tbl} ORDER BY id"))
                .unwrap()
                .rows,
            expected,
            "relational NUMERIC {fmt} COPY FROM lost precision"
        );

        db.query(&format!(
            "CREATE TABLE {mt_tbl} (id Int64, a Decimal(38, 2)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("COPY {mt_tbl} FROM '{}' (FORMAT {fmt})", path.display()))
            .unwrap();
        assert_eq!(
            db.query(&format!("SELECT id, a FROM {mt_tbl} ORDER BY id"))
                .unwrap()
                .rows,
            expected,
            "MergeTree Decimal(38,2) {fmt} COPY FROM lost precision"
        );
    }

    // COPY TO -> COPY FROM round-trip in CSV, TSV, and JSONL for both relational NUMERIC
    // and MergeTree Decimal(38,2).
    for (fmt, ext) in [("CSV", "csv"), ("TSV", "tsv"), ("JSONL", "jsonl")] {
        let rel_out = exports_dir.join(format!("rel_num_rt.{ext}"));
        let rel_dst = format!("rel_num_rt_{ext}");
        db.query(&format!("CREATE TABLE {rel_dst} (id INT PRIMARY KEY, a NUMERIC)"))
            .unwrap();
        db.query(&format!("COPY rel_num_csv TO '{}' (FORMAT {fmt})", rel_out.display()))
            .unwrap();
        db.query(&format!("COPY {rel_dst} FROM '{}' (FORMAT {fmt})", rel_out.display()))
            .unwrap();
        assert_eq!(
            db.query(&format!("SELECT id, a FROM {rel_dst} ORDER BY id"))
                .unwrap()
                .rows,
            expected,
            "relational NUMERIC {fmt} round-trip mismatch"
        );

        let mt_out = exports_dir.join(format!("mt_dec_rt.{ext}"));
        let mt_dst = format!("mt_dec_rt_{ext}");
        db.query(&format!(
            "CREATE TABLE {mt_dst} (id Int64, a Decimal(38, 2)) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!("COPY mt_dec_csv TO '{}' (FORMAT {fmt})", mt_out.display()))
            .unwrap();
        db.query(&format!("COPY {mt_dst} FROM '{}' (FORMAT {fmt})", mt_out.display()))
            .unwrap();
        assert_eq!(
            db.query(&format!("SELECT id, a FROM {mt_dst} ORDER BY id"))
                .unwrap()
                .rows,
            expected,
            "MergeTree Decimal(38,2) {fmt} round-trip mismatch"
        );
    }

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_constraint_violations_return_sqlstate_23505_and_23502() {
    use trajectdb::error::DbError;
    use trajectdb::server::pgwire::pg_sqlstate;

    let dir = temp_dir("constraint_sqlstates");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let server = spawn_pgwire_server_with_config(
        db.clone(),
        PgWireConfig::new("127.0.0.1:0"),
    )
    .unwrap();
    let addr = server.addr.clone();

    let mut s1 = pg_connect(&addr);
    let mut s2 = pg_connect(&addr);

    // Positive control: table creation and unique non-null insert succeed.
    let r = pg_simple(
        &mut s1,
        "CREATE TABLE claims (id INT PRIMARY KEY, owner TEXT NOT NULL)",
    );
    assert!(r.error_code.is_none(), "create table failed: {:?}", r.error_msg);
    let r = pg_simple(&mut s1, "INSERT INTO claims VALUES (1, 'a')");
    assert!(r.error_code.is_none(), "initial insert failed: {:?}", r.error_msg);

    // Direct duplicate primary key -> 23505 (unique_violation).
    let dup = pg_simple(&mut s1, "INSERT INTO claims VALUES (1, 'b')");
    assert_eq!(
        dup.error_code.as_deref(),
        Some("23505"),
        "duplicate PK INSERT must report SQLSTATE 23505, got {:?} ({:?})",
        dup.error_code,
        dup.error_msg
    );

    // Concurrent transaction race refused at COMMIT -> 23505.
    assert!(pg_simple(&mut s1, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s1, "INSERT INTO claims VALUES (2, 'worker1')").error_code.is_none());
    assert!(pg_simple(&mut s2, "INSERT INTO claims VALUES (2, 'worker2')").error_code.is_none());
    let c1 = pg_simple(&mut s1, "COMMIT");
    assert!(c1.error_code.is_none(), "winner COMMIT failed: {:?}", c1.error_msg);
    let c2 = pg_simple(&mut s2, "COMMIT");
    assert_eq!(
        c2.error_code.as_deref(),
        Some("23505"),
        "losing COMMIT on duplicate PK must report SQLSTATE 23505, got {:?} ({:?})",
        c2.error_code,
        c2.error_msg
    );
    let _ = pg_simple(&mut s2, "ROLLBACK");

    // Concurrent transaction race refused at COMMIT AND CHAIN -> 23505.
    assert!(pg_simple(&mut s1, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s1, "INSERT INTO claims VALUES (20, 'w1')").error_code.is_none());
    assert!(pg_simple(&mut s2, "INSERT INTO claims VALUES (20, 'w2')").error_code.is_none());
    assert!(pg_simple(&mut s1, "COMMIT").error_code.is_none());
    let c2_chain = pg_simple(&mut s2, "COMMIT AND CHAIN");
    assert_eq!(
        c2_chain.error_code.as_deref(),
        Some("23505"),
        "losing COMMIT AND CHAIN on duplicate PK must report SQLSTATE 23505, got {:?} ({:?})",
        c2_chain.error_code,
        c2_chain.error_msg
    );
    let _ = pg_simple(&mut s2, "ROLLBACK");

    // Real concurrent write conflict (target row deleted before COMMIT) -> 40001 (serialization_failure),
    // NOT 42000, on both COMMIT and COMMIT AND CHAIN so drivers keep retrying.
    assert!(pg_simple(&mut s1, "INSERT INTO claims VALUES (30, 'initial')").error_code.is_none());
    assert!(pg_simple(&mut s1, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "UPDATE claims SET owner = 'tx2' WHERE id = 30").error_code.is_none());
    assert!(pg_simple(&mut s1, "DELETE FROM claims WHERE id = 30").error_code.is_none());
    assert!(pg_simple(&mut s1, "COMMIT").error_code.is_none());
    let conflict_commit = pg_simple(&mut s2, "COMMIT");
    assert_eq!(
        conflict_commit.error_code.as_deref(),
        Some("40001"),
        "real write conflict at COMMIT must report SQLSTATE 40001, got {:?} ({:?})",
        conflict_commit.error_code,
        conflict_commit.error_msg
    );
    let _ = pg_simple(&mut s2, "ROLLBACK");

    assert!(pg_simple(&mut s1, "INSERT INTO claims VALUES (31, 'initial')").error_code.is_none());
    assert!(pg_simple(&mut s1, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "BEGIN").error_code.is_none());
    assert!(pg_simple(&mut s2, "UPDATE claims SET owner = 'tx2' WHERE id = 31").error_code.is_none());
    assert!(pg_simple(&mut s1, "DELETE FROM claims WHERE id = 31").error_code.is_none());
    assert!(pg_simple(&mut s1, "COMMIT").error_code.is_none());
    let conflict_chain = pg_simple(&mut s2, "COMMIT AND CHAIN");
    assert_eq!(
        conflict_chain.error_code.as_deref(),
        Some("40001"),
        "real write conflict at COMMIT AND CHAIN must report SQLSTATE 40001, got {:?} ({:?})",
        conflict_chain.error_code,
        conflict_chain.error_msg
    );
    let _ = pg_simple(&mut s2, "ROLLBACK");

    // NOT NULL violations on relational columns and PK -> 23502 (not_null_violation).
    let nn1 = pg_simple(&mut s1, "INSERT INTO claims VALUES (3, NULL)");
    assert_eq!(
        nn1.error_code.as_deref(),
        Some("23502"),
        "NOT NULL column violation must report SQLSTATE 23502, got {:?} ({:?})",
        nn1.error_code,
        nn1.error_msg
    );
    let nn2 = pg_simple(&mut s1, "INSERT INTO claims VALUES (NULL, 'c')");
    assert_eq!(
        nn2.error_code.as_deref(),
        Some("23502"),
        "NULL primary key violation must report SQLSTATE 23502, got {:?} ({:?})",
        nn2.error_code,
        nn2.error_msg
    );

    // Non-Nullable MergeTree float column NULL refusal -> 23502.
    let r = pg_simple(
        &mut s1,
        "CREATE TABLE mt_nn_sqlstate (id Int64, x Float64) ENGINE = MergeTree ORDER BY id",
    );
    assert!(r.error_code.is_none(), "create MergeTree failed: {:?}", r.error_msg);
    let nn_mt = pg_simple(&mut s1, "INSERT INTO mt_nn_sqlstate VALUES (1, NULL)");
    assert_eq!(
        nn_mt.error_code.as_deref(),
        Some("23502"),
        "non-Nullable MergeTree NULL insert must report SQLSTATE 23502, got {:?} ({:?})",
        nn_mt.error_code,
        nn_mt.error_msg
    );

    // Relayed coordinator / shard / Multi-Raft constraint errors preserve 23505 and 23502,
    // while unrelated identifier text stays 42000.
    for (err, expected) in [
        (
            DbError::InvalidArgument(
                r#"shard query HTTP 400: {"error":"Invalid argument: UNIQUE / PRIMARY KEY constraint violated on 'claims.id' = 1"}"#.into(),
            ),
            "23505",
        ),
        (
            DbError::InvalidArgument(
                r#"{"error":"Invalid argument: UNIQUE / PRIMARY KEY constraint violated on 'claims.id' = 1"}"#.into(),
            ),
            "23505",
        ),
        (
            DbError::InvalidArgument(
                "Multi-Raft quorum write failed for shard 0: Invalid argument: UNIQUE / PRIMARY KEY constraint violated on 'claims.id' = 1".into(),
            ),
            "23505",
        ),
        (
            DbError::InvalidArgument(
                r#"shard query HTTP 400: {"error":"Invalid argument: NOT NULL / PRIMARY KEY constraint violated on 'claims.owner'"}"#.into(),
            ),
            "23502",
        ),
        (
            DbError::InvalidArgument(
                r#"{"error":"Invalid argument: cannot insert NULL into non-Nullable column 'x' of type Float64"}"#.into(),
            ),
            "23502",
        ),
        (
            DbError::InvalidArgument(
                r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: Code: 62. DB::Exception: Invalid argument: UNIQUE / PRIMARY KEY constraint violated on 'claims.id' = 1\n","shard_id":0}],"message":"m","partial_commit":false}"#.into(),
            ),
            "23505",
        ),
        (
            DbError::InvalidArgument(
                r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: UNIQUE / PRIMARY KEY constraint violated on 'claims.id' = 1","shard_id":0}],"message":"m","partial_commit":false}"#.into(),
            ),
            "23505",
        ),
        (
            DbError::InvalidArgument(
                r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: Code: 62. DB::Exception: Invalid argument: NOT NULL / PRIMARY KEY constraint violated on 'claims.owner'\n","shard_id":0}],"message":"m","partial_commit":false}"#.into(),
            ),
            "23502",
        ),
        (
            DbError::InvalidArgument(
                r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: Code: 62. DB::Exception: Invalid argument: cannot insert NULL into non-Nullable column 'x' of type Float64\n","shard_id":0}],"message":"m","partial_commit":false}"#.into(),
            ),
            "23502",
        ),
        (
            DbError::InvalidArgument(
                r#"{"code":62,"committed_shards":[],"error":"shard_insert_failure","failed_shards":[{"error":"HTTP 400: cannot insert NULL into non-Nullable column 'x' of type Float64","shard_id":0}],"message":"m","partial_commit":false}"#.into(),
            ),
            "23502",
        ),
        (
            DbError::InvalidArgument(
                "serialization conflict on 'claims': target row was concurrently deleted before COMMIT".into(),
            ),
            "40001",
        ),
        (
            DbError::InvalidArgument(
                r#"shard query HTTP 409: {"error":"Conflict: concurrent write conflict"}"#.into(),
            ),
            "40001",
        ),
        (
            DbError::QueryExec(
                "unknown column 'UNIQUE / PRIMARY KEY constraint violated on claims.id'".into(),
            ),
            "42000",
        ),
    ] {
        assert_eq!(pg_sqlstate(&err, false), expected, "{err}");
    }

    // Live coordinator + shard relay: constraint violations through CoordinatorClickHouseHandler
    // (the same path used by coordinator PGwire) must preserve 23505 and 23502, never 42000.
    {
        use trajectdb::cluster::coordinator::{
            parse_shard_spec, spawn_coordinator_with_config, CoordinatorClickHouseHandler,
            CoordinatorConfig,
        };
        use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
        use trajectdb::server::http::spawn_server;

        let cdir = temp_dir("constraint_sqlstates_coord");
        let shard_db = TrajectDb::open(DbConfig::new(cdir.join("shard0"))).unwrap();
        let shard_srv = spawn_server(shard_db.clone(), "127.0.0.1:0", 2).unwrap();
        let ring = parse_shard_spec(&format!("0=http://{}", shard_srv.addr)).unwrap();
        let coord =
            spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
        let handler = CoordinatorClickHouseHandler::new(coord.state().clone());
        let principal = handler.authenticate(None).unwrap();

        // 1. Custom MergeTree table via JSONEachRow routed write (`failed_shards` + ClickHouse
        //    `Code: 62. DB::Exception:` body) -> must preserve 23502 instead of 42000.
        handler
            .execute_query(
                "CREATE TABLE coord_mt_nn (id Int64, x Float64) ENGINE = MergeTree ORDER BY id",
                &principal,
            )
            .unwrap();
        let mt_nn_err = handler
            .execute_query("INSERT INTO coord_mt_nn VALUES (1, NULL)", &principal)
            .expect_err("non-Nullable MergeTree NULL through coordinator must fail");
        assert_eq!(
            pg_sqlstate(&mt_nn_err, false),
            "23502",
            "coordinator-relayed non-Nullable MergeTree NULL must map to 23502, got {mt_nn_err}"
        );

        // 2. Relational table via routed SQL (`POST /api/v1/query`) & scatter-gather UPDATE:
        //    duplicate PK -> 23505 and NOT NULL -> 23502.
        handler
            .execute_query(
                "CREATE TABLE coord_claims (id INT PRIMARY KEY, owner TEXT NOT NULL)",
                &principal,
            )
            .unwrap();
        handler
            .execute_query("INSERT INTO coord_claims VALUES (1, concat('a', ''))", &principal)
            .unwrap();
        handler
            .execute_query("INSERT INTO coord_claims VALUES (2, concat('b', ''))", &principal)
            .unwrap();

        let dup_ins_err = handler
            .execute_query("INSERT INTO coord_claims VALUES (1, concat('c', ''))", &principal)
            .expect_err("duplicate PK INSERT through coordinator must fail");
        assert_eq!(
            pg_sqlstate(&dup_ins_err, false),
            "23505",
            "coordinator-relayed duplicate PK INSERT must map to 23505, got {dup_ins_err}"
        );

        let dup_upd_err = handler
            .execute_query("UPDATE coord_claims SET id = 1 WHERE id = 2", &principal)
            .expect_err("duplicate PK UPDATE through coordinator must fail");
        assert_eq!(
            pg_sqlstate(&dup_upd_err, false),
            "23505",
            "coordinator-relayed duplicate PK UPDATE must map to 23505, got {dup_upd_err}"
        );

        let nn_upd_err = handler
            .execute_query("UPDATE coord_claims SET owner = NULL WHERE id = 1", &principal)
            .expect_err("NOT NULL UPDATE through coordinator must fail");
        assert_eq!(
            pg_sqlstate(&nn_upd_err, false),
            "23502",
            "coordinator-relayed NOT NULL UPDATE must map to 23502, got {nn_upd_err}"
        );

        coord.stop();
        shard_srv.stop();
        drop(shard_db);
        let _ = std::fs::remove_dir_all(&cdir);
    }

    drop(s1);
    drop(s2);
    drop(server);
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
