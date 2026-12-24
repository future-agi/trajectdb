//! End-to-end tests for backtick-quoted (ClickHouse style) reserved SQL keyword
//! identifiers across CREATE TABLE, INSERT, SELECT, WHERE, GROUP BY, HAVING,
//! ORDER BY, LIMIT BY, UPDATE, ALTER TABLE, PGwire, ClickHouse Native TCP
//! (both MergeTree custom tables and legacy relational UserTables), and the
//! 2-shard distributed coordinator (Dremel MapReduce and hidden ORDER BY
//! projection), while preserving double-quoted strings as string literals per
//! the v1.12.0 SQL contract.

use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::pgwire::spawn_pgwire_server;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_quoted_kw_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn backtick_quoted_keyword_columns_round_trip() {
    let g = DirGuard(temp_dir("round_trip"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. CREATE TABLE with backtick-quoted reserved SQL keywords as column names.
    db.query(
        "CREATE TABLE kw_bt ( \
            `order` Int64, \
            `group` String, \
            `from` Int64, \
            `select` String, \
            `where` Int64, \
            `having` Int64, \
            `limit` Int64, \
            `index` Int64, \
            `primary` String, \
            `null` Int64, \
            `true` Int64, \
            `false` Int64, \
            `case` Int64, \
            `end` Int64, \
            `desc` Int64, \
            `asc` Int64 \
        ) ENGINE = MergeTree ORDER BY (`order`, `group`)",
    )
    .unwrap();

    // 2. INSERT with backtick-quoted column list.
    db.query(
        "INSERT INTO kw_bt \
         (`order`, `group`, `from`, `select`, `where`, `having`, `limit`, `index`, `primary`, `null`, `true`, `false`, `case`, `end`, `desc`, `asc`) \
         VALUES \
         (10, 'alpha', 100, 's1', 1, 2, 3, 4, 'p1', 5, 6, 7, 8, 9, 20, 30), \
         (20, 'alpha', 200, 's2', 11, 12, 13, 14, 'p2', 15, 16, 17, 18, 19, 21, 31), \
         (30, 'beta', 300, 's3', 21, 22, 23, 24, 'p3', 25, 26, 27, 28, 29, 22, 32)",
    )
    .unwrap();

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.custom_tables().flush_all().unwrap();
        }

        // 3. SELECT with backtick-quoted keyword columns + ORDER BY + WHERE.
        let r_bt = db
            .query(
                "SELECT `order`, `group`, `from`, `null`, `true`, `false`, `case`, `end`, `order` - 1 AS `where` \
                 FROM kw_bt \
                 WHERE `from` >= 100 AND `null` >= 5 \
                 ORDER BY `order` DESC",
            )
            .unwrap();
        assert_eq!(r_bt.rows.len(), 3, "{phase}: backtick SELECT row count");
        assert_eq!(r_bt.rows[0][0].as_i64(), Some(30), "{phase}: backtick order[0]");
        assert_eq!(r_bt.rows[0][1].as_str(), Some("beta"), "{phase}: backtick group[0]");
        assert_eq!(r_bt.rows[0][2].as_i64(), Some(300), "{phase}: backtick from[0]");
        assert_eq!(r_bt.rows[0][3].as_i64(), Some(25), "{phase}: backtick null col[0]");
        assert_eq!(r_bt.rows[0][4].as_i64(), Some(26), "{phase}: backtick true col[0]");
        assert_eq!(r_bt.rows[0][5].as_i64(), Some(27), "{phase}: backtick false col[0]");
        assert_eq!(r_bt.rows[0][6].as_i64(), Some(28), "{phase}: backtick case col[0]");
        assert_eq!(r_bt.rows[0][7].as_i64(), Some(29), "{phase}: backtick end col[0]");
        assert_eq!(r_bt.rows[0][8].as_i64(), Some(29), "{phase}: backtick expr order - 1");

        // 4. GROUP BY + HAVING + ORDER BY with backtick-quoted keywords.
        let r_grp = db
            .query(
                "SELECT `group`, SUM(`from`) AS total_from, COUNT(`order`) AS cnt \
                 FROM kw_bt \
                 GROUP BY `group` \
                 HAVING SUM(`from`) >= 300 \
                 ORDER BY `group` ASC",
            )
            .unwrap();
        assert_eq!(r_grp.rows.len(), 2, "{phase}: GROUP BY row count");
        assert_eq!(r_grp.rows[0][0].as_str(), Some("alpha"));
        assert_eq!(r_grp.rows[0][1].as_i64(), Some(300));
        assert_eq!(r_grp.rows[0][2].as_i64(), Some(2));
        assert_eq!(r_grp.rows[1][0].as_str(), Some("beta"));
        assert_eq!(r_grp.rows[1][1].as_i64(), Some(300));
        assert_eq!(r_grp.rows[1][2].as_i64(), Some(1));

        // 5. Qualified table references and LIMIT 1 BY `group`.
        let r_qual = db
            .query(
                "SELECT t.`order`, t.`group`, t.`desc` \
                 FROM kw_bt AS t \
                 ORDER BY t.`desc` DESC \
                 LIMIT 1 BY t.`group`",
            )
            .unwrap();
        assert_eq!(r_qual.rows.len(), 2, "{phase}: LIMIT 1 BY group");
        assert_eq!(r_qual.rows[0][0].as_i64(), Some(30));
        assert_eq!(r_qual.rows[1][0].as_i64(), Some(20));

        let r_quoted_alias = db
            .query(
                "SELECT `select`.`order`, `select`.`from` \
                 FROM kw_bt AS `select` \
                 WHERE `select`.`order` = 20",
            )
            .unwrap();
        assert_eq!(r_quoted_alias.rows.len(), 1, "{phase}: quoted table alias");
        assert_eq!(r_quoted_alias.rows[0][0].as_i64(), Some(20));
        assert_eq!(r_quoted_alias.rows[0][1].as_i64(), Some(200));
    }

    // 6. UPDATE SET with backtick-quoted keyword columns.
    db.query("UPDATE kw_bt SET `from` = 150 WHERE `order` = 10")
        .unwrap();
    let r_upd = db
        .query("SELECT `order`, `from` FROM kw_bt ORDER BY `order` ASC")
        .unwrap();
    assert_eq!(r_upd.rows.len(), 3);
    assert_eq!(r_upd.rows[0][1].as_i64(), Some(150));
    assert_eq!(r_upd.rows[1][1].as_i64(), Some(200));
    assert_eq!(r_upd.rows[2][1].as_i64(), Some(300));

    // 7. ALTER TABLE ADD / RENAME / DROP with backtick-quoted keyword columns.
    db.query("ALTER TABLE kw_bt ADD COLUMN `default` Int64 DEFAULT 42")
        .unwrap();
    let r_alt = db
        .query("SELECT `order`, `default` FROM kw_bt WHERE `order` = 10")
        .unwrap();
    assert_eq!(r_alt.rows.len(), 1);
    assert_eq!(r_alt.rows[0][1].as_i64(), Some(42));
    db.query("ALTER TABLE kw_bt RENAME COLUMN `default` TO `values`")
        .unwrap();
    let r_ren = db
        .query("SELECT `order`, `values` FROM kw_bt WHERE `order` = 10")
        .unwrap();
    assert_eq!(r_ren.rows.len(), 1);
    assert_eq!(r_ren.rows[0][1].as_i64(), Some(42));
    db.query("ALTER TABLE kw_bt DROP COLUMN `values`").unwrap();
}

#[test]
fn double_quoted_strings_remain_literals_while_backticks_quote_keywords() {
    let g = DirGuard(temp_dir("dq_literal"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE TABLE `select` (`order` Int64, `group` String, status String) \
         ENGINE = MergeTree ORDER BY (`order`, `group`)",
    )
    .unwrap();
    db.query(
        "INSERT INTO `select` (`order`, `group`, status) VALUES (1, 'x', 'ERROR'), (2, 'y', 'OK')",
    )
    .unwrap();

    // Preserves v1.12.0 contract: double-quoted text is a string literal (e.g. stored views/MVs).
    let res = db
        .query(
            "SELECT \"order\" AS lit, `order`, `group` FROM `select` \
             WHERE status = \"ERROR\"",
        )
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0].as_str(), Some("order"));
    assert_eq!(res.rows[0][1].as_i64(), Some(1));
    assert_eq!(res.rows[0][2].as_str(), Some("x"));

    // Matches the CI-executed docs example contract on system.one.
    let sys = db
        .query("SELECT \"dummy\" AS literal_name, `dummy` AS actual FROM system.one")
        .unwrap();
    assert_eq!(sys.rows.len(), 1);
    assert_eq!(sys.rows[0][0].as_str(), Some("dummy"));
}

// ═══════════════════════════════════════════════════════════════════════════
// PGwire e2e: backtick keyword identifiers + double-quoted string literals
// ═══════════════════════════════════════════════════════════════════════════

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
    stream.flush().unwrap();
}

fn pg_read_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read pg msg hdr");
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).expect("read pg payload");
        }
        msgs.push((tag, payload));
        if tag == b'Z' {
            break;
        }
    }
    msgs
}

fn pg_startup(stream: &mut TcpStream) {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0default\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
    let msgs = pg_read_until_ready(stream);
    assert!(
        !msgs.iter().any(|(t, _)| *t == b'E'),
        "PGwire startup failed: {msgs:?}"
    );
}

fn pg_parse_row_description(payload: &[u8]) -> Vec<String> {
    let n_cols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2;
    let mut names = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .expect("nul-terminated col name");
        names.push(String::from_utf8(payload[pos..pos + end].to_vec()).unwrap());
        pos += end + 1 + 18; // nul + table_oid(4)+col_attr(2)+type_oid(4)+type_len(2)+typmod(4)+fmt(2)
    }
    names
}

fn pg_parse_data_row(payload: &[u8]) -> Vec<Option<String>> {
    let n_cols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2;
    let mut cols = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let len = i32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            cols.push(None);
        } else {
            let l = len as usize;
            cols.push(Some(
                String::from_utf8(payload[pos..pos + l].to_vec()).unwrap(),
            ));
            pos += l;
        }
    }
    cols
}

fn pg_simple_query(stream: &mut TcpStream, sql: &str) -> (Vec<String>, Vec<Vec<Option<String>>>) {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    pg_write_msg(stream, b'Q', &payload);
    let msgs = pg_read_until_ready(stream);
    if let Some((_, err)) = msgs.iter().find(|(t, _)| *t == b'E') {
        panic!("PGwire query failed for `{sql}`: {}", String::from_utf8_lossy(err));
    }
    let cols = msgs
        .iter()
        .find(|(t, _)| *t == b'T')
        .map(|(_, p)| pg_parse_row_description(p))
        .unwrap_or_default();
    let rows = msgs
        .iter()
        .filter(|(t, _)| *t == b'D')
        .map(|(_, p)| pg_parse_data_row(p))
        .collect();
    (cols, rows)
}

fn pg_extended_describe_and_exec(
    stream: &mut TcpStream,
    sql: &str,
) -> (Vec<String>, Vec<Vec<Option<String>>>) {
    // Parse (unnamed)
    let mut parse = vec![0u8];
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);
    // Describe Statement (unnamed) -> exercises describe_statement_columns
    pg_write_msg(stream, b'D', b"S\0");
    // Bind (unnamed -> unnamed, 0 params, text result)
    let mut bind = vec![0u8, 0u8];
    bind.extend_from_slice(&0u16.to_be_bytes()); // param fmts
    bind.extend_from_slice(&0u16.to_be_bytes()); // param vals
    bind.extend_from_slice(&0u16.to_be_bytes()); // result fmts
    pg_write_msg(stream, b'B', &bind);
    // Execute unlimited
    let mut exec = vec![0u8];
    exec.extend_from_slice(&0u32.to_be_bytes());
    pg_write_msg(stream, b'E', &exec);
    // Sync
    pg_write_msg(stream, b'S', &[]);

    let msgs = pg_read_until_ready(stream);
    if let Some((_, err)) = msgs.iter().find(|(t, _)| *t == b'E') {
        panic!(
            "PGwire extended query failed for `{sql}`: {}",
            String::from_utf8_lossy(err)
        );
    }
    let cols = msgs
        .iter()
        .find(|(t, _)| *t == b'T')
        .map(|(_, p)| pg_parse_row_description(p))
        .unwrap_or_default();
    let rows = msgs
        .iter()
        .filter(|(t, _)| *t == b'D')
        .map(|(_, p)| pg_parse_data_row(p))
        .collect();
    (cols, rows)
}

#[test]
fn pgwire_backtick_keyword_identifiers_round_trip() {
    let g = DirGuard(temp_dir("pgwire"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    db.query(
        "CREATE TABLE `select` (`order` Int64, `group` String, `from` Int64) \
         ENGINE = MergeTree ORDER BY (`order`, `group`)",
    )
    .unwrap();
    db.query(
        "INSERT INTO `select` (`order`, `group`, `from`) VALUES \
         (10, 'alpha', 100), (20, 'beta', 200)",
    )
    .unwrap();

    let pg = spawn_pgwire_server(db, "127.0.0.1:0").expect("spawn pgwire");
    let mut stream = TcpStream::connect(&pg.addr).expect("connect pgwire");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    pg_startup(&mut stream);

    // Simple Query: backtick keyword columns, table name, explicit & implicit aliases, WHERE.
    let (cols, rows) = pg_simple_query(
        &mut stream,
        "SELECT `from`, `order`, `group` AS `where`, 1 `limit` \
         FROM `select` \
         WHERE `group` = 'alpha'",
    );
    assert_eq!(cols, vec!["from", "order", "where", "limit"]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_deref(), Some("100"));
    assert_eq!(rows[0][1].as_deref(), Some("10"));
    assert_eq!(rows[0][2].as_deref(), Some("alpha"));
    assert_eq!(rows[0][3].as_deref(), Some("1"));

    // Simple Query: double-quoted text remains a string literal on PGwire.
    let (lit_cols, lit_rows) = pg_simple_query(
        &mut stream,
        "SELECT \"order\" AS lit, `order` FROM `select` WHERE `group` = \"beta\"",
    );
    assert_eq!(lit_cols, vec!["lit", "order"]);
    assert_eq!(lit_rows.len(), 1);
    assert_eq!(lit_rows[0][0].as_deref(), Some("order"));
    assert_eq!(lit_rows[0][1].as_deref(), Some("20"));

    // Extended Query: exercises Parse + Describe (describe_statement_columns) + qualified wildcard.
    let (ext_cols, ext_rows) = pg_extended_describe_and_exec(
        &mut stream,
        "SELECT `select`.* FROM `select` ORDER BY `order` DESC",
    );
    assert_eq!(ext_cols, vec!["order", "group", "from"]);
    assert_eq!(ext_rows.len(), 2);
    assert_eq!(ext_rows[0][0].as_deref(), Some("20"));
    assert_eq!(ext_rows[1][0].as_deref(), Some("10"));

    let (alias_cols, alias_rows) = pg_extended_describe_and_exec(
        &mut stream,
        "SELECT `order`, `from` AS `having` FROM `select` WHERE `group` = 'alpha'",
    );
    assert_eq!(alias_cols, vec!["order", "having"]);
    assert_eq!(alias_rows.len(), 1);
    assert_eq!(alias_rows[0][0].as_deref(), Some("10"));
    assert_eq!(alias_rows[0][1].as_deref(), Some("100"));
}

// ═══════════════════════════════════════════════════════════════════════════
// ClickHouse Native TCP e2e: streaming INSERT + SELECT with keyword columns
// ═══════════════════════════════════════════════════════════════════════════

fn ch_skip_exception<R: Read>(r: &mut R) -> String {
    let mut cbuf = [0u8; 4];
    r.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let name = read_ch_string(r, 64 * 1024).unwrap();
    let message = read_ch_string(r, 64 * 1024).unwrap();
    let _stack = read_ch_string(r, 64 * 1024).unwrap();
    let mut nested = [0u8; 1];
    r.read_exact(&mut nested).unwrap();
    if nested[0] != 0 {
        let _ = ch_skip_exception(r);
    }
    format!("Code {code} ({name}): {message}")
}

fn ch_skip_progress<R: Read>(r: &mut R, rev: u64) {
    let _ = read_varint(r).unwrap();
    let _ = read_varint(r).unwrap();
    if rev >= 51554 {
        let _ = read_varint(r).unwrap();
    }
    if rev >= 54420 {
        let _ = read_varint(r).unwrap();
        let _ = read_varint(r).unwrap();
    }
    if rev >= 54460 {
        let _ = read_varint(r).unwrap();
    }
}

fn ch_skip_profile_info<R: Read>(r: &mut R) {
    let _ = read_varint(r).unwrap();
    let _ = read_varint(r).unwrap();
    let _ = read_varint(r).unwrap();
    let mut b = [0u8; 1];
    r.read_exact(&mut b).unwrap();
    let _ = read_varint(r).unwrap();
    r.read_exact(&mut b).unwrap();
}

fn ch_write_block_header(buf: &mut Vec<u8>, rev: u64, n_cols: usize, n_rows: usize) {
    if rev >= 51903 {
        write_varint(buf, 1).unwrap();
        buf.push(0);
        write_varint(buf, 2).unwrap();
        buf.extend_from_slice(&(-1i32).to_le_bytes());
        write_varint(buf, 0).unwrap();
    }
    write_varint(buf, n_cols as u64).unwrap();
    write_varint(buf, n_rows as u64).unwrap();
}

fn ch_write_col_meta(buf: &mut Vec<u8>, rev: u64, name: &str, ty: &str) {
    write_ch_string(buf, name).unwrap();
    write_ch_string(buf, ty).unwrap();
    if rev >= 54454 {
        buf.push(0);
    }
}

fn ch_read_block<R: Read>(r: &mut R, rev: u64) -> (Vec<(String, String)>, Vec<Vec<String>>) {
    if rev >= 50264 {
        let _tbl = read_ch_string(r, 4096).unwrap();
    }
    if rev >= 51903 {
        loop {
            match read_varint(r).unwrap() {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    r.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b).unwrap();
                }
                other => panic!("unknown block info field {other}"),
            }
        }
    }
    let n_cols = read_varint(r).unwrap() as usize;
    let n_rows = read_varint(r).unwrap() as usize;
    let mut cols = Vec::with_capacity(n_cols);
    let mut col_data = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let name = read_ch_string(r, 4096).unwrap();
        let ty = read_ch_string(r, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
            assert_eq!(cs[0], 0);
        }
        let mut vals = Vec::with_capacity(n_rows);
        if n_rows > 0 {
            let is_nullable = ty.starts_with("Nullable(") && ty.ends_with(')');
            let nulls = if is_nullable {
                let mut nb = vec![0u8; n_rows];
                r.read_exact(&mut nb).unwrap();
                Some(nb)
            } else {
                None
            };
            let base = if is_nullable {
                &ty["Nullable(".len()..ty.len() - 1]
            } else {
                ty.as_str()
            };
            match base {
                "Int64" => {
                    for i in 0..n_rows {
                        let mut b = [0u8; 8];
                        r.read_exact(&mut b).unwrap();
                        let is_null = nulls.as_ref().is_some_and(|n| n[i] != 0);
                        vals.push(if is_null {
                            "NULL".into()
                        } else {
                            i64::from_le_bytes(b).to_string()
                        });
                    }
                }
                "UInt64" => {
                    for i in 0..n_rows {
                        let mut b = [0u8; 8];
                        r.read_exact(&mut b).unwrap();
                        let is_null = nulls.as_ref().is_some_and(|n| n[i] != 0);
                        vals.push(if is_null {
                            "NULL".into()
                        } else {
                            u64::from_le_bytes(b).to_string()
                        });
                    }
                }
                "Float64" => {
                    for i in 0..n_rows {
                        let mut b = [0u8; 8];
                        r.read_exact(&mut b).unwrap();
                        let is_null = nulls.as_ref().is_some_and(|n| n[i] != 0);
                        vals.push(if is_null {
                            "NULL".into()
                        } else {
                            f64::from_le_bytes(b).to_string()
                        });
                    }
                }
                "String" => {
                    for i in 0..n_rows {
                        let s = read_ch_string(r, 64 * 1024).unwrap();
                        let is_null = nulls.as_ref().is_some_and(|n| n[i] != 0);
                        vals.push(if is_null { "NULL".into() } else { s });
                    }
                }
                other => panic!("unexpected ClickHouse column type in test: {other}"),
            }
        }
        cols.push((name, ty));
        col_data.push(vals);
    }
    let mut rows = Vec::with_capacity(n_rows);
    for r_idx in 0..n_rows {
        let mut row = Vec::with_capacity(n_cols);
        for c in &col_data {
            row.push(c[r_idx].clone());
        }
        rows.push(row);
    }
    (cols, rows)
}

fn ch_send_query(w: &mut BufWriter<TcpStream>, rev: u64, sql: &str) {
    write_varint(w, 1).unwrap(); // Client::Query
    write_ch_string(w, "kw-test").unwrap();
    w.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
    write_ch_string(w, "default").unwrap();
    write_ch_string(w, "kw-test").unwrap();
    write_ch_string(w, "127.0.0.1:0").unwrap();
    if rev >= 54449 {
        w.write_all(&1_700_000_000_000_000u64.to_le_bytes()).unwrap();
    }
    w.write_all(&[1u8]).unwrap(); // TCP interface
    write_ch_string(w, "tester").unwrap();
    write_ch_string(w, "localhost").unwrap();
    write_ch_string(w, "rust-test").unwrap();
    write_varint(w, 24).unwrap();
    write_varint(w, 8).unwrap();
    write_varint(w, rev).unwrap();
    if rev >= 54060 {
        write_ch_string(w, "quota-1").unwrap();
    }
    if rev >= 54448 {
        write_varint(w, 0).unwrap();
    }
    if rev >= 54401 {
        write_varint(w, 0).unwrap();
    }
    if rev >= 54442 {
        w.write_all(&[0u8]).unwrap();
    }
    if rev >= 54453 {
        write_varint(w, 0).unwrap();
        write_varint(w, 0).unwrap();
        write_varint(w, 0).unwrap();
    }
    write_ch_string(w, "").unwrap(); // settings end
    if rev >= 54441 {
        write_ch_string(w, "").unwrap(); // interserver secret
    }
    write_varint(w, 2).unwrap(); // COMPLETE stage
    write_varint(w, 0).unwrap(); // uncompressed
    write_ch_string(w, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(w, "").unwrap(); // params end
    }
    // Empty external tables Data block
    ch_send_data_block(w, rev, &[]);
    w.flush().unwrap();
}

fn ch_send_data_block(w: &mut BufWriter<TcpStream>, rev: u64, body: &[u8]) {
    write_varint(w, 2).unwrap(); // Client::Data
    if rev >= 50264 {
        write_ch_string(w, "").unwrap();
    }
    if body.is_empty() {
        let mut empty = Vec::new();
        ch_write_block_header(&mut empty, rev, 0, 0);
        w.write_all(&empty).unwrap();
    } else {
        w.write_all(body).unwrap();
    }
    w.flush().unwrap();
}

#[test]
fn clickhouse_native_tcp_backtick_keyword_identifiers_round_trip() {
    let g = DirGuard(temp_dir("ch_tcp"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    // 1. MergeTree custom table (InsertTargetKind::CustomTable).
    db.query(
        "CREATE TABLE kw_tcp (`order` Int64, `group` String, `from` Int64) \
         ENGINE = MergeTree ORDER BY (`order`, `group`)",
    )
    .unwrap();
    // 2. Legacy relational UserTable without ENGINE (InsertTargetKind::UserTable) so streaming
    //    Native TCP INSERT exercises the SQL-synthesis backtick-quoting path in clickhouse_tcp.rs.
    db.query("CREATE TABLE kw_user (`order` BIGINT, `group` TEXT, `from` BIGINT)")
        .unwrap();

    let srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn ch tcp");
    let stream = TcpStream::connect(srv.addr).expect("connect ch tcp");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut w = BufWriter::new(stream);

    // Client::Hello (0)
    let client_rev = SERVER_TCP_PROTOCOL_VERSION;
    write_varint(&mut w, 0).unwrap();
    write_ch_string(&mut w, "trajectdb-kw-test").unwrap();
    write_varint(&mut w, 24).unwrap();
    write_varint(&mut w, 8).unwrap();
    write_varint(&mut w, client_rev).unwrap();
    write_ch_string(&mut w, "default").unwrap();
    write_ch_string(&mut w, "default").unwrap();
    write_ch_string(&mut w, "").unwrap();
    w.flush().unwrap();

    let pkt = read_varint(&mut r).unwrap();
    assert_eq!(pkt, 0, "expected Server::Hello (0)");
    let _server_name = read_ch_string(&mut r, 4096).unwrap();
    let _major = read_varint(&mut r).unwrap();
    let _minor = read_varint(&mut r).unwrap();
    let server_rev = read_varint(&mut r).unwrap();
    let rev = client_rev.min(server_rev);
    if rev >= 54058 {
        let _tz = read_ch_string(&mut r, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(&mut r, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut r).unwrap();
    }
    if rev >= 54458 {
        write_ch_string(&mut w, "test-quota").unwrap();
        w.flush().unwrap();
    }

    let run_ch_select =
        |w: &mut BufWriter<TcpStream>, r: &mut BufReader<TcpStream>, sql: &str| {
            ch_send_query(w, rev, sql);
            let mut col_names = Vec::new();
            let mut all_rows = Vec::new();
            loop {
                match read_varint(r).unwrap() {
                    1 => {
                        let (cols, rows) = ch_read_block(r, rev);
                        if col_names.is_empty() && !cols.is_empty() {
                            col_names = cols.into_iter().map(|(n, _)| n).collect();
                        }
                        all_rows.extend(rows);
                    }
                    2 => panic!("Native TCP SELECT `{sql}` failed: {}", ch_skip_exception(r)),
                    3 => ch_skip_progress(r, rev),
                    5 => break,
                    6 => ch_skip_profile_info(r),
                    14 => {
                        let _ = ch_read_block(r, rev);
                    }
                    other => panic!("unexpected packet {other} in SELECT `{sql}`"),
                }
            }
            (col_names, all_rows)
        };

    let run_ch_insert_3rows =
        |w: &mut BufWriter<TcpStream>, r: &mut BufReader<TcpStream>, table: &str| {
            ch_send_query(
                w,
                rev,
                &format!("INSERT INTO {table} (`order`, `group`, `from`) VALUES"),
            );
            let sample_pkt = read_varint(r).unwrap();
            if sample_pkt == 2 {
                panic!(
                    "Native TCP INSERT sample ({table}) failed: {}",
                    ch_skip_exception(r)
                );
            }
            assert_eq!(sample_pkt, 1, "expected sample Data block for {table}");
            let (sample_cols, sample_rows) = ch_read_block(r, rev);
            assert!(sample_rows.is_empty());
            let sample_names: Vec<&str> = sample_cols.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(sample_names, vec!["order", "group", "from"]);

            let mut ins_block = Vec::new();
            ch_write_block_header(&mut ins_block, rev, 3, 3);
            ch_write_col_meta(&mut ins_block, rev, "order", "Int64");
            ins_block.extend_from_slice(&10i64.to_le_bytes());
            ins_block.extend_from_slice(&20i64.to_le_bytes());
            ins_block.extend_from_slice(&30i64.to_le_bytes());
            ch_write_col_meta(&mut ins_block, rev, "group", "String");
            write_ch_string(&mut ins_block, "alpha").unwrap();
            write_ch_string(&mut ins_block, "alpha").unwrap();
            write_ch_string(&mut ins_block, "beta").unwrap();
            ch_write_col_meta(&mut ins_block, rev, "from", "Int64");
            ins_block.extend_from_slice(&100i64.to_le_bytes());
            ins_block.extend_from_slice(&200i64.to_le_bytes());
            ins_block.extend_from_slice(&150i64.to_le_bytes());
            ch_send_data_block(w, rev, &ins_block);
            if rev >= 54456 {
                assert_eq!(read_varint(r).unwrap(), 14);
                let _ = ch_read_block(r, rev);
            }
            ch_send_data_block(w, rev, &[]);
            if rev >= 54456 {
                assert_eq!(read_varint(r).unwrap(), 14);
                let _ = ch_read_block(r, rev);
            }
            loop {
                match read_varint(r).unwrap() {
                    2 => panic!(
                        "Native TCP INSERT ({table}) failed: {}",
                        ch_skip_exception(r)
                    ),
                    3 => ch_skip_progress(r, rev),
                    5 => break,
                    14 => {
                        let _ = ch_read_block(r, rev);
                    }
                    other => panic!("unexpected packet {other} ending INSERT ({table})"),
                }
            }
        };

    // Streaming INSERT into BOTH MergeTree CustomTable AND legacy relational UserTable.
    run_ch_insert_3rows(&mut w, &mut r, "kw_tcp");
    run_ch_insert_3rows(&mut w, &mut r, "kw_user");

    for table in ["kw_tcp", "kw_user"] {
        // SELECT + WHERE + ORDER BY + double-quoted string literal over Native TCP.
        let (col_names, all_rows) = run_ch_select(
            &mut w,
            &mut r,
            &format!(
                "SELECT \"order\" AS lit, `order`, `group`, `from` FROM {table} \
                 WHERE `from` >= 100 ORDER BY `order` DESC"
            ),
        );
        assert_eq!(col_names, vec!["lit", "order", "group", "from"], "{table}");
        assert_eq!(all_rows.len(), 3, "{table}");
        assert_eq!(all_rows[0], vec!["order", "30", "beta", "150"], "{table}");
        assert_eq!(all_rows[1], vec!["order", "20", "alpha", "200"], "{table}");
        assert_eq!(all_rows[2], vec!["order", "10", "alpha", "100"], "{table}");

        // SELECT + WHERE + GROUP BY + HAVING + ORDER BY over Native TCP.
        let (grp_cols, grp_rows) = run_ch_select(
            &mut w,
            &mut r,
            &format!(
                "SELECT `group`, SUM(`from`) AS total_from, COUNT(`order`) AS cnt \
                 FROM {table} \
                 WHERE `from` >= 100 \
                 GROUP BY `group` \
                 HAVING SUM(`from`) >= 200 \
                 ORDER BY `group` ASC"
            ),
        );
        assert_eq!(grp_cols, vec!["group", "total_from", "cnt"], "{table}");
        assert_eq!(grp_rows.len(), 1, "{table}: only alpha has SUM(from) = 300 >= 200");
        assert_eq!(grp_rows[0], vec!["alpha", "300", "2"], "{table}");
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// 2-Shard Distributed Coordinator e2e: backtick keyword columns parity
// ═══════════════════════════════════════════════════════════════════════════

fn pick_distinct_free_ports<const N: usize>() -> [u16; N] {
    let listeners: Vec<TcpListener> = (0..N)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let mut ports = [0u16; N];
    for (i, l) in listeners.iter().enumerate() {
        ports[i] = l.local_addr().unwrap().port();
    }
    drop(listeners);
    ports
}

struct ChildGuard(Option<Child>);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = input.windows(2).position(|w| w == b"\r\n") {
        let sz_str = std::str::from_utf8(&input[..pos]).unwrap_or("0").trim();
        let sz = usize::from_str_radix(sz_str.split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        input = &input[pos + 2..];
        if sz == 0 || sz > input.len() {
            break;
        }
        out.extend_from_slice(&input[..sz]);
        input = if input.len() >= sz + 2 {
            &input[sz + 2..]
        } else {
            &[]
        };
    }
    out
}

fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();

    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head_str = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_raw = if head_end + 4 <= raw.len() {
        &raw[head_end + 4..]
    } else {
        &[]
    };
    let is_chunked = head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    (status, String::from_utf8_lossy(&body_bytes).to_string())
}

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(
                b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf)
                && n > 0
                && std::str::from_utf8(&buf[..n]).unwrap_or("").contains("200")
            {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become ready within 20s");
}

fn http_sql_query(addr: &str, sql: &str) -> (Vec<String>, Vec<Vec<JsonValue>>) {
    let mut payload = std::collections::BTreeMap::new();
    payload.insert("query".to_string(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(payload).to_canonical_string();
    let (status, resp) = send_http(
        addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
    );
    assert_eq!(status, 200, "HTTP SQL query failed ({status}) for `{sql}`: {resp}");
    let parsed = json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON for `{sql}`: {e}\n{resp}"));
    let cols: Vec<String> = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let rows: Vec<Vec<JsonValue>> = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|r| {
                    if let Some(a) = r.as_array() {
                        a.to_vec()
                    } else if let Some(obj) = r.as_object() {
                        cols.iter()
                            .map(|c| obj.get(c).cloned().unwrap_or(JsonValue::Null))
                            .collect()
                    } else {
                        Vec::new()
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    (cols, rows)
}

#[test]
fn coordinator_2shard_backtick_keyword_identifiers_match_single_node() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let root = DirGuard(temp_dir("coord_2shard"));
    let s0_dir = root.0.join("s0");
    let s1_dir = root.0.join("s1");
    let single_dir = root.0.join("single");
    std::fs::create_dir_all(&s0_dir).unwrap();
    std::fs::create_dir_all(&s1_dir).unwrap();
    std::fs::create_dir_all(&single_dir).unwrap();

    let [s0_port, s1_port, coord_port] = pick_distinct_free_ports::<3>();
    let s0_addr = format!("127.0.0.1:{s0_port}");
    let s1_addr = format!("127.0.0.1:{s1_port}");
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let _s0 = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--data-dir",
                s0_dir.to_str().unwrap(),
                "--bind",
                &s0_addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard 0"),
    ));
    let _s1 = ChildGuard(Some(
        Command::new(bin)
            .args([
                "serve",
                "--data-dir",
                s1_dir.to_str().unwrap(),
                "--bind",
                &s1_addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard 1"),
    ));
    wait_ready(&s0_addr);
    wait_ready(&s1_addr);

    let shards_arg = format!("0=http://{s0_addr},1=http://{s1_addr}");
    let _coord = ChildGuard(Some(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--shards",
                &shards_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    ));
    wait_ready(&coord_addr);

    let ddl = "CREATE TABLE kw_bt ( \
            `order` Int64, \
            `group` String, \
            `from` Int64, \
            `null` Int64, \
            `true` Int64, \
            `false` Int64, \
            `desc` Int64 \
        ) ENGINE = MergeTree ORDER BY (`order`, `group`)";

    // Broadcast CREATE TABLE via coordinator so both shards have the schema, and mirror on single-node.
    http_sql_query(&coord_addr, ddl);
    let single_db = TrajectDb::open(DbConfig::new(&single_dir)).unwrap();
    single_db.query(ddl).unwrap();

    // Split rows across shard 0 and shard 1 so Dremel MapReduce and global Top-K merge must
    // aggregate across both shards.
    let ins_s0 = "INSERT INTO kw_bt (`order`, `group`, `from`, `null`, `true`, `false`, `desc`) VALUES \
                  (10, 'alpha', 100, 5, 1, 0, 20), \
                  (30, 'beta', 300, 25, 2, 1, 22)";
    let ins_s1 = "INSERT INTO kw_bt (`order`, `group`, `from`, `null`, `true`, `false`, `desc`) VALUES \
                  (20, 'alpha', 200, 5, 1, 0, 21), \
                  (40, 'gamma', 50, 35, 3, 1, 19)";
    http_sql_query(&s0_addr, ins_s0);
    http_sql_query(&s1_addr, ins_s1);
    single_db.query(ins_s0).unwrap();
    single_db.query(ins_s1).unwrap();

    let queries = [
        // Dremel MapReduce + HAVING across both shards with keyword columns.
        "SELECT `group`, SUM(`from`) AS total_from, COUNT(`order`) AS cnt \
         FROM kw_bt \
         GROUP BY `group` \
         HAVING SUM(`from`) >= 300 \
         ORDER BY `group` ASC",
        // Hidden ORDER BY projection (`order` is not in the SELECT list).
        "SELECT `group` FROM kw_bt ORDER BY `order` DESC LIMIT 2",
        // Literal keyword column `null` must NOT be rewritten to SQL literal NULL on shards.
        "SELECT `null`, count() FROM kw_bt GROUP BY `null` HAVING count() >= 1 ORDER BY `null` ASC",
        // Additional literal keyword columns `true` and `false` through Dremel MapReduce.
        "SELECT `true`, `false`, SUM(`from`) AS total_from \
         FROM kw_bt \
         GROUP BY `true`, `false` \
         HAVING SUM(`from`) >= 100 \
         ORDER BY `true` ASC",
        // Qualified keyword columns + LIMIT 1 BY keyword column across shards.
        "SELECT t.`order`, t.`group`, t.`desc` \
         FROM kw_bt AS t \
         ORDER BY t.`desc` DESC \
         LIMIT 1 BY t.`group`",
        // Unaliased aggregates over reserved keyword columns keep headers unquoted across shards.
        "SELECT `group`, MAX(`from`), COUNT(`order`) \
         FROM kw_bt \
         GROUP BY `group` \
         HAVING count() > 0 \
         ORDER BY `group` ASC",
    ];

    for sql in queries {
        let single_res = single_db
            .query(sql)
            .unwrap_or_else(|e| panic!("single-node failed for `{sql}`: {e}"));
        let (coord_cols, coord_rows) = http_sql_query(&coord_addr, sql);
        assert!(
            coord_cols.iter().all(|c| !c.contains('`')),
            "2-shard coordinator headers must not contain raw backticks for `{sql}`: {coord_cols:?}"
        );
        assert_eq!(
            coord_cols, single_res.columns,
            "2-shard coordinator columns diverged from single-node for `{sql}`"
        );
        assert_eq!(
            coord_rows, single_res.rows,
            "2-shard coordinator rows diverged from single-node for `{sql}`"
        );
    }

    // Dev-valid bare column names (`timestamp`, `date`, `key`, `index`, `first`, `last`,
    // `format`, `default`, and `a$b`) must preserve exact unquoted headers on 2-shard Dremel
    // queries matching single-node execution.
    let dev_ddl = "CREATE TABLE kw_dev_cols ( \
            service String, \
            timestamp Int64, \
            date Int64, \
            key Int64, \
            index Int64, \
            first Int64, \
            last Int64, \
            format Int64, \
            default Int64, \
            a$b Int64 \
        ) ENGINE = MergeTree ORDER BY (service, timestamp)";
    http_sql_query(&coord_addr, dev_ddl);
    single_db.query(dev_ddl).unwrap();

    let dev_ins_s0 = "INSERT INTO kw_dev_cols \
        (service, timestamp, date, key, index, first, last, format, default, a$b) VALUES \
        ('svc_a', 100, 20250101, 1, 10, 5, 50, 7, 11, 3), \
        ('svc_b', 200, 20250102, 2, 20, 6, 60, 8, 12, 4)";
    let dev_ins_s1 = "INSERT INTO kw_dev_cols \
        (service, timestamp, date, key, index, first, last, format, default, a$b) VALUES \
        ('svc_a', 300, 20250103, 3, 30, 9, 90, 15, 22, 8), \
        ('svc_b', 250, 20250104, 4, 40, 2, 70, 16, 24, 9)";
    http_sql_query(&s0_addr, dev_ins_s0);
    http_sql_query(&s1_addr, dev_ins_s1);
    single_db.query(dev_ins_s0).unwrap();
    single_db.query(dev_ins_s1).unwrap();

    let dev_sql = "SELECT service, max(timestamp), min(date), count(key), sum(index), \
                   max(first), min(last), max(format), min(default), max(a$b) \
                   FROM kw_dev_cols \
                   GROUP BY service \
                   HAVING count() > 1 \
                   ORDER BY service ASC";
    let single_dev = single_db.query(dev_sql).unwrap();
    let (coord_dev_cols, coord_dev_rows) = http_sql_query(&coord_addr, dev_sql);
    assert!(
        coord_dev_cols.iter().all(|c| !c.contains('`')),
        "2-shard coordinator headers must not contain raw backticks: {coord_dev_cols:?}"
    );
    assert_eq!(
        coord_dev_cols, single_dev.columns,
        "2-shard coordinator columns diverged from single-node for dev-valid column names"
    );
    assert_eq!(
        coord_dev_rows, single_dev.rows,
        "2-shard coordinator rows diverged from single-node for dev-valid column names"
    );
}
