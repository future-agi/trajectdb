//! End-to-end regression tests covering:
//! 1. Strict case-sensitive `hasToken(haystack, token)` and ASCII-folded, byte-tokenized
//!    `hasTokenCaseInsensitive(haystack, token)` across scalar evaluation, memtable,
//!    flushed `.ctseg` segments, `.ctidx` candidate pre-filter + residual recheck, and
//!    ClickHouse `UInt8` typing.
//! 2. `FLUSH` statement flushing custom-table memtables to `.ctseg` segments and trimming WAL.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_hastoken_flush_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

struct HttpResp {
    status: u16,
    body: String,
}

fn http_post(addr: &str, path: &str, content_type: &str, body: &str) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let raw_body = &raw[split + 4..];
    let body_bytes = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < raw_body.len() {
            let Some(rel_end) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = std::str::from_utf8(&raw_body[pos..pos + rel_end]).unwrap_or("");
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                break;
            };
            pos += rel_end + 2;
            if chunk_len == 0 {
                break;
            }
            let end = (pos + chunk_len).min(raw_body.len());
            out.extend_from_slice(&raw_body[pos..end]);
            pos = end;
            if raw_body[pos..].starts_with(b"\r\n") {
                pos += 2;
            }
        }
        out
    } else {
        raw_body.to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    HttpResp { status, body }
}

fn collect_files_with_ext(root: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_files_with_ext(&p, ext, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(p);
        }
    }
}

#[test]
fn hastoken_case_sensitive_and_case_insensitive_parity_and_clickhouse_type() {
    let tmp = make_temp_dir("hastoken_case");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    // 1. Scalar evaluation parity (ClickHouse exact byte-tokenization and ASCII-only folding).
    let scalar = db
        .query(
            "SELECT \
                hasToken('Error: failed', 'Error') AS exact_hit, \
                hasToken('Error: failed', 'error') AS exact_miss, \
                hasToken('ERROR: failed', 'Error') AS exact_miss_upper, \
                hasToken('error_code', 'error') AS exact_sep_hit, \
                hasToken('caf\u{00E9} latte', 'caf\u{00E9}') AS exact_utf8_hit, \
                hasToken('caf\u{00E9} latte', 'caf') AS exact_utf8_prefix_miss, \
                hasTokenCaseInsensitive('Error: failed', 'error') AS ci_hit_lo, \
                hasTokenCaseInsensitive('ERROR: failed', 'Error') AS ci_hit_mixed, \
                hasTokenCaseInsensitive('ok fine', 'error') AS ci_miss, \
                hasTokenCaseInsensitive('caf\u{00E9} latte', 'caf') AS ci_utf8_prefix_miss, \
                hasTokenCaseInsensitive('caf\u{00E9}', 'caf\u{00E9}') AS ci_utf8_exact_hit, \
                hasTokenCaseInsensitive('CAF\u{00E9} latte', 'caf\u{00E9}') AS ci_utf8_ascii_fold_hit, \
                hasTokenCaseInsensitive('caf\u{00C9} latte', 'caf\u{00E9}') AS ci_utf8_no_unicode_fold, \
                hasTokenCaseInsensitive('\u{212A}elvin scale', 'kelvin') AS ci_kelvin_miss, \
                hasTokenCaseInsensitive('\u{212A}elvin scale', '\u{212A}elvin') AS ci_kelvin_hit, \
                toTypeName(hasToken('a b', 'a')) AS ty_exact, \
                toTypeName(hasTokenCaseInsensitive('A b', 'a')) AS ty_ci",
        )
        .expect("scalar hasToken query");
    let row = &scalar.rows[0];
    assert_eq!(row[0], JsonValue::Bool(true));
    assert_eq!(row[1], JsonValue::Bool(false));
    assert_eq!(row[2], JsonValue::Bool(false));
    assert_eq!(row[3], JsonValue::Bool(true));
    assert_eq!(row[4], JsonValue::Bool(true));
    assert_eq!(row[5], JsonValue::Bool(false));
    assert_eq!(row[6], JsonValue::Bool(true));
    assert_eq!(row[7], JsonValue::Bool(true));
    assert_eq!(row[8], JsonValue::Bool(false));
    assert_eq!(row[9], JsonValue::Bool(false));
    assert_eq!(row[10], JsonValue::Bool(true));
    assert_eq!(row[11], JsonValue::Bool(true));
    assert_eq!(row[12], JsonValue::Bool(false));
    assert_eq!(row[13], JsonValue::Bool(false));
    assert_eq!(row[14], JsonValue::Bool(true));
    assert_eq!(row[15], JsonValue::String("UInt8".into()));
    assert_eq!(row[16], JsonValue::String("UInt8".into()));

    // 2. Custom tables: indexed (.ctidx case-folded candidate pre-filter + exact recheck)
    //    vs plain (no text index), across BOTH flushed .ctseg segments AND un-flushed memtable.
    db.query(
        "CREATE TABLE ht_idx (
            id Int64,
            Body String,
            INDEX idx_body(Body) TYPE text(tokenizer = 'splitByNonAlpha', preprocessor = lower(Body))
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE ht_plain (
            id Int64,
            Body String
        ) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    for tbl in ["ht_idx", "ht_plain"] {
        db.query(&format!(
            "INSERT INTO {tbl} VALUES \
             (1, 'Error timeout in seg'), \
             (2, 'error timeout in seg'), \
             (3, 'ERROR timeout in seg'), \
             (4, 'healthy status in seg'), \
             (5, 'caf\u{00E9} latte in seg'), \
             (6, '\u{212A}elvin reading in seg')"
        ))
        .unwrap();
        db.custom_tables().flush_table(tbl).unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES \
             (7, 'Error retry in mem'), \
             (8, 'error retry in mem'), \
             (9, 'ERROR retry in mem'), \
             (10, 'CAF\u{00E9} mocha in mem'), \
             (11, 'kelvin sensor in mem')"
        ))
        .unwrap();
    }

    let cases: &[(&str, i64)] = &[
        ("SELECT count() FROM {T} WHERE hasToken(Body, 'error')", 2),
        ("SELECT count() FROM {T} WHERE hasToken(Body, 'Error')", 2),
        ("SELECT count() FROM {T} WHERE hasToken(Body, 'ERROR')", 2),
        ("SELECT count() FROM {T} WHERE hasToken(Body, 'eRrOr')", 0),
        (
            "SELECT count() FROM {T} WHERE NOT hasToken(Body, 'error')",
            9,
        ),
        (
            "SELECT count() FROM {T} WHERE hasToken(Body, 'Error') OR hasToken(Body, 'ERROR')",
            4,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'error')",
            6,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'ERROR')",
            6,
        ),
        (
            "SELECT count() FROM {T} WHERE NOT hasTokenCaseInsensitive(Body, 'error')",
            5,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'caf')",
            0,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'caf\u{00E9}')",
            2,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, 'kelvin')",
            1,
        ),
        (
            "SELECT count() FROM {T} WHERE hasTokenCaseInsensitive(Body, '\u{212A}elvin')",
            1,
        ),
        (
            "SELECT count() FROM {T} WHERE hasToken(Body, 'caf\u{00E9}')",
            1,
        ),
        (
            "SELECT count() FROM {T} WHERE hasToken(Body, 'caf')",
            0,
        ),
        (
            "SELECT count() FROM {T} WHERE hasToken(Body, '\u{212A}elvin')",
            1,
        ),
    ];

    for &(tmpl, expected) in cases {
        let idx_cnt = db
            .query(&tmpl.replace("{T}", "ht_idx"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        let plain_cnt = db
            .query(&tmpl.replace("{T}", "ht_plain"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(idx_cnt, expected, "indexed mismatch for `{tmpl}`");
        assert_eq!(plain_cnt, expected, "plain mismatch for `{tmpl}`");
    }

    // Flush remaining memtable and verify exact parity after all rows are in .ctseg/.ctidx.
    db.custom_tables().flush_table("ht_idx").unwrap();
    for &(tmpl, expected) in cases {
        let idx_cnt = db
            .query(&tmpl.replace("{T}", "ht_idx"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(idx_cnt, expected, "post-flush indexed mismatch for `{tmpl}`");
    }

    // 3. ClickHouse HTTP formatting: UInt8 metadata and 1/0 cell values (JSONCompact + TabSeparated).
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn server");
    let resp_json = http_post(
        &srv.addr,
        "/?default_format=JSONCompact",
        "text/plain",
        "SELECT hasToken('Error foo', 'Error'), hasToken('Error foo', 'error'), hasTokenCaseInsensitive('Error foo', 'error'), hasTokenCaseInsensitive('caf\u{00E9} latte', 'caf'), hasTokenCaseInsensitive('caf\u{00E9}', 'caf\u{00E9}')",
    );
    assert_eq!(resp_json.status, 200, "JSONCompact body: {}", resp_json.body);
    let parsed = json::parse(&resp_json.body).expect("parse JSONCompact");
    let meta = parsed.get("meta").and_then(JsonValue::as_array).unwrap();
    assert_eq!(meta.len(), 5);
    for col in meta {
        assert_eq!(
            col.get("type").and_then(JsonValue::as_str),
            Some("UInt8"),
            "expected UInt8 type in ClickHouse meta: {col:?}"
        );
    }
    let data = parsed.get("data").and_then(JsonValue::as_array).unwrap();
    assert_eq!(
        data[0],
        JsonValue::Array(vec![
            JsonValue::Int(1),
            JsonValue::Int(0),
            JsonValue::Int(1),
            JsonValue::Int(0),
            JsonValue::Int(1),
        ])
    );

    let resp_tsv = http_post(
        &srv.addr,
        "/?default_format=TabSeparated",
        "text/plain",
        "SELECT hasToken('Error foo', 'Error'), hasToken('Error foo', 'error'), hasTokenCaseInsensitive('Error foo', 'error'), hasTokenCaseInsensitive('caf\u{00E9} latte', 'caf'), hasTokenCaseInsensitive('caf\u{00E9}', 'caf\u{00E9}')",
    );
    assert_eq!(resp_tsv.status, 200, "TSV body: {}", resp_tsv.body);
    assert_eq!(resp_tsv.body, "1\t0\t1\t0\t1\n");
    srv.stop();
}

#[test]
fn flush_statement_flushes_custom_table_memtables_and_trims_wal() {
    let tmp = make_temp_dir("flush_custom_tables");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open db");

    db.query(
        "CREATE TABLE flush_ct (id Int64, note String) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();

    // Insert enough rows to grow the custom-table WAL noticeably while staying in memtable.
    let mut vals = Vec::with_capacity(200);
    for i in 1..=200i64 {
        vals.push(format!("({i}, 'payload-record-number-{i:06}-padding-abcdef0123456789')"));
    }
    db.query(&format!("INSERT INTO flush_ct VALUES {}", vals.join(", ")))
        .unwrap();

    let stats_before = db.custom_tables().table_disk_stats("flush_ct").unwrap();
    assert_eq!(stats_before.segment_count, 0, "expected rows only in memtable before FLUSH");
    assert_eq!(stats_before.memtable_rows, 200);

    let mut wals_before = Vec::new();
    collect_files_with_ext(&tmp.0.join("custom_tables"), "wal", &mut wals_before);
    let wal_bytes_before: u64 = wals_before
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    assert!(
        wal_bytes_before > 1024,
        "expected non-trivial custom-table WAL before FLUSH, got {wal_bytes_before} B"
    );

    // Execute SQL `FLUSH`: must flush custom-table memtables into `.ctseg` and trim WAL!
    let flush_res = db.query("FLUSH").expect("FLUSH");
    assert_eq!(flush_res.rows[0][0], JsonValue::String("FLUSHED".into()));

    let stats_after = db.custom_tables().table_disk_stats("flush_ct").unwrap();
    assert!(
        stats_after.segment_count >= 1,
        "FLUSH must create at least one .ctseg segment for custom tables: {stats_after:?}"
    );
    assert_eq!(
        stats_after.memtable_rows, 0,
        "FLUSH must empty custom-table memtable: {stats_after:?}"
    );
    assert_eq!(stats_after.disk_rows, 200);

    let mut ctsegs = Vec::new();
    collect_files_with_ext(&tmp.0.join("custom_tables"), "ctseg", &mut ctsegs);
    assert!(
        !ctsegs.is_empty(),
        "expected .ctseg file on disk after FLUSH"
    );

    let mut wals_after = Vec::new();
    collect_files_with_ext(&tmp.0.join("custom_tables"), "wal", &mut wals_after);
    let wal_bytes_after: u64 = wals_after
        .iter()
        .map(|p| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();
    assert!(
        wal_bytes_after < wal_bytes_before,
        "FLUSH must trim custom-table WAL (before={wal_bytes_before} B, after={wal_bytes_after} B)"
    );

    drop(db);

    // Reopen from disk and confirm all 200 flushed rows are readable after restart.
    let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).expect("reopen db");
    let check = reopened
        .query("SELECT count(), sum(id) FROM flush_ct")
        .unwrap();
    assert_eq!(check.rows[0][0], JsonValue::Int(200));
    assert_eq!(check.rows[0][1], JsonValue::Int(200 * 201 / 2));
}

#[test]
fn test_ttl_delete_where_hastoken_is_case_sensitive() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let tmp = make_temp_dir("ttl_hastoken_case");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open db");
    let old_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 5 * 86_400;

    db.query(
        "CREATE TABLE ttl_ht_case (id Int64, ts Int64, Body String) \
         ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE WHERE NOT hasToken(Body, 'ERROR')",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO ttl_ht_case (id, ts, Body) VALUES \
         (1, {old_ts}, 'ERROR x'), \
         (2, {old_ts}, 'error y')"
    ))
    .unwrap();
    db.custom_tables().flush_table("ttl_ht_case").unwrap();

    db.query("OPTIMIZE TABLE ttl_ht_case FINAL").unwrap();

    let res = db
        .query("SELECT Body FROM ttl_ht_case ORDER BY id")
        .unwrap();
    assert_eq!(
        res.rows,
        vec![vec![JsonValue::String("ERROR x".into())]],
        "OPTIMIZE TABLE FINAL with TTL DELETE WHERE NOT hasToken(Body, 'ERROR') must keep only exact-case 'ERROR x'"
    );
}

#[test]
fn has_hasany_hasall_and_multi_tokens_are_case_and_type_exact() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let tmp = make_temp_dir("has_exact_and_tokens");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open db");

    db.query("CREATE TABLE docs (id UInt64, groups Array(String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO docs VALUES (1, ['AB1']), (2, ['ab1'])")
        .unwrap();

    // Positive controls: exact match and indexOf/countEqual agree.
    let ctrl = db
        .query("SELECT id, indexOf(groups, 'ab1'), countEqual(groups, 'ab1') FROM docs ORDER BY id")
        .unwrap();
    assert_eq!(
        ctrl.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(0), JsonValue::Int(0)],
            vec![JsonValue::Int(2), JsonValue::Int(1), JsonValue::Int(1)],
        ]
    );
    assert_eq!(
        db.query("SELECT has(['AB1'], 'AB1')").unwrap().rows[0][0],
        JsonValue::Bool(true)
    );

    // has / hasAny / hasAll must be case-sensitive and match only row 2 ('ab1').
    for sql in [
        "SELECT id FROM docs WHERE has(groups, 'ab1') ORDER BY id",
        "SELECT id FROM docs WHERE hasAny(groups, ['ab1']) ORDER BY id",
        "SELECT id FROM docs WHERE hasAny(groups, 'ab1') ORDER BY id",
        "SELECT id FROM docs WHERE hasAll(groups, ['ab1']) ORDER BY id",
        "SELECT id FROM docs WHERE hasAll(groups, 'ab1') ORDER BY id",
    ] {
        let rows = db.query(sql).unwrap().rows;
        assert_eq!(
            rows,
            vec![vec![JsonValue::Int(2)]],
            "case-exact array membership failed for: {sql}"
        );
    }

    // Explicit *CaseInsensitive variants match both rows.
    for sql in [
        "SELECT id FROM docs WHERE hasCaseInsensitive(groups, 'ab1') ORDER BY id",
        "SELECT id FROM docs WHERE hasAnyCaseInsensitive(groups, ['ab1']) ORDER BY id",
        "SELECT id FROM docs WHERE hasAllCaseInsensitive(groups, 'ab1') ORDER BY id",
    ] {
        let rows = db.query(sql).unwrap().rows;
        assert_eq!(
            rows,
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
            "case-insensitive array membership failed for: {sql}"
        );
    }

    // Type-exact checks: string '1' != int 1, string 'null' != NULL, while [NULL] contains NULL.
    let type_check = db
        .query("SELECT has(['1'], 1), has(['null'], NULL), has([NULL], NULL)")
        .unwrap();
    assert_eq!(
        type_check.rows[0],
        vec![
            JsonValue::Bool(false),
            JsonValue::Bool(false),
            JsonValue::Bool(true),
        ],
        "has() must not conflate strings with numbers or NULL"
    );

    // Rolling-upgrade parity: apply level 2 preserves legacy case-folded has() and multi-tokens.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let l2_rows = db
            .query("SELECT id FROM docs WHERE has(groups, 'ab1') ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            l2_rows,
            vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
        );
        let l2_tok = db
            .query("SELECT hasAnyTokens('Error x', ['error']), hasAllTokens('Error x', ['error'])")
            .unwrap();
        assert_eq!(
            l2_tok.rows[0],
            vec![JsonValue::Bool(true), JsonValue::Bool(true)]
        );
    }

    // DELETE WHERE has(groups, 'ab1') must remove only row 2 and keep row 1 ('AB1').
    db.query("DELETE FROM docs WHERE has(groups, 'ab1')").unwrap();
    let remaining = db.query("SELECT id FROM docs ORDER BY id").unwrap().rows;
    assert_eq!(
        remaining,
        vec![vec![JsonValue::Int(1)]],
        "DELETE WHERE has(groups, 'ab1') must preserve row 1 ('AB1')"
    );

    // hasAnyTokens / hasAllTokens match hasToken case-sensitivity; *CaseInsensitive matches ASCII-CI.
    let tok_check = db
        .query(
            "SELECT hasToken('Error x', 'error'), \
                    hasAnyTokens('Error x', ['error']), \
                    hasAllTokens('Error x', ['error']), \
                    hasAnyTokens('Error x', ['Error']), \
                    hasAllTokens('Error x', ['Error', 'x']), \
                    hasAnyTokensCaseInsensitive('Error x', ['error']), \
                    hasAllTokensCaseInsensitive('Error x', ['error', 'X'])",
        )
        .unwrap();
    assert_eq!(
        tok_check.rows[0],
        vec![
            JsonValue::Bool(false),
            JsonValue::Bool(false),
            JsonValue::Bool(false),
            JsonValue::Bool(true),
            JsonValue::Bool(true),
            JsonValue::Bool(true),
            JsonValue::Bool(true),
        ],
        "hasAnyTokens/hasAllTokens and *CaseInsensitive variants must match hasToken semantics"
    );

    // Flushed custom table with .ctidx candidate pre-filter + exact residual recheck.
    db.query(
        "CREATE TABLE tok_logs (id Int64, Body String, INDEX idx_body Body TYPE inverted GRANULARITY 1) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO tok_logs VALUES \
         (1, 'Error timeout in gateway'), \
         (2, 'error timeout in gateway'), \
         (3, 'ERROR retry ok')",
    )
    .unwrap();
    db.custom_tables().flush_table("tok_logs").unwrap();

    assert_eq!(
        db.query("SELECT id FROM tok_logs WHERE hasAllTokens(Body, ['Error', 'timeout']) ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(1)]]
    );
    assert_eq!(
        db.query("SELECT id FROM tok_logs WHERE hasAnyTokens(Body, ['ERROR', 'Error']) ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(3)]]
    );
    assert_eq!(
        db.query(
            "SELECT id FROM tok_logs WHERE hasAllTokensCaseInsensitive(Body, ['error', 'TIMEOUT']) ORDER BY id"
        )
        .unwrap()
        .rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]
    );
    assert_eq!(
        db.query(
            "SELECT id FROM tok_logs WHERE hasAnyTokensCaseInsensitive(Body, ['error']) ORDER BY id"
        )
        .unwrap()
        .rows,
        vec![
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(2)],
            vec![JsonValue::Int(3)],
        ]
    );
}

#[test]
fn array_membership_handles_large_uint64_values_and_delete_predicate() {
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "tdb_large_u64_has_{}",
        SpanId::new_random().to_hex()
    )));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.query(
        "CREATE TABLE u64_arr_t (id Int64, ids Array(UInt64)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO u64_arr_t VALUES          (1, [14695981039346656037, 7]),          (2, [42, 99])",
    )
    .unwrap();

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("u64_arr_t").unwrap();
        }
        assert_eq!(
            db.query("SELECT id FROM u64_arr_t WHERE has(ids, 14695981039346656037)")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "flushed={flushed}: has() must match UInt64 > i64::MAX"
        );
        assert_eq!(
            db.query("SELECT id FROM u64_arr_t WHERE has(ids, '14695981039346656037')")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "flushed={flushed}: has() with text-encoded parameter must match UInt64 > i64::MAX"
        );
        assert_eq!(
            db.query("SELECT id FROM u64_arr_t WHERE hasAny(ids, [14695981039346656037, 1234])")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "flushed={flushed}: hasAny() must match UInt64 > i64::MAX"
        );
        assert_eq!(
            db.query("SELECT id FROM u64_arr_t WHERE hasAll(ids, [14695981039346656037, 7])")
                .unwrap()
                .rows,
            vec![vec![JsonValue::Int(1)]],
            "flushed={flushed}: hasAll() must match UInt64 > i64::MAX"
        );
    }

    // DELETE ... WHERE NOT has(ids, <large u64>) must delete only row 2 and preserve row 1.
    db.query("DELETE FROM u64_arr_t WHERE NOT has(ids, 14695981039346656037)")
        .unwrap();
    assert_eq!(
        db.query("SELECT id FROM u64_arr_t ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1)]],
        "DELETE WHERE NOT has(ids, large_u64) must keep the matching row"
    );

    // Exact Decimal array comparison must not collapse high-precision values via f64 rounding.
    db.query(
        "CREATE TABLE dec_arr_t (id Int64, vals Array(Decimal(38, 10))) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO dec_arr_t VALUES          (1, ['123456789012345678.0000000001']),          (2, ['123456789012345678.0000000002'])",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT id FROM dec_arr_t WHERE has(vals, '123456789012345678.0000000001')")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(1)]],
        "exact Decimal array membership must distinguish values beyond f64 precision"
    );
    assert_eq!(
        db.query("SELECT id FROM dec_arr_t WHERE has(vals, '123456789012345678.000000000100')")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(1)]],
        "exact Decimal array membership must match equivalent trailing-zero scales"
    );
}


#[test]
fn alter_delete_ttl_delete_and_array_concat_preserve_large_u64_array_rows() {

    let tmp = make_temp_dir("alter_ttl_concat_u64_arr");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query(
        "CREATE TABLE docs_u64_ttl (
            id UInt64,
            ts DateTime64(9),
            ids Array(UInt64),
            more Array(UInt64)
        ) ENGINE = MergeTree ORDER BY id
        TTL ts + INTERVAL 1 SECOND DELETE WHERE NOT has(ids, 14695981039346656037)",
    )
    .unwrap();
    db.query(
        "INSERT INTO docs_u64_ttl VALUES
         (1, '2020-01-01 00:00:00', [14695981039346656037, 7], [10]),
         (2, '2020-01-01 00:00:00', [42], [14695981039346656037]),
         (3, '2020-01-01 00:00:00', [99], [100])",
    )
    .unwrap();

    // 1. Computed array expression (`arrayConcat`) preserves declared Array(UInt64) element type.
    assert_eq!(
        db.query("SELECT id FROM docs_u64_ttl WHERE has(arrayConcat(ids, more), 14695981039346656037) ORDER BY id")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]],
        "has(arrayConcat(ids, more), large_u64) must match rows from both columns"
    );

    // 2. Replicated level-3 `ALTER TABLE ... DELETE WHERE NOT has(...)` must preserve matching rows
    // for both large u64 > i64::MAX and string-encoded integer parameters ('7').
    db.query(
        "CREATE TABLE docs_u64_alter (id UInt64, ids Array(UInt64)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO docs_u64_alter VALUES (1, [14695981039346656037, 7]), (2, [42])",
    )
    .unwrap();
    db.query("ALTER TABLE docs_u64_alter DELETE WHERE NOT has(ids, 14695981039346656037)")
        .unwrap();
    db.query("ALTER TABLE docs_u64_alter DELETE WHERE NOT has(ids, '7')")
        .unwrap();
    assert_eq!(
        db.query("SELECT id FROM docs_u64_alter ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1)]],
        "replicated level-3 ALTER TABLE DELETE WHERE NOT has(...) must keep row 1"
    );

    // 3. `TTL ... DELETE WHERE NOT has(ids, large_u64)` enforced via OPTIMIZE TABLE must keep row 1
    // and expire rows 2 and 3.
    db.query("OPTIMIZE TABLE docs_u64_ttl FINAL").unwrap();
    assert_eq!(
        db.query("SELECT id FROM docs_u64_ttl ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(1)]],
        "TTL DELETE WHERE NOT has(ids, large_u64) must keep row 1 and delete rows without the target"
    );
}
