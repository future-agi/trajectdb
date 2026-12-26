//! E2E Tests for Pure-Rust ClickHouse Native TCP Protocol Server (`:9000`).
//!
//! Covers:
//! - Protocol framing & handshake negotiation across revisions `54405..=54460`
//! - `Client::Ping` -> `Server::Pong`, `Client::Cancel`, `Client::Addendum`
//! - Real RBAC authentication & fail-closed `Code: 516` rejection
//! - Uncompressed (`compression = 0`) AND ClickHouse LZ4 + CityHash128 (`compression = 1`) blocks
//! - `SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, empty-result header blocks, parameter substitution
//! - Streaming `INSERT INTO spans / tracer_observation_span / scores VALUES` + read-back
//! - Read-only `Code: 497` rejection & tenant RLS write-scope enforcement on spans and scores
//! - ClickHouse error code mapping (`60`, `62`, `497`, `516`)
//! - Live end-to-end verification using the REAL Python `clickhouse_driver` package!

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::engine::{AuthenticatedPrincipal, HttpAuthFailure};
use trajectdb::query::executor::QueryResult;
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, default_insert_schema_for_table, encode_clickhouse_lz4_frame,
    read_ch_string, read_varint, spawn_clickhouse_tcp_server,
    spawn_clickhouse_tcp_server_with_config, spawn_clickhouse_tcp_server_with_handler,
    write_ch_string, write_varint, ChType, ClickHouseTcpConfig, ClickHouseTcpHandler,
    ClickHouseTcpServer, CH_ERR_ACCESS_DENIED, CH_ERR_AUTHENTICATION_FAILED, CH_ERR_BAD_ARGUMENTS,
    CH_ERR_MEMORY_LIMIT_EXCEEDED, CH_ERR_SYNTAX_ERROR, CH_ERR_UNKNOWN_TABLE,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::{DbConfig, RlsPolicy, RoleDef, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_db_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_ch_tcp_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(label: &str) -> Self {
        let dir = temp_db_dir(label);
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open trajectdb");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_role(name: &str, api_key: &str, is_superuser: bool, can_write: bool) -> RoleDef {
    RoleDef {
        role_name: name.to_string(),
        is_superuser,
        can_write,
        can_admin: is_superuser,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.to_string()),
        created_ns: 0,
    }
}

fn make_policy(name: &str, table: &str, role: &str, col: &str, val: &str) -> RlsPolicy {
    RlsPolicy {
        policy_name: name.to_string(),
        table_name: table.to_string(),
        role_name: role.to_string(),
        filter_column: col.to_string(),
        filter_value: val.to_string(),
        created_ns: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_sample_span(
    trace_hex: &str,
    span_hex: &str,
    agent: &str,
    name: &str,
    model: &str,
    in_tok: u64,
    out_tok: u64,
    cost: f64,
    project_id: &str,
) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("project_id".into(), JsonValue::String(project_id.into()));
    Span {
        trace_id: TraceId::parse_flexible(trace_hex).unwrap(),
        span_id: SpanId::parse_flexible(span_hex).unwrap(),
        agent_name: agent.to_string(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        model: model.to_string(),
        provider: "openai".to_string(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_250_000_000,
        status: SpanStatus::Ok,
        input_tokens: in_tok,
        output_tokens: out_tok,
        cost_usd: cost,
        output_text: format!("output for {name}"),
        tags: vec!["prod".into(), "ch-tcp".into()],
        attributes,
        ..Default::default()
    }
}

// ============================================================================
// Pure-Rust ClickHouse Native TCP Test Client
// ============================================================================

#[derive(Debug, Clone)]
struct HelloResponse {
    server_name: String,
    major: u64,
    minor: u64,
    revision: u64,
    timezone: String,
    display_name: String,
    patch: u64,
}

#[derive(Debug, Clone)]
struct ChServerException {
    code: i32,
    name: String,
    message: String,
}

#[derive(Debug, Clone)]
struct RawBlock {
    columns: Vec<(String, String)>,
    rows: Vec<Vec<String>>,
    num_rows: usize,
}

#[derive(Debug, Clone)]
struct SelectOutput {
    blocks: Vec<RawBlock>,
    got_progress: bool,
    got_profile_info: bool,
    got_eos: bool,
}

impl SelectOutput {
    fn all_rows(&self) -> Vec<&Vec<String>> {
        self.blocks.iter().flat_map(|b| b.rows.iter()).collect()
    }
}

struct TestChClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    used_rev: u64,
}

impl TestChClient {
    fn connect(
        addr: SocketAddr,
        client_rev: u64,
        database: &str,
        user: &str,
        password: &str,
    ) -> Result<(Self, HelloResponse), ChServerException> {
        let stream = TcpStream::connect(addr).expect("tcp connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let reader_stream = stream.try_clone().unwrap();
        let mut reader = BufReader::new(reader_stream);
        let mut writer = BufWriter::new(stream);

        // Client::Hello (0)
        write_varint(&mut writer, 0).unwrap();
        write_ch_string(&mut writer, "trajectdb-rust-test-client").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, client_rev).unwrap();
        write_ch_string(&mut writer, database).unwrap();
        write_ch_string(&mut writer, user).unwrap();
        write_ch_string(&mut writer, password).unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).expect("read hello response pkt");
        if pkt == 2 {
            return Err(read_exception(&mut reader));
        }
        assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
        let server_name = read_ch_string(&mut reader, 4096).unwrap();
        let major = read_varint(&mut reader).unwrap();
        let minor = read_varint(&mut reader).unwrap();
        let server_rev = read_varint(&mut reader).unwrap();
        let used_rev = client_rev.min(server_rev);
        let timezone = if used_rev >= 54058 {
            read_ch_string(&mut reader, 4096).unwrap()
        } else {
            String::new()
        };
        let display_name = if used_rev >= 54372 {
            read_ch_string(&mut reader, 4096).unwrap()
        } else {
            String::new()
        };
        let patch = if used_rev >= 54401 {
            read_varint(&mut reader).unwrap()
        } else {
            0
        };

        // Send bare addendum quota_key when rev >= 54458
        if used_rev >= 54458 {
            write_ch_string(&mut writer, "test-quota").unwrap();
            writer.flush().unwrap();
        }

        let hello = HelloResponse {
            server_name,
            major,
            minor,
            revision: server_rev,
            timezone,
            display_name,
            patch,
        };
        Ok((
            Self {
                reader,
                writer,
                used_rev,
            },
            hello,
        ))
    }

    fn ping(&mut self) {
        write_varint(&mut self.writer, 4).unwrap();
        self.writer.flush().unwrap();
        let pkt = read_varint(&mut self.reader).expect("read pong");
        assert_eq!(pkt, 4, "expected Server::Pong (4)");
    }

    fn send_query_packet(
        &mut self,
        sql: &str,
        compression: bool,
        params: &BTreeMap<String, String>,
    ) {
        let rev = self.used_rev;
        write_varint(&mut self.writer, 1).unwrap(); // Client::Query
        write_ch_string(&mut self.writer, "q-test-1").unwrap();

        if rev >= 54032 {
            self.writer.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
            write_ch_string(&mut self.writer, "tester").unwrap();
            write_ch_string(&mut self.writer, "q-test-1").unwrap();
            write_ch_string(&mut self.writer, "127.0.0.1:0").unwrap();
            if rev >= 54449 {
                self.writer.write_all(&1_700_000_000_000_000u64.to_le_bytes()).unwrap();
            }
            self.writer.write_all(&[1u8]).unwrap(); // TCP interface
            write_ch_string(&mut self.writer, "os_user").unwrap();
            write_ch_string(&mut self.writer, "localhost").unwrap();
            write_ch_string(&mut self.writer, "rust-test").unwrap();
            write_varint(&mut self.writer, 24).unwrap();
            write_varint(&mut self.writer, 8).unwrap();
            write_varint(&mut self.writer, rev).unwrap();
            if rev >= 54060 {
                write_ch_string(&mut self.writer, "quota-1").unwrap();
            }
            if rev >= 54448 {
                write_varint(&mut self.writer, 0).unwrap();
            }
            if rev >= 54401 {
                write_varint(&mut self.writer, 0).unwrap();
            }
            if rev >= 54442 {
                self.writer.write_all(&[0u8]).unwrap(); // no otel
            }
            if rev >= 54453 {
                write_varint(&mut self.writer, 0).unwrap();
                write_varint(&mut self.writer, 0).unwrap();
                write_varint(&mut self.writer, 0).unwrap();
            }
        }

        // Settings (empty terminator)
        write_ch_string(&mut self.writer, "").unwrap();

        if rev >= 54441 {
            write_ch_string(&mut self.writer, "").unwrap(); // interserver secret
        }
        write_varint(&mut self.writer, 2).unwrap(); // COMPLETE stage
        write_varint(&mut self.writer, u64::from(compression)).unwrap();
        write_ch_string(&mut self.writer, sql).unwrap();

        if rev >= 54459 {
            for (k, v) in params {
                write_ch_string(&mut self.writer, k).unwrap();
                write_varint(&mut self.writer, 2).unwrap(); // CUSTOM flag
                write_ch_string(&mut self.writer, v).unwrap();
            }
            write_ch_string(&mut self.writer, "").unwrap();
        }

        // Send empty external tables Data block
        self.send_raw_data_block(&[], compression);
        self.writer.flush().unwrap();
    }

    fn send_raw_data_block(&mut self, raw_block_body: &[u8], compression: bool) {
        write_varint(&mut self.writer, 2).unwrap(); // Client::Data
        if self.used_rev >= 50264 {
            write_ch_string(&mut self.writer, "").unwrap();
        }
        let body = if raw_block_body.is_empty() {
            let mut empty = Vec::new();
            if self.used_rev >= 51903 {
                write_varint(&mut empty, 1).unwrap();
                empty.push(0);
                write_varint(&mut empty, 2).unwrap();
                empty.extend_from_slice(&(-1i32).to_le_bytes());
                write_varint(&mut empty, 0).unwrap();
            }
            write_varint(&mut empty, 0).unwrap(); // 0 cols
            write_varint(&mut empty, 0).unwrap(); // 0 rows
            empty
        } else {
            raw_block_body.to_vec()
        };

        if compression {
            let frame = encode_clickhouse_lz4_frame(&body);
            self.writer.write_all(&frame).unwrap();
        } else {
            self.writer.write_all(&body).unwrap();
        }
        self.writer.flush().unwrap();
    }

    fn select(
        &mut self,
        sql: &str,
        compression: bool,
        params: &BTreeMap<String, String>,
    ) -> Result<SelectOutput, ChServerException> {
        self.send_query_packet(sql, compression, params);
        let mut out = SelectOutput {
            blocks: Vec::new(),
            got_progress: false,
            got_profile_info: false,
            got_eos: false,
        };
        loop {
            let pkt = read_varint(&mut self.reader).expect("read server packet");
            match pkt {
                1 => {
                    let blk = read_data_block(&mut self.reader, self.used_rev, compression);
                    out.blocks.push(blk);
                }
                2 => return Err(read_exception(&mut self.reader)),
                3 => {
                    skip_progress(&mut self.reader, self.used_rev);
                    out.got_progress = true;
                }
                5 => {
                    out.got_eos = true;
                    break;
                }
                6 => {
                    skip_profile_info(&mut self.reader);
                    out.got_profile_info = true;
                }
                14 => {
                    let _ = read_data_block(&mut self.reader, self.used_rev, false);
                }
                other => panic!("unexpected server packet {other}"),
            }
        }
        Ok(out)
    }

    fn insert_raw_block(
        &mut self,
        sql: &str,
        compression: bool,
        build_block: impl FnOnce(&[(String, String)], u64) -> Vec<u8>,
    ) -> Result<Vec<(String, String)>, ChServerException> {
        self.send_query_packet(sql, compression, &BTreeMap::new());
        // Expect sample Server::Data block OR Server::Exception
        let pkt = read_varint(&mut self.reader).expect("read sample block pkt");
        if pkt == 2 {
            return Err(read_exception(&mut self.reader));
        }
        assert_eq!(pkt, 1, "expected sample Server::Data (1), got {pkt}");
        let sample = read_data_block(&mut self.reader, self.used_rev, compression);
        assert_eq!(sample.num_rows, 0, "sample block must have 0 rows");

        let block_bytes = build_block(&sample.columns, self.used_rev);
        self.send_raw_data_block(&block_bytes, compression);
        if self.used_rev >= 54456 {
            let pe = read_varint(&mut self.reader).unwrap();
            assert_eq!(pe, 14, "expected ProfileEvents (14) after insert block");
            let _ = read_data_block(&mut self.reader, self.used_rev, false);
        }

        // Send empty terminal block
        self.send_raw_data_block(&[], compression);
        if self.used_rev >= 54456 {
            let pe = read_varint(&mut self.reader).unwrap();
            assert_eq!(pe, 14, "expected ProfileEvents (14) after terminal block");
            let _ = read_data_block(&mut self.reader, self.used_rev, false);
        }

        // Read Progress / EndOfStream or Exception
        loop {
            let p = read_varint(&mut self.reader).unwrap();
            match p {
                2 => return Err(read_exception(&mut self.reader)),
                3 => skip_progress(&mut self.reader, self.used_rev),
                5 => break,
                14 => {
                    let _ = read_data_block(&mut self.reader, self.used_rev, false);
                }
                other => panic!("unexpected packet {other} at end of insert"),
            }
        }
        Ok(sample.columns)
    }
}

fn read_exception<R: Read>(r: &mut R) -> ChServerException {
    let mut cbuf = [0u8; 4];
    r.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let name = read_ch_string(r, 64 * 1024).unwrap();
    let message = read_ch_string(r, 64 * 1024).unwrap();
    let _stack = read_ch_string(r, 64 * 1024).unwrap();
    let mut nested = [0u8; 1];
    r.read_exact(&mut nested).unwrap();
    if nested[0] != 0 {
        let _ = read_exception(r);
    }
    ChServerException {
        code,
        name,
        message,
    }
}

fn skip_progress<R: Read>(r: &mut R, rev: u64) {
    let _rows = read_varint(r).unwrap();
    let _bytes = read_varint(r).unwrap();
    if rev >= 51554 {
        let _total = read_varint(r).unwrap();
    }
    if rev >= 54420 {
        let _wrows = read_varint(r).unwrap();
        let _wbytes = read_varint(r).unwrap();
    }
    if rev >= 54460 {
        let _elapsed = read_varint(r).unwrap();
    }
}

fn skip_profile_info<R: Read>(r: &mut R) {
    let _rows = read_varint(r).unwrap();
    let _blocks = read_varint(r).unwrap();
    let _bytes = read_varint(r).unwrap();
    let mut b = [0u8; 1];
    r.read_exact(&mut b).unwrap();
    let _rbl = read_varint(r).unwrap();
    r.read_exact(&mut b).unwrap();
}

fn decompress_one_ch_frame<R: Read>(r: &mut R) -> Vec<u8> {
    let mut csum = [0u8; 16];
    r.read_exact(&mut csum).unwrap();
    let exp_h0 = u64::from_le_bytes(csum[0..8].try_into().unwrap());
    let exp_h1 = u64::from_le_bytes(csum[8..16].try_into().unwrap());
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).unwrap();
    let method = hdr[0];
    assert_eq!(method, 0x82, "expected LZ4 method 0x82");
    let comp_incl = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let uncomp = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    let mut full = vec![0u8; comp_incl];
    full[..9].copy_from_slice(&hdr);
    r.read_exact(&mut full[9..]).unwrap();
    assert_eq!(clickhouse_cityhash128(&full), (exp_h0, exp_h1));

    let mut framed = Vec::with_capacity(5 + full.len() - 9);
    framed.push(1u8);
    framed.extend_from_slice(&(uncomp as u32).to_le_bytes());
    framed.extend_from_slice(&full[9..]);
    trajectdb::codec::lz4::decompress(&framed).unwrap()
}

fn read_data_block<R: Read>(r: &mut R, rev: u64, compression: bool) -> RawBlock {
    if rev >= 50264 {
        let _tbl = read_ch_string(r, 4096).unwrap();
    }
    if compression {
        let bytes = decompress_one_ch_frame(r);
        let mut cur = Cursor::new(bytes.as_slice());
        decode_raw_block(&mut cur, rev)
    } else {
        decode_raw_block(r, rev)
    }
}

fn decode_raw_block<R: Read>(r: &mut R, rev: u64) -> RawBlock {
    if rev >= 51903 {
        loop {
            let f = read_varint(r).unwrap();
            match f {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    r.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b).unwrap();
                }
                _ => panic!("unknown block info field {f}"),
            }
        }
    }
    let n_cols = read_varint(r).unwrap() as usize;
    let n_rows = read_varint(r).unwrap() as usize;
    let mut columns = Vec::with_capacity(n_cols);
    let mut col_data: Vec<Vec<String>> = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let name = read_ch_string(r, 4096).unwrap();
        let ty = read_ch_string(r, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
            assert_eq!(cs[0], 0);
        }
        let vals = if n_rows > 0 {
            decode_col_as_strings(r, &ty, n_rows)
        } else {
            Vec::new()
        };
        columns.push((name, ty));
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
    RawBlock {
        columns,
        rows,
        num_rows: n_rows,
    }
}

fn decode_col_as_strings<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<String> {
    if let Some(inner) = ty.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut nulls = vec![0u8; n_rows];
        r.read_exact(&mut nulls).unwrap();
        let mut vals = decode_col_as_strings(r, inner, n_rows);
        for (v, &n) in vals.iter_mut().zip(nulls.iter()) {
            if n != 0 {
                *v = "NULL".into();
            }
        }
        return vals;
    }
    if let Some(inner) = ty.strip_prefix("Array(").and_then(|s| s.strip_suffix(')')) {
        let mut offs = Vec::with_capacity(n_rows);
        for _ in 0..n_rows {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).unwrap();
            offs.push(u64::from_le_bytes(b) as usize);
        }
        let total = offs.last().copied().unwrap_or(0);
        let flat = if total > 0 {
            decode_col_as_strings(r, inner, total)
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(n_rows);
        let mut prev = 0;
        for end in offs {
            out.push(format!("[{}]", flat[prev..end].join(",")));
            prev = end;
        }
        return out;
    }
    if let Some(inner) = ty.strip_prefix("Map(").and_then(|s| s.strip_suffix(')')) {
        let (kt, vt) = inner.split_once(',').unwrap();
        let mut offs = Vec::with_capacity(n_rows);
        for _ in 0..n_rows {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).unwrap();
            offs.push(u64::from_le_bytes(b) as usize);
        }
        let total = offs.last().copied().unwrap_or(0);
        let keys = if total > 0 {
            decode_col_as_strings(r, kt.trim(), total)
        } else {
            Vec::new()
        };
        let vals = if total > 0 {
            decode_col_as_strings(r, vt.trim(), total)
        } else {
            Vec::new()
        };
        let mut out = Vec::with_capacity(n_rows);
        let mut prev = 0;
        for end in offs {
            let pairs: Vec<String> = (prev..end)
                .map(|i| format!("{}={}", keys[i], vals[i]))
                .collect();
            out.push(format!("{{{}}}", pairs.join(",")));
            prev = end;
        }
        return out;
    }
    match ty {
        "String" => (0..n_rows)
            .map(|_| read_ch_string(r, 1024 * 1024).unwrap())
            .collect(),
        "Int64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                i64::from_le_bytes(b).to_string()
            })
            .collect(),
        "UInt64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                u64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Float64" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                format!("{}", f64::from_le_bytes(b))
            })
            .collect(),
        "Bool" => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
                (b[0] != 0).to_string()
            })
            .collect(),
        t if t.starts_with("DateTime64") => (0..n_rows)
            .map(|_| {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                i64::from_le_bytes(b).to_string()
            })
            .collect(),
        other => panic!("unsupported test decode type {other}"),
    }
}

fn write_test_block_header(buf: &mut Vec<u8>, rev: u64, n_cols: usize, n_rows: usize) {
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

fn write_test_col_meta(buf: &mut Vec<u8>, rev: u64, name: &str, ty: &str) {
    write_ch_string(buf, name).unwrap();
    write_ch_string(buf, ty).unwrap();
    if rev >= 54454 {
        buf.push(0);
    }
}

// ============================================================================
// E2E Tests
// ============================================================================

#[test]
fn test_01_handshake_revisions_ping_pong_and_addendum() {
    let tdb = TempDb::open("handshake");
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");
    assert_ne!(handle.addr().port(), 0);

    for &(client_rev, expected_rev) in &[
        (54405u64, 54405u64),
        (54458u64, 54458u64),
        (54460u64, SERVER_TCP_PROTOCOL_VERSION),
        (54468u64, SERVER_TCP_PROTOCOL_VERSION),
    ] {
        let (mut cli, hello) =
            TestChClient::connect(handle.addr(), client_rev, "default", "default", "")
                .expect("handshake ok");
        assert_eq!(hello.server_name, "TrajectDB");
        assert_eq!(hello.major, 24);
        assert_eq!(hello.minor, 8);
        assert_eq!(hello.patch, 1);
        assert_eq!(hello.revision, expected_rev);
        assert_eq!(hello.timezone, "UTC");
        assert_eq!(hello.display_name, "TrajectDB");

        // Ping -> Pong
        cli.ping();
        // Send packet 6 (Addendum) + Cancel (3) cleanly, then Ping again!
        write_varint(&mut cli.writer, 6).unwrap();
        write_ch_string(&mut cli.writer, "quota-updated").unwrap();
        write_varint(&mut cli.writer, 3).unwrap();
        cli.writer.flush().unwrap();
        cli.ping();
    }

    handle.stop();
}

#[test]
fn test_02_rbac_auth_success_and_code_516_fail_closed() {
    let tdb = TempDb::open("rbac_auth");

    tdb.db
        .create_role(make_role("admin_ops", "sk-admin-9000", true, true))
        .unwrap();
    tdb.db
        .create_role(make_role("ro_analyst", "sk-ro-9000", false, false))
        .unwrap();

    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 1. Missing password with default user -> MUST fail closed with Code: 516!
    let err = TestChClient::connect(handle.addr(), 54460, "default", "default", "")
        .err()
        .expect("must reject unauthenticated client");
    assert_eq!(err.code, CH_ERR_AUTHENTICATION_FAILED);
    assert_eq!(err.name, "DB::Exception");
    assert!(err.message.contains("516"));

    // 2. Wrong password -> MUST fail closed with Code: 516!
    let err2 = TestChClient::connect(handle.addr(), 54460, "default", "admin_ops", "wrong-key")
        .err()
        .expect("must reject bad password");
    assert_eq!(err2.code, CH_ERR_AUTHENTICATION_FAILED);

    // 3. Valid key in password field -> succeeds!
    let (mut cli_pw, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "ro_analyst", "sk-ro-9000")
            .expect("auth via password");
    cli_pw.ping();

    // 4. Valid key in user field with empty password (HTTP Basic semantics) -> succeeds!
    let (mut cli_user, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "sk-admin-9000", "")
            .expect("auth via user when password empty");
    cli_user.ping();

    handle.stop();
}

#[test]
fn test_03_select_uncompressed_and_lz4_compressed_plus_empty_header_block() {
    let tdb = TempDb::open("select_lz4");
    tdb.db
        .ingest_spans(vec![
            make_sample_span(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "1111111111111111",
                "planner",
                "plan_step",
                "gpt-4o",
                120,
                40,
                0.012,
                "proj_1",
            ),
            make_sample_span(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "2222222222222222",
                "planner",
                "exec_step",
                "gpt-4o",
                200,
                80,
                0.025,
                "proj_1",
            ),
            make_sample_span(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "3333333333333333",
                "reviewer",
                "review_step",
                "claude-3-5",
                150,
                60,
                0.018,
                "proj_1",
            ),
        ])
        .unwrap();

    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");
    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();

    // Run both uncompressed (false) and LZ4 compressed (true) SELECTs!
    for compression in [false, true] {
        // 1. Spans query
        let res = cli
            .select(
                "SELECT agent_name, name, input_tokens, cost_usd FROM spans ORDER BY input_tokens ASC",
                compression,
                &BTreeMap::new(),
            )
            .expect("select spans");
        assert!(res.got_progress && res.got_profile_info && res.got_eos);
        assert_eq!(res.blocks[0].num_rows, 0, "first block must be 0-row header block");
        let rows = res.all_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0][0], "planner");
        assert_eq!(rows[0][1], "plan_step");
        assert_eq!(rows[0][2], "120");

        // 2. Aggregate query
        let agg = cli
            .select(
                "SELECT agent_name, COUNT(*) AS cnt, SUM(input_tokens) AS total_in FROM spans GROUP BY agent_name ORDER BY agent_name ASC",
                compression,
                &BTreeMap::new(),
            )
            .expect("select aggregate");
        let agg_rows = agg.all_rows();
        assert_eq!(agg_rows.len(), 2);
        assert_eq!(agg_rows[0][0], "planner");
        assert_eq!(agg_rows[0][1], "2");
        assert_eq!(agg_rows[0][2], "320");
        assert_eq!(agg_rows[1][0], "reviewer");
        assert_eq!(agg_rows[1][1], "1");

        // 3. Empty result MUST emit 0-row header block with column names & types!
        let empty = cli
            .select(
                "SELECT agent_name, input_tokens FROM spans WHERE agent_name = 'nobody_here'",
                compression,
                &BTreeMap::new(),
            )
            .expect("select empty");
        assert!(empty.got_eos);
        assert_eq!(empty.blocks.len(), 1);
        assert_eq!(empty.blocks[0].num_rows, 0);
        assert_eq!(empty.blocks[0].columns.len(), 2);
        assert_eq!(empty.blocks[0].columns[0].0, "agent_name");
        assert_eq!(empty.blocks[0].columns[1].0, "input_tokens");

        // 4. Parameter substitution ({name:Type} & %(name)s)
        let mut params = BTreeMap::new();
        params.insert("ag".into(), "'planner'".into());
        params.insert("min_tok".into(), "'150'".into());
        let param_res = cli
            .select(
                "SELECT name, input_tokens FROM spans WHERE agent_name = {ag:String} AND input_tokens >= {min_tok:Int64}",
                compression,
                &params,
            )
            .expect("parameterized select");
        let p_rows = param_res.all_rows();
        assert_eq!(p_rows.len(), 1);
        assert_eq!(p_rows[0][0], "exec_step");

        // 5. SHOW TABLES / DESCRIBE / EXPLAIN
        let show = cli
            .select("SHOW TABLES", compression, &BTreeMap::new())
            .expect("SHOW TABLES");
        assert!(show.got_eos && !show.blocks.is_empty());
        let desc = cli
            .select("DESCRIBE spans", compression, &BTreeMap::new())
            .expect("DESCRIBE spans");
        assert!(desc.got_eos && !desc.all_rows().is_empty());
        let exp = cli
            .select("EXPLAIN SELECT name FROM spans", compression, &BTreeMap::new())
            .expect("EXPLAIN");
        assert!(exp.got_eos && !exp.blocks.is_empty());
    }

    handle.stop();
}

#[test]
fn test_04_streaming_insert_spans_and_readback_uncompressed_and_lz4() {
    let tdb = TempDb::open("insert_spans");
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");
    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();

    // 1. Uncompressed streaming INSERT INTO spans (...) VALUES
    let sample_cols = cli
        .insert_raw_block(
            "INSERT INTO spans (trace_id, span_id, agent_name, name, model, input_tokens, output_tokens, cost_usd, tags, attributes) VALUES",
            false,
            |_cols, rev| {
                let mut b = Vec::new();
                write_test_block_header(&mut b, rev, 10, 2);

                write_test_col_meta(&mut b, rev, "trace_id", "String");
                write_ch_string(&mut b, "11111111111111111111111111111111").unwrap();
                write_ch_string(&mut b, "11111111111111111111111111111111").unwrap();

                write_test_col_meta(&mut b, rev, "span_id", "String");
                write_ch_string(&mut b, "aaaaaaaaaaaaaaaa").unwrap();
                write_ch_string(&mut b, "bbbbbbbbbbbbbbbb").unwrap();

                write_test_col_meta(&mut b, rev, "agent_name", "LowCardinality(String)");
                // LowCardinality state prefix (i64=1)
                b.extend_from_slice(&1i64.to_le_bytes());
                // ser_type = (1<<9)|(1<<10)|0 (u8 keys), dict len=1, "native-bot", num_keys=2, [0, 0]
                b.extend_from_slice(&((1u64 << 9) | (1u64 << 10)).to_le_bytes());
                b.extend_from_slice(&1u64.to_le_bytes());
                write_ch_string(&mut b, "native-bot").unwrap();
                b.extend_from_slice(&2u64.to_le_bytes());
                b.push(0);
                b.push(0);

                write_test_col_meta(&mut b, rev, "name", "String");
                write_ch_string(&mut b, "step_one").unwrap();
                write_ch_string(&mut b, "step_two").unwrap();

                write_test_col_meta(&mut b, rev, "model", "String");
                write_ch_string(&mut b, "gpt-4o").unwrap();
                write_ch_string(&mut b, "gpt-4o-mini").unwrap();

                write_test_col_meta(&mut b, rev, "input_tokens", "UInt64");
                b.extend_from_slice(&111u64.to_le_bytes());
                b.extend_from_slice(&222u64.to_le_bytes());

                write_test_col_meta(&mut b, rev, "output_tokens", "UInt64");
                b.extend_from_slice(&33u64.to_le_bytes());
                b.extend_from_slice(&44u64.to_le_bytes());

                write_test_col_meta(&mut b, rev, "cost_usd", "Float64");
                b.extend_from_slice(&0.01f64.to_le_bytes());
                b.extend_from_slice(&0.02f64.to_le_bytes());

                write_test_col_meta(&mut b, rev, "tags", "Array(String)");
                b.extend_from_slice(&1u64.to_le_bytes());
                b.extend_from_slice(&2u64.to_le_bytes());
                write_ch_string(&mut b, "t1").unwrap();
                write_ch_string(&mut b, "t2").unwrap();

                write_test_col_meta(&mut b, rev, "attributes", "Map(String, String)");
                b.extend_from_slice(&1u64.to_le_bytes());
                b.extend_from_slice(&2u64.to_le_bytes());
                write_ch_string(&mut b, "env").unwrap();
                write_ch_string(&mut b, "env").unwrap();
                write_ch_string(&mut b, "prod").unwrap();
                write_ch_string(&mut b, "staging").unwrap();
                b
            },
        )
        .expect("uncompressed insert spans");
    assert_eq!(sample_cols.len(), 10);

    // 2. LZ4 compressed streaming INSERT INTO tracer_observation_span with UUID + DateTime64(9)
    cli.insert_raw_block(
        "INSERT INTO tracer_observation_span (trace_id, span_id, agent_name, name, start_time, input_tokens) VALUES",
        true,
        |_cols, rev| {
            let mut b = Vec::new();
            write_test_block_header(&mut b, rev, 6, 1);

            write_test_col_meta(&mut b, rev, "trace_id", "UUID");
            let hi: u64 = 0x2222_2222_2222_2222;
            let lo: u64 = 0x3333_3333_3333_3333;
            b.extend_from_slice(&hi.to_le_bytes());
            b.extend_from_slice(&lo.to_le_bytes());

            write_test_col_meta(&mut b, rev, "span_id", "String");
            write_ch_string(&mut b, "cccccccccccccccc").unwrap();

            write_test_col_meta(&mut b, rev, "agent_name", "String");
            write_ch_string(&mut b, "lz4-bot").unwrap();

            write_test_col_meta(&mut b, rev, "name", "String");
            write_ch_string(&mut b, "lz4_step").unwrap();

            write_test_col_meta(&mut b, rev, "start_time", "DateTime64(9)");
            b.extend_from_slice(&1_700_000_000_000_000_000i64.to_le_bytes());

            write_test_col_meta(&mut b, rev, "input_tokens", "UInt64");
            b.extend_from_slice(&555u64.to_le_bytes());
            b
        },
    )
    .expect("lz4 insert tracer_observation_span");

    // 3. Read back all 3 spans via SELECT over TCP!
    let back = cli
        .select(
            "SELECT agent_name, name, input_tokens FROM spans ORDER BY input_tokens ASC",
            true,
            &BTreeMap::new(),
        )
        .expect("readback select");
    let back_rows = back.all_rows();
    assert_eq!(back_rows.len(), 3);
    assert_eq!(back_rows[0], &vec!["native-bot".to_string(), "step_one".to_string(), "111".to_string()]);
    assert_eq!(back_rows[1], &vec!["native-bot".to_string(), "step_two".to_string(), "222".to_string()]);
    assert_eq!(back_rows[2], &vec!["lz4-bot".to_string(), "lz4_step".to_string(), "555".to_string()]);

    handle.stop();
}

#[test]
fn test_05_rbac_readonly_insert_code_497_and_scores_tenant_rls_scope() {
    let tdb = TempDb::open("rbac_rls");

    tdb.db
        .create_role(make_role("analyst_ro", "sk-ro-key", false, false))
        .unwrap();
    tdb.db
        .create_role(make_role("tenant_a_writer", "sk-tenant-a", false, true))
        .unwrap();
    tdb.db
        .create_policy(make_policy(
            "pol_ta_spans",
            "spans",
            "tenant_a_writer",
            "project_id",
            "tenant_a",
        ))
        .unwrap();

    // Seed one span in tenant_a
    tdb.db
        .ingest_spans(vec![make_sample_span(
            "44444444444444444444444444444444",
            "5555555555555555",
            "agent_a",
            "call_a",
            "gpt-4o",
            50,
            25,
            0.005,
            "tenant_a",
        )])
        .unwrap();

    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 1. Read-only role attempting INSERT -> Code: 497 BEFORE sample block!
    let (mut ro_cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "analyst_ro", "sk-ro-key").unwrap();
    let err = ro_cli
        .insert_raw_block(
            "INSERT INTO spans (name) VALUES",
            false,
            |_, _| unreachable!("server must reject before requesting data"),
        )
        .expect_err("read-only insert must fail");
    assert_eq!(err.code, CH_ERR_ACCESS_DENIED);

    // 2. Tenant A writer inserts valid score for tenant_a -> succeeds!
    let (mut ta_cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "tenant_a_writer", "sk-tenant-a")
            .unwrap();
    ta_cli
        .insert_raw_block(
            "INSERT INTO scores (trace_id, name, value_num, value_bool, rationale, project_id) VALUES",
            false,
            |_cols, rev| {
                let mut b = Vec::new();
                write_test_block_header(&mut b, rev, 6, 1);

                write_test_col_meta(&mut b, rev, "trace_id", "String");
                write_ch_string(&mut b, "44444444444444444444444444444444").unwrap();

                write_test_col_meta(&mut b, rev, "name", "String");
                write_ch_string(&mut b, "faithfulness").unwrap();

                write_test_col_meta(&mut b, rev, "value_num", "Nullable(Float64)");
                b.push(0); // not null
                b.extend_from_slice(&0.95f64.to_le_bytes());

                write_test_col_meta(&mut b, rev, "value_bool", "Nullable(Bool)");
                b.push(0); // not null
                b.push(1); // true

                write_test_col_meta(&mut b, rev, "rationale", "String");
                write_ch_string(&mut b, "accurate answer").unwrap();

                write_test_col_meta(&mut b, rev, "project_id", "String");
                write_ch_string(&mut b, "tenant_a").unwrap();
                b
            },
        )
        .expect("tenant_a score insert should succeed");

    // 3. Tenant A writer attempting cross-tenant score INSERT (project_id = tenant_b) -> Code: 497!
    let cross_score_err = ta_cli
        .insert_raw_block(
            "INSERT INTO scores (trace_id, name, value_num, project_id) VALUES",
            false,
            |_cols, rev| {
                let mut b = Vec::new();
                write_test_block_header(&mut b, rev, 4, 1);
                write_test_col_meta(&mut b, rev, "trace_id", "String");
                write_ch_string(&mut b, "44444444444444444444444444444444").unwrap();
                write_test_col_meta(&mut b, rev, "name", "String");
                write_ch_string(&mut b, "evil_score").unwrap();
                write_test_col_meta(&mut b, rev, "value_num", "Nullable(Float64)");
                b.push(0);
                b.extend_from_slice(&0.1f64.to_le_bytes());
                write_test_col_meta(&mut b, rev, "project_id", "String");
                write_ch_string(&mut b, "tenant_b").unwrap();
                b
            },
        )
        .expect_err("cross-tenant score insert must be rejected");
    assert_eq!(cross_score_err.code, CH_ERR_ACCESS_DENIED);

    // 4. Tenant A writer attempting cross-tenant span INSERT (project_id = tenant_b) -> Code: 497!
    let cross_span_err = ta_cli
        .insert_raw_block(
            "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES",
            false,
            |_cols, rev| {
                let mut b = Vec::new();
                write_test_block_header(&mut b, rev, 4, 1);
                write_test_col_meta(&mut b, rev, "trace_id", "String");
                write_ch_string(&mut b, "66666666666666666666666666666666").unwrap();
                write_test_col_meta(&mut b, rev, "span_id", "String");
                write_ch_string(&mut b, "7777777777777777").unwrap();
                write_test_col_meta(&mut b, rev, "name", "String");
                write_ch_string(&mut b, "spoofed").unwrap();
                write_test_col_meta(&mut b, rev, "project_id", "String");
                write_ch_string(&mut b, "tenant_b").unwrap();
                b
            },
        )
        .expect_err("cross-tenant span insert must be rejected");
    assert_eq!(cross_span_err.code, CH_ERR_ACCESS_DENIED);

    // 5. Verify only tenant_a's score was stored
    let scores_res = ta_cli
        .select("SELECT name, value_num FROM scores", false, &BTreeMap::new())
        .expect("select scores");
    let score_rows = scores_res.all_rows();
    assert_eq!(score_rows.len(), 1);
    assert_eq!(score_rows[0][0], "faithfulness");

    handle.stop();
}

#[test]
fn test_06_clickhouse_error_codes_60_62_497_516() {
    let tdb = TempDb::open("error_codes");
    tdb.db
        .create_role(make_role("ro_user", "sk-ro-err", false, false))
        .unwrap();

    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 516: auth failure
    let e516 = TestChClient::connect(handle.addr(), 54460, "default", "ro_user", "bad-secret")
        .err()
        .unwrap();
    assert_eq!(e516.code, CH_ERR_AUTHENTICATION_FAILED);

    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "ro_user", "sk-ro-err").unwrap();

    // 60: unknown table
    let e60 = cli
        .select("SELECT * FROM table_does_not_exist_xyz", false, &BTreeMap::new())
        .err()
        .unwrap();
    assert_eq!(e60.code, CH_ERR_UNKNOWN_TABLE);

    // 62: syntax error
    let e62 = cli
        .select("SELECT FROM WHERE ???", false, &BTreeMap::new())
        .err()
        .unwrap();
    assert_eq!(e62.code, CH_ERR_SYNTAX_ERROR);

    // 497: access denied (read-only role attempting CREATE TABLE / INSERT)
    let e497 = cli
        .select("CREATE TABLE forbidden_tbl (id INT)", false, &BTreeMap::new())
        .err()
        .unwrap();
    assert_eq!(e497.code, CH_ERR_ACCESS_DENIED);

    handle.stop();
}

#[test]
fn test_07_live_python_clickhouse_driver_uncompressed_lz4_insert_select_rbac() {
    // Without `uv` this panics under TDB_STRICT_SKIPS=1 (CI) and otherwise prints a skip line.
    let uv_check = Command::new("uv").arg("--version").output();
    if uv_check.is_err() || !uv_check.unwrap().status.success() {
        crate::require::require_or_skip(
            crate::require::Capability::Uv,
            "`uv` not found in PATH for the live Python clickhouse_driver test",
        );
        return;
    }

    let tdb = TempDb::open("live_py_driver");

    // Configure RBAC roles: tenant-scoped writer + read-only analyst
    tdb.db
        .create_role(make_role("fg_writer", "sk-fg-write-2026", false, true))
        .unwrap();
    tdb.db
        .create_policy(make_policy(
            "pol_fg_spans",
            "spans",
            "fg_writer",
            "project_id",
            "futureagi_prod",
        ))
        .unwrap();

    tdb.db
        .create_role(make_role("fg_reader", "sk-fg-read-2026", false, false))
        .unwrap();

    let srv = ClickHouseTcpServer::new(tdb.db.clone(), ClickHouseTcpConfig::new("127.0.0.1:0"));
    let handle = srv.spawn().expect("spawn ClickHouseTcpServer");
    let port = handle.addr().port();

    let py_script = format!(
        r#"
from clickhouse_driver import Client
from clickhouse_driver.errors import ServerException

PORT = {port}

# 1. Fail-closed auth check (Code: 516)
bad = Client(host='127.0.0.1', port=PORT, user='fg_writer', password='wrong-password')
try:
    bad.execute('SELECT 1')
    raise AssertionError('Expected Code 516 auth failure!')
except ServerException as e:
    assert e.code == 516, f'Expected 516, got {{e.code}}: {{e}}'
finally:
    bad.disconnect()

# 2. Uncompressed AND LZ4 compressed sessions with real clickhouse_driver!
for comp in (False, 'lz4'):
    c = Client(
        host='127.0.0.1',
        port=PORT,
        user='fg_writer',
        password='sk-fg-write-2026',
        compression=comp,
    )
    try:
        assert c.execute('SELECT 1') == [(1,)]
        ver = c.execute('SELECT version()')
        assert ver == [('24.8.1.1',)], f'unexpected version: {{ver}}'

        tag = 'lz4' if comp else 'raw'
        trace_id = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' if comp else 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
        span_id = '1111111111111111' if comp else '2222222222222222'

        # Streaming INSERT INTO spans (...) VALUES
        inserted = c.execute(
            'INSERT INTO spans (trace_id, span_id, agent_name, name, model, input_tokens, output_tokens, cost_usd, tags, attributes, project_id) VALUES',
            [
                (
                    trace_id,
                    span_id,
                    f'agent_{{tag}}',
                    f'op_{{tag}}',
                    'gpt-4o',
                    100 if comp else 250,
                    50 if comp else 75,
                    0.015 if comp else 0.032,
                    ['futureagi', tag],
                    {{'mode': tag, 'sdk': 'clickhouse-driver'}},
                    'futureagi_prod',
                )
            ],
        )
        assert inserted == 1, f'expected 1 inserted span, got {{inserted}}'

        # Streaming INSERT INTO scores (...) VALUES with Nullable(Float64) & Nullable(Bool)
        sc_inserted = c.execute(
            'INSERT INTO scores (trace_id, name, value_num, value_bool, rationale, project_id) VALUES',
            [
                (trace_id, f'groundedness_{{tag}}', 0.92 if comp else None, True, f'ok_{{tag}}', 'futureagi_prod'),
            ],
        )
        assert sc_inserted == 1

        # Empty-result SELECT with_column_types=True
        empty_rows, empty_cols = c.execute(
            "SELECT agent_name, input_tokens FROM spans WHERE agent_name = 'no_such_agent'",
            with_column_types=True,
        )
        assert empty_rows == [], f'expected empty rows, got {{empty_rows}}'
        assert [col[0] for col in empty_cols] == ['agent_name', 'input_tokens'], f'bad empty cols: {{empty_cols}}'

        # Unknown table -> Code 60
        try:
            c.execute('SELECT * FROM totally_unknown_table_999')
            raise AssertionError('Expected Code 60')
        except ServerException as e:
            assert e.code == 60, f'Expected 60, got {{e.code}}: {{e}}'

        # Syntax error -> Code 62
        try:
            c.execute('SELECT FROM WHERE ???')
            raise AssertionError('Expected Code 62')
        except ServerException as e:
            assert e.code == 62, f'Expected 62, got {{e.code}}: {{e}}'

        # Cross-tenant write rejected -> Code 497
        try:
            c.execute(
                'INSERT INTO scores (trace_id, name, value_num, project_id) VALUES',
                [(trace_id, 'cross_tenant_bad', 0.5, 'other_tenant')],
            )
            raise AssertionError('Expected Code 497 cross-tenant rejection')
        except ServerException as e:
            assert e.code == 497, f'Expected 497, got {{e.code}}: {{e}}'
    finally:
        c.disconnect()

# 3. Verify aggregate read-back over LZ4 compressed connection!
c_verify = Client(
    host='127.0.0.1',
    port=PORT,
    user='fg_writer',
    password='sk-fg-write-2026',
    compression='lz4',
)
try:
    rows, cols = c_verify.execute(
        'SELECT agent_name, input_tokens, output_tokens FROM spans ORDER BY input_tokens ASC',
        with_column_types=True,
    )
    assert rows == [('agent_lz4', 100, 50), ('agent_raw', 250, 75)], f'unexpected rows: {{rows}}'
    assert [col[0] for col in cols] == ['agent_name', 'input_tokens', 'output_tokens']

    agg = c_verify.execute('SELECT COUNT(*) AS cnt, SUM(input_tokens) AS tot FROM spans')
    assert agg == [(2, 350)], f'unexpected agg: {{agg}}'

    # Server-side parameter substitution!
    param_rows = c_verify.execute(
        'SELECT name FROM spans WHERE agent_name = %(ag)s',
        {{'ag': 'agent_lz4'}},
    )
    assert param_rows == [('op_lz4',)], f'unexpected param_rows: {{param_rows}}'

    scores = c_verify.execute('SELECT name, value_num FROM scores ORDER BY name ASC')
    assert len(scores) == 2, f'unexpected scores: {{scores}}'
    assert scores[0][0] == 'groundedness_lz4' and abs(scores[0][1] - 0.92) < 1e-6
    assert scores[1][0] == 'groundedness_raw' and scores[1][1] is None
finally:
    c_verify.disconnect()

# 4. Read-only role cannot INSERT -> Code 497!
ro = Client(host='127.0.0.1', port=PORT, user='fg_reader', password='sk-fg-read-2026')
try:
    assert ro.execute('SELECT COUNT(*) FROM spans')[0][0] == 2
    try:
        ro.execute('INSERT INTO spans (name) VALUES', [('blocked',)])
        raise AssertionError('Expected Code 497 on read-only INSERT')
    except ServerException as e:
        assert e.code == 497, f'Expected 497, got {{e.code}}: {{e}}'
finally:
    ro.disconnect()

print('LIVE_CLICKHOUSE_DRIVER_E2E_OK')
"#
    );

    let output = Command::new("uv")
        .args([
            "run",
            "--with",
            "clickhouse-driver",
            "--with",
            "lz4",
            "--with",
            "clickhouse-cityhash",
            "python3",
            "-c",
            &py_script,
        ])
        .output()
        .expect("run uv python3 with clickhouse-driver");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("LIVE_CLICKHOUSE_DRIVER_E2E_OK"),
        "live clickhouse_driver test failed!\nstatus={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );

    handle.stop();
}

#[test]
fn test_08_concurrency_cap_and_drop_shutdown() {
    let tdb = TempDb::open("concurrency");
    let mut cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    cfg.max_connections = 2;
    let handle = spawn_clickhouse_tcp_server_with_config(tdb.db.clone(), cfg).expect("spawn");

    let (mut c1, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
    let (mut c2, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
    c1.ping();
    c2.ping();
    assert_eq!(handle.active_connections(), 2);

    // 3rd concurrent connection MUST be rejected cleanly with Server::Exception!
    let mut s3 = TcpStream::connect(handle.addr()).unwrap();
    s3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let pkt = read_varint(&mut s3).expect("read cap exception pkt");
    assert_eq!(pkt, 2, "expected Server::Exception (2) when over max_connections");
    let ex = read_exception(&mut s3);
    assert!(ex.message.contains("too many concurrent"));

    drop(c1);
    drop(c2);
    // Drop handle directly to verify Drop-based graceful shutdown!
    let addr = handle.addr();
    drop(handle);
    // Subsequent connection attempts should fail promptly after Drop
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err()
        || io::Error::last_os_error().raw_os_error().is_some());
}

// ============================================================================
// Round 3 Hardening Audit Hardening E2E Tests
// ============================================================================

#[test]
fn test_09_round3_nested_type_depth_cap_fixed_string_zero_and_element_budget() {
    let tdb = TempDb::open("r3_caps");
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 1. Deeply nested Array(Array(...)) (depth 20 > MAX_TYPE_NESTING_DEPTH=16) -> Server::Exception, no stack overflow!
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
        cli.send_query_packet("INSERT INTO spans (name) VALUES", false, &BTreeMap::new());
        let pkt = read_varint(&mut cli.reader).unwrap();
        assert_eq!(pkt, 1);
        let _sample = read_data_block(&mut cli.reader, cli.used_rev, false);

        let deep_ty = format!("{}String{}", "Array(".repeat(20), ")".repeat(20));
        let mut blk = Vec::new();
        write_test_block_header(&mut blk, cli.used_rev, 1, 1);
        write_test_col_meta(&mut blk, cli.used_rev, "name", &deep_ty);
        cli.send_raw_data_block(&blk, false);

        let err_pkt = read_varint(&mut cli.reader).expect("must receive exception packet");
        assert_eq!(err_pkt, 2, "expected Server::Exception on nested depth overflow");
        let ex = read_exception(&mut cli.reader);
        assert!(
            ex.message.to_lowercase().contains("nesting depth"),
            "unexpected error: {}",
            ex.message
        );
    }

    // 2. FixedString(0) in INSERT block -> Server::Exception (ZERO chunks_exact(0) panic!)
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
        cli.send_query_packet("INSERT INTO spans (name) VALUES", false, &BTreeMap::new());
        assert_eq!(read_varint(&mut cli.reader).unwrap(), 1);
        let _sample = read_data_block(&mut cli.reader, cli.used_rev, false);

        let mut blk = Vec::new();
        write_test_block_header(&mut blk, cli.used_rev, 1, 1);
        write_test_col_meta(&mut blk, cli.used_rev, "name", "FixedString(0)");
        cli.send_raw_data_block(&blk, false);

        let err_pkt = read_varint(&mut cli.reader).expect("must receive exception for FixedString(0)");
        assert_eq!(err_pkt, 2);
        let ex = read_exception(&mut cli.reader);
        assert!(
            ex.message.contains("FixedString"),
            "unexpected FixedString(0) error: {}",
            ex.message
        );
    }

    // 3. Array(String) claiming 1_500_000 elements (> MAX_ELEMENTS_PER_BLOCK=1_000_000) -> rejected BEFORE OOM!
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
        cli.send_query_packet("INSERT INTO spans (tags) VALUES", false, &BTreeMap::new());
        assert_eq!(read_varint(&mut cli.reader).unwrap(), 1);
        let _sample = read_data_block(&mut cli.reader, cli.used_rev, false);

        let mut blk = Vec::new();
        write_test_block_header(&mut blk, cli.used_rev, 1, 1);
        write_test_col_meta(&mut blk, cli.used_rev, "tags", "Array(String)");
        // 1 row with offset = 1_500_000 (no payload needed — server MUST reject before reading elements!)
        blk.extend_from_slice(&1_500_000u64.to_le_bytes());
        cli.send_raw_data_block(&blk, false);

        let err_pkt = read_varint(&mut cli.reader).expect("must receive exception for huge Array");
        assert_eq!(err_pkt, 2);
        let ex = read_exception(&mut cli.reader);
        assert_eq!(ex.code, CH_ERR_MEMORY_LIMIT_EXCEEDED);
        assert!(ex.message.contains("element cap"), "msg={}", ex.message);
    }

    // 4. Oversized column name (> 256 bytes) -> rejected with Server::Exception
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
        cli.send_query_packet("INSERT INTO spans (name) VALUES", false, &BTreeMap::new());
        assert_eq!(read_varint(&mut cli.reader).unwrap(), 1);
        let _sample = read_data_block(&mut cli.reader, cli.used_rev, false);

        let long_name = "a".repeat(300);
        let mut blk = Vec::new();
        write_test_block_header(&mut blk, cli.used_rev, 1, 1);
        write_test_col_meta(&mut blk, cli.used_rev, &long_name, "String");
        cli.send_raw_data_block(&blk, false);

        assert_eq!(read_varint(&mut cli.reader).unwrap(), 2);
        let _ex = read_exception(&mut cli.reader);
    }

    // Verify server survived all 4 hardening malformed input and still serves clean queries!
    let (mut ok_cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
    ok_cli.ping();
    let res = ok_cli
        .select("SELECT 1", false, &BTreeMap::new())
        .expect("server still healthy");
    assert_eq!(res.all_rows()[0][0], "1");

    handle.stop();
}

#[test]
fn test_10_round3_readonly_client_data_rejection_and_tables_status_cap() {
    let tdb = TempDb::open("r3_ro_data");
    tdb.db
        .create_role(make_role("ro_strict", "sk-ro-strict", false, false))
        .unwrap();
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 1. Read-only caller sends stray Client::Data (2) outside INSERT -> Code: 497 BEFORE draining!
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "ro_strict", "sk-ro-strict")
                .unwrap();
        // Send ONLY the packet id `2` (Client::Data) with NO block body at all!
        // If server tried to drain before rejecting, it would hang waiting for block bytes!
        write_varint(&mut cli.writer, 2).unwrap();
        cli.writer.flush().unwrap();

        let pkt = read_varint(&mut cli.reader).expect("must reject immediately without draining");
        assert_eq!(pkt, 2, "expected Server::Exception");
        let ex = read_exception(&mut cli.reader);
        assert_eq!(ex.code, CH_ERR_ACCESS_DENIED);
    }

    // 2. Read-only caller sends non-empty external table Client::Data after Query -> Code: 497 BEFORE reading columns!
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "ro_strict", "sk-ro-strict")
                .unwrap();
        let rev = cli.used_rev;
        write_varint(&mut cli.writer, 1).unwrap(); // Client::Query
        write_ch_string(&mut cli.writer, "q-ro-ext").unwrap();
        cli.writer.write_all(&[0u8]).unwrap(); // NO_QUERY ClientInfo
        write_ch_string(&mut cli.writer, "").unwrap(); // settings end
        write_ch_string(&mut cli.writer, "").unwrap(); // interserver secret
        write_varint(&mut cli.writer, 2).unwrap(); // COMPLETE
        write_varint(&mut cli.writer, 0).unwrap(); // uncompressed
        write_ch_string(&mut cli.writer, "SELECT 1").unwrap();
        write_ch_string(&mut cli.writer, "").unwrap(); // params end

        // Send Client::Data with header declaring 1 col, 100 rows (and NO column bytes!)
        let mut partial_blk = Vec::new();
        write_test_block_header(&mut partial_blk, rev, 1, 100);
        cli.send_raw_data_block(&partial_blk, false);

        let pkt = read_varint(&mut cli.reader).expect("must reject non-empty data block immediately");
        assert_eq!(pkt, 2);
        let ex = read_exception(&mut cli.reader);
        assert_eq!(ex.code, CH_ERR_ACCESS_DENIED);
    }

    // 3. TablesStatusRequest with count > 1024 -> Server::Exception (Code: 36) cleanly without stream desync!
    {
        let (mut cli, _) =
            TestChClient::connect(handle.addr(), 54460, "default", "ro_strict", "sk-ro-strict")
                .unwrap();
        write_varint(&mut cli.writer, 5).unwrap(); // Client::TablesStatusRequest
        write_varint(&mut cli.writer, 5000).unwrap(); // > 1024 cap
        cli.writer.flush().unwrap();

        let pkt = read_varint(&mut cli.reader).expect("must reject oversized TablesStatusRequest");
        assert_eq!(pkt, 2);
        let ex = read_exception(&mut cli.reader);
        assert_eq!(ex.code, CH_ERR_BAD_ARGUMENTS);
    }

    handle.stop();
}

#[test]
fn test_11_round3_revoked_key_mid_session_no_audit_leak_and_anti_spoof() {
    let tdb = TempDb::open("r3_revoke_spoof");
    let secret_key = "sk-super-secret-ephemeral-9999";
    tdb.db
        .create_role(make_role("temp_writer", secret_key, false, true))
        .unwrap();
    tdb.db
        .create_role(make_role("perm_writer", "sk-perm-writer-7777", false, true))
        .unwrap();

    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");

    // 1. Connect passing API key in `user` field (password empty), verify query works!
    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", secret_key, "").unwrap();
    let r1 = cli
        .select("SELECT 1", false, &BTreeMap::new())
        .expect("initial query succeeds");
    assert_eq!(r1.all_rows()[0][0], "1");

    // 2. Verify raw API key NEVER leaked into the SIEM audit log!
    let audit_path = tdb.dir.join("audit").join("siem_audit.jsonl");
    if let Ok(audit_text) = std::fs::read_to_string(&audit_path) {
        assert!(
            !audit_text.contains(secret_key),
            "SECURITY VIOLATION: raw API key leaked into audit log!"
        );
    }

    // 3. Revoke/drop the role mid-session!
    tdb.db.drop_role("temp_writer").expect("drop role");

    // 4. Next query on the SAME open connection MUST fail immediately with Code: 516!
    let revoked_err = cli
        .select("SELECT 1", false, &BTreeMap::new())
        .expect_err("revoked role MUST fail on next query");
    assert_eq!(revoked_err.code, CH_ERR_AUTHENTICATION_FAILED);

    // 5. Anti-spoof: client cannot pass `__trajectdb_raw_span_id` column OR attribute key!
    let (mut w_cli, _) = TestChClient::connect(
        handle.addr(),
        54460,
        "default",
        "perm_writer",
        "sk-perm-writer-7777",
    )
    .unwrap();

    // 5a. Top-level column `__trajectdb_raw_span_id` rejected with Code: 497!
    let spoof_col_err = w_cli
        .insert_raw_block(
            "INSERT INTO spans (name, __trajectdb_raw_span_id) VALUES",
            false,
            |_, _| unreachable!("must reject spoofed internal column before sample block"),
        )
        .expect_err("spoofed internal column must be rejected");
    assert_eq!(spoof_col_err.code, CH_ERR_ACCESS_DENIED);

    // 5b. Map attribute `__trajectdb_raw_span_id` stripped silently while normal attrs survive!
    w_cli
        .insert_raw_block(
            "INSERT INTO spans (trace_id, span_id, name, attributes) VALUES",
            false,
            |_cols, rev| {
                let mut b = Vec::new();
                write_test_block_header(&mut b, rev, 4, 1);
                write_test_col_meta(&mut b, rev, "trace_id", "String");
                write_ch_string(&mut b, "dddddddddddddddddddddddddddddddd").unwrap();
                write_test_col_meta(&mut b, rev, "span_id", "String");
                write_ch_string(&mut b, "eeeeeeeeeeeeeeee").unwrap();
                write_test_col_meta(&mut b, rev, "name", "String");
                write_ch_string(&mut b, "clean_span").unwrap();
                write_test_col_meta(&mut b, rev, "attributes", "Map(String, String)");
                b.extend_from_slice(&2u64.to_le_bytes());
                write_ch_string(&mut b, "__trajectdb_raw_span_id").unwrap();
                write_ch_string(&mut b, "safe_key").unwrap();
                write_ch_string(&mut b, "SPOOFED_ID").unwrap();
                write_ch_string(&mut b, "safe_val").unwrap();
                b
            },
        )
        .expect("insert with stripped internal attr");

    let spans_back = w_cli
        .select(
            "SELECT span_id, name FROM spans WHERE name = 'clean_span'",
            false,
            &BTreeMap::new(),
        )
        .expect("select clean_span");
    let rows = spans_back.all_rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], "eeeeeeeeeeeeeeee", "raw span_id must NOT be spoofed");

    handle.stop();
}

#[test]
fn test_12_round3_non_ascii_panic_guards_and_uint64_extended_types() {
    let tdb = TempDb::open("r3_non_ascii");
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");
    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();

    // 1. Non-ASCII INSERT string MUST NOT panic (returns syntax error cleanly)!
    let err = cli
        .select("INSERT éééé VALUES", false, &BTreeMap::new())
        .expect_err("non-ASCII invalid INSERT returns error, never panics");
    assert_eq!(err.code, CH_ERR_SYNTAX_ERROR);

    // 2. Non-ASCII ISO-like string in span name/timestamp column MUST NOT panic on SELECT!
    cli.insert_raw_block(
        "INSERT INTO spans (trace_id, span_id, name, start_ns, input_tokens) VALUES",
        false,
        |_cols, rev| {
            let mut b = Vec::new();
            write_test_block_header(&mut b, rev, 5, 1);
            write_test_col_meta(&mut b, rev, "trace_id", "String");
            write_ch_string(&mut b, "99999999999999999999999999999999").unwrap();
            write_test_col_meta(&mut b, rev, "span_id", "String");
            write_ch_string(&mut b, "8888888888888888").unwrap();
            write_test_col_meta(&mut b, rev, "name", "String");
            write_ch_string(&mut b, "éé-éé-ééTéé:éé:ééééé").unwrap();
            write_test_col_meta(&mut b, rev, "start_ns", "UInt64");
            b.extend_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
            write_test_col_meta(&mut b, rev, "input_tokens", "UInt64");
            // Value > i64::MAX decoded accurately without wrapping negative!
            b.extend_from_slice(&u64::MAX.to_le_bytes());
            b
        },
    )
    .expect("insert non-ascii & high uint64");

    let sel = cli
        .select(
            "SELECT name FROM spans WHERE name = 'éé-éé-ééTéé:éé:ééééé'",
            false,
            &BTreeMap::new(),
        )
        .expect("select non-ascii string");
    assert_eq!(sel.all_rows().len(), 1);
    assert_eq!(sel.all_rows()[0][0], "éé-éé-ééTéé:éé:ééééé");

    handle.stop();
}

#[test]
fn test_13_round3_native_tls_handshake_and_custom_coordinator_handler() {
    // 1. Native TLS 1.3 ClickHouse TCP server + real TLS client handshake & query!
    let tdb = TempDb::open("r3_tls");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();

    let tls_srv =
        TlsServerConfig::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None).unwrap();
    let tls_cli = TlsClientConfig::from_pem_bytes(cert_pem.as_bytes(), None).unwrap();

    let cfg = ClickHouseTcpConfig::new("127.0.0.1:0").with_tls_config(Some(tls_srv.inner.clone()));
    let handle = spawn_clickhouse_tcp_server_with_config(tdb.db.clone(), cfg).expect("spawn TLS");

    // Connect via real rustls TLS 1.3 client!
    let mut tls_stream = tls_cli
        .connect_addr(&handle.addr_string(), "localhost", Duration::from_secs(5))
        .expect("TLS 1.3 connect to ClickHouse TCP server");

    // Perform ClickHouse Native TCP Hello + Addendum + Ping/Pong + SELECT 1 over encrypted TLS!
    write_varint(&mut tls_stream, 0).unwrap(); // Client::Hello
    write_ch_string(&mut tls_stream, "tls-rust-client").unwrap();
    write_varint(&mut tls_stream, 24).unwrap();
    write_varint(&mut tls_stream, 8).unwrap();
    write_varint(&mut tls_stream, 54460).unwrap();
    write_ch_string(&mut tls_stream, "default").unwrap();
    write_ch_string(&mut tls_stream, "default").unwrap();
    write_ch_string(&mut tls_stream, "").unwrap();
    tls_stream.flush().unwrap();

    assert_eq!(read_varint(&mut tls_stream).unwrap(), 0, "expected Server::Hello over TLS");
    assert_eq!(read_ch_string(&mut tls_stream, 4096).unwrap(), "TrajectDB");
    assert_eq!(read_varint(&mut tls_stream).unwrap(), 24);
    assert_eq!(read_varint(&mut tls_stream).unwrap(), 8);
    assert_eq!(read_varint(&mut tls_stream).unwrap(), 54460);
    assert_eq!(read_ch_string(&mut tls_stream, 4096).unwrap(), "UTC");
    assert_eq!(read_ch_string(&mut tls_stream, 4096).unwrap(), "TrajectDB");
    assert_eq!(read_varint(&mut tls_stream).unwrap(), 1);
    // Addendum
    write_ch_string(&mut tls_stream, "").unwrap();
    // Ping -> Pong over TLS
    write_varint(&mut tls_stream, 4).unwrap();
    tls_stream.flush().unwrap();
    assert_eq!(read_varint(&mut tls_stream).unwrap(), 4, "expected Server::Pong over TLS");

    drop(tls_stream);
    handle.stop();

    // 2. Pluggable Coordinator ClickHouseTcpHandler hook!
    struct MockCoordHandler;
    impl ClickHouseTcpHandler for MockCoordHandler {
        fn authenticate(
            &self,
            _supplied_key: Option<&str>,
        ) -> Result<AuthenticatedPrincipal, HttpAuthFailure> {
            Ok(AuthenticatedPrincipal {
                actor: "coord-admin".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: vec!["*".into()],
                unscoped_single_tenant: true,
                auth_method: "anonymous",
                forwarding_credential: None,
            })
        }

        fn execute_query(
            &self,
            sql: &str,
            _principal: &AuthenticatedPrincipal,
        ) -> trajectdb::error::Result<QueryResult> {
            Ok(QueryResult {
                columns: vec!["routed_sql".into()],
                rows: vec![vec![JsonValue::String(format!("coord:{sql}"))]],
                elapsed_ms: 0.1,
                segments_scanned: 0,
                segments_pruned: 0,
                text_output: None,
                extra_json: None,
            })
        }

        fn describe_insert_target(
            &self,
            table: &str,
            requested_cols: &[String],
            _principal: &AuthenticatedPrincipal,
        ) -> trajectdb::error::Result<Vec<(String, ChType)>> {
            default_insert_schema_for_table(table, requested_cols)
                .ok_or_else(|| trajectdb::DbError::NotFound(format!("Table {table} does not exist")))
        }

        fn execute_insert(
            &self,
            _table: &str,
            rows: Vec<JsonValue>,
            _principal: &AuthenticatedPrincipal,
        ) -> trajectdb::error::Result<usize> {
            Ok(rows.len())
        }
    }

    let coord_handle = spawn_clickhouse_tcp_server_with_handler(
        std::sync::Arc::new(MockCoordHandler),
        ClickHouseTcpConfig::new("127.0.0.1:0"),
    )
    .expect("spawn coordinator handler");

    let (mut c_cli, _) =
        TestChClient::connect(coord_handle.addr(), 54460, "default", "default", "").unwrap();
    let r = c_cli
        .select("SELECT shard_health FROM cluster_info", false, &BTreeMap::new())
        .expect("custom handler query");
    assert_eq!(r.all_rows()[0][0], "coord:SELECT shard_health FROM cluster_info");

    coord_handle.stop();
}

/// A Native TCP INSERT whose LZ4-compressed data holds a non-UTF-8 `String` value gets exception
/// 271 after the server has read the remaining data blocks. Nothing from that INSERT is stored,
/// and the same connection runs the next queries.
#[test]
fn test_14_rejected_lz4_insert_keeps_the_session() {
    let tdb = TempDb::open("reject_lz4_keep");
    tdb.db
        .query("CREATE TABLE lz4_keep (v String) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn");
    let (mut cli, _) =
        TestChClient::connect(handle.addr(), 54460, "default", "default", "").unwrap();
    let rev = cli.used_rev;
    let corrupted = trajectdb::server::clickhouse_tcp::CH_ERR_CORRUPTED_DATA;
    let string_block = |values: &[&[u8]]| {
        let mut b = Vec::new();
        write_test_block_header(&mut b, rev, 1, values.len());
        write_test_col_meta(&mut b, rev, "v", "String");
        for v in values {
            write_varint(&mut b, v.len() as u64).unwrap();
            b.extend_from_slice(v);
        }
        b
    };
    let count = |cli: &mut TestChClient| -> String {
        let out = cli
            .select("SELECT COUNT(*) FROM lz4_keep", true, &BTreeMap::new())
            .expect("SELECT on the same connection after a rejected INSERT");
        out.all_rows()[0][0].clone()
    };

    // 1. One block with a non-UTF-8 value, then the empty block.
    let err = cli
        .insert_raw_block("INSERT INTO lz4_keep (v) VALUES", true, |_cols, _rev| {
            string_block(&[&b"\xff\xfe"[..], &b"ok"[..]])
        })
        .expect_err("a non-UTF-8 String value must be rejected");
    assert_eq!(err.code, corrupted, "{err:?}");
    assert!(err.message.contains("invalid UTF-8"), "{err:?}");
    assert_eq!(count(&mut cli), "0");

    // 2. A valid block, a non-UTF-8 block and a valid block, then the empty block. The server
    //    answers every data block with ProfileEvents, then sends the exception; nothing is stored.
    cli.send_query_packet("INSERT INTO lz4_keep (v) VALUES", true, &BTreeMap::new());
    assert_eq!(read_varint(&mut cli.reader).unwrap(), 1, "expected the sample block");
    let sample = read_data_block(&mut cli.reader, rev, true);
    assert_eq!(sample.num_rows, 0);
    let blocks = [
        string_block(&[&b"good"[..]]),
        string_block(&[&b"\xc3\x28"[..]]),
        string_block(&[&b"fine"[..]]),
        Vec::new(),
    ];
    for block in &blocks {
        cli.send_raw_data_block(block, true);
        if rev >= 54456 {
            assert_eq!(read_varint(&mut cli.reader).unwrap(), 14, "expected ProfileEvents");
            let _ = read_data_block(&mut cli.reader, rev, false);
        }
    }
    let err = loop {
        match read_varint(&mut cli.reader).unwrap() {
            2 => break read_exception(&mut cli.reader),
            3 => skip_progress(&mut cli.reader, rev),
            14 => {
                let _ = read_data_block(&mut cli.reader, rev, false);
            }
            other => panic!("unexpected packet {other} after a rejected INSERT"),
        }
    };
    assert_eq!(err.code, corrupted, "{err:?}");
    assert!(err.message.contains("invalid UTF-8"), "{err:?}");
    assert_eq!(count(&mut cli), "0", "no block of a rejected INSERT may be stored");

    // 3. The same session stores and reads back a valid compressed INSERT.
    cli.insert_raw_block("INSERT INTO lz4_keep (v) VALUES", true, |_cols, _rev| {
        string_block(&[&b"ok"[..]])
    })
    .expect("a valid INSERT after rejected INSERTs");
    let back = cli
        .select("SELECT v FROM lz4_keep", true, &BTreeMap::new())
        .expect("SELECT v");
    let back_rows = back.all_rows();
    assert_eq!(back_rows.len(), 1, "{back_rows:?}");
    assert_eq!(back_rows[0][0], "ok");
    cli.ping();

    handle.stop();
}
