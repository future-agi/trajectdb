//! Deep Audit Hardening E2E Regression Suite (v1.0.1).
//!
//! Locks down every fix from the deep audit across all 5 surfaces:
//! 1. ClickHouse Native TCP multi-type inserts (`Decimal`, `Enum8`, `IPv4`, `IPv6`, `Date`,
//!    `Date32`, `DateTime64Tz`, `Tuple`, `Vector`, `JSON`, renamed `spans` extension) +
//!    anti-spoofing + cross-tenant write rejection (`Code: 497`)!
//! 2. CLI `trajectdb shell` quote/comment-aware statement splitting (semicolons inside `'...'`
//!    string literals & `--` comments), multi-line SQL, `\dt`, `\q`, and API-key non-leakage!
//! 3. Concurrent `compact()` + `vacuum()` + `check_spans_integrity()` + `list_span_parts()` +
//!    `backup_to()` + custom-table writes under multi-threaded stress (0 deadlocks, 0 false
//!    corruptions) + `merges_paused` + corrupt `.tseg`/`.tidx`/`.tdv`/`.wal` panic-free reporting!
//! 4. Arrow Flight SQL RBAC fail-closed auth, tenant RLS isolation, `DoPut`/`DoAction` write
//!    enforcement, OTLP/gRPC cross-tenant rejection, lossless UUID `trace_id`/`span_id`,
//!    `spans` extension columns, `__trajectdb_raw_*` sanitization, and malformed-ticket safety!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::{Array, Float32Array, Int64Array, RecordBatch, StringArray};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::SchemaRef;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server, write_ch_string, write_varint,
    CH_ERR_ACCESS_DENIED, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_CMD_GET_TABLES,
    FLIGHT_SQL_CMD_STATEMENT_QUERY,
};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::dictionaries::{
    DictValue, DictionaryAttrDef, DictionaryAttrType, DictionaryDef, DictionaryLayout,
    DictionarySource,
};
use trajectdb::{DbConfig, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_deep_audit_{tag}_{}_{}_{}",
        std::process::id(),
        n,
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").to_string()
}

// ============================================================================
// Minimal Native ClickHouse TCP Wire Client (Zero Python Dependency!)
// ============================================================================

struct ChTcpClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    rev: u64,
}

#[derive(Debug)]
struct ChException {
    code: i32,
    message: String,
}

impl ChTcpClient {
    fn connect(addr: &str, user: &str, password: &str) -> Result<Self, ChException> {
        Self::connect_in_database(addr, user, password, "default")
    }

    fn connect_in_database(
        addr: &str,
        user: &str,
        password: &str,
        database: &str,
    ) -> Result<Self, ChException> {
        let stream = TcpStream::connect(addr).expect("tcp connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        let mut writer = BufWriter::new(stream.try_clone().expect("clone stream"));
        let mut reader = BufReader::new(stream);

        // Client::Hello (0)
        write_varint(&mut writer, 0).unwrap();
        write_ch_string(&mut writer, "deep-audit-test").unwrap();
        write_varint(&mut writer, 24).unwrap();
        write_varint(&mut writer, 8).unwrap();
        write_varint(&mut writer, SERVER_TCP_PROTOCOL_VERSION).unwrap();
        write_ch_string(&mut writer, database).unwrap();
        write_ch_string(&mut writer, user).unwrap();
        write_ch_string(&mut writer, password).unwrap();
        writer.flush().unwrap();

        let pkt = read_varint(&mut reader).unwrap();
        if pkt == 2 {
            return Err(read_ch_exception(&mut reader));
        }
        assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
        let _server_name = read_ch_string(&mut reader, 4096).unwrap();
        let _major = read_varint(&mut reader).unwrap();
        let _minor = read_varint(&mut reader).unwrap();
        let rev = read_varint(&mut reader).unwrap();
        if rev >= 54058 {
            let _tz = read_ch_string(&mut reader, 4096).unwrap();
        }
        if rev >= 54372 {
            let _disp = read_ch_string(&mut reader, 4096).unwrap();
        }
        if rev >= 54401 {
            let _patch = read_varint(&mut reader).unwrap();
        }
        // Addendum quota_key (rev >= 54458)
        if rev >= 54458 {
            write_ch_string(&mut writer, "").unwrap();
            writer.flush().unwrap();
        }
        Ok(Self {
            reader,
            writer,
            rev,
        })
    }

    fn send_query(&mut self, sql: &str) {
        write_varint(&mut self.writer, 1).unwrap(); // Client::Query
        write_ch_string(&mut self.writer, "q-audit").unwrap();
        // ClientInfo (query_kind = 0 -> none)
        self.writer.write_all(&[0u8]).unwrap();
        // Empty settings
        write_ch_string(&mut self.writer, "").unwrap();
        // Interserver secret
        write_ch_string(&mut self.writer, "").unwrap();
        // Stage = Complete (2)
        write_varint(&mut self.writer, 2).unwrap();
        // Compression = 0 (uncompressed)
        write_varint(&mut self.writer, 0).unwrap();
        // SQL
        write_ch_string(&mut self.writer, sql).unwrap();
        // Parameters (rev >= 54459): empty terminator
        if self.rev >= 54459 {
            write_ch_string(&mut self.writer, "").unwrap();
        }
        // Empty external tables Client::Data block
        self.send_empty_data_block();
        self.writer.flush().unwrap();
    }

    fn send_empty_data_block(&mut self) {
        write_varint(&mut self.writer, 2).unwrap(); // Client::Data
        write_ch_string(&mut self.writer, "").unwrap(); // temp table name
        write_ch_block_info(&mut self.writer);
        write_varint(&mut self.writer, 0).unwrap(); // 0 cols
        write_varint(&mut self.writer, 0).unwrap(); // 0 rows
    }

    fn send_raw_data_block(&mut self, block_body: &[u8]) {
        write_varint(&mut self.writer, 2).unwrap(); // Client::Data
        write_ch_string(&mut self.writer, "").unwrap();
        self.writer.write_all(block_body).unwrap();
        self.writer.flush().unwrap();
    }

    /// Execute a streaming INSERT: sends query, reads sample header block, sends `block_body`,
    /// sends empty terminator, and waits for EndOfStream or Exception.
    fn execute_streaming_insert(
        &mut self,
        sql: &str,
        block_body: &[u8],
    ) -> Result<Vec<(String, String)>, ChException> {
        self.send_query(sql);
        // Expect sample Server::Data block OR Server::Exception
        let pkt = read_varint(&mut self.reader).unwrap();
        if pkt == 2 {
            return Err(read_ch_exception(&mut self.reader));
        }
        assert_eq!(pkt, 1, "expected sample Server::Data (1), got {pkt}");
        let sample_cols = read_raw_block_header(&mut self.reader, self.rev);

        // Send client data block + empty terminal block
        self.send_raw_data_block(block_body);
        self.send_empty_data_block();
        self.writer.flush().unwrap();

        // Drain ProfileEvents / Progress until EndOfStream (5) or Exception (2)
        loop {
            let p = read_varint(&mut self.reader).unwrap();
            match p {
                2 => return Err(read_ch_exception(&mut self.reader)),
                3 => drain_progress(&mut self.reader, self.rev),
                5 => return Ok(sample_cols),
                14 => {
                    let _ = read_raw_block_header(&mut self.reader, self.rev);
                }
                other => panic!("unexpected packet {other} during INSERT"),
            }
        }
    }

    /// Execute a SELECT and return `(column_headers, raw_data_block_count)`.
    fn execute_select_headers(
        &mut self,
        sql: &str,
    ) -> Result<(Vec<(String, String)>, usize), ChException> {
        self.send_query(sql);
        let mut header_cols: Vec<(String, String)> = Vec::new();
        let mut total_rows = 0usize;
        loop {
            let pkt = read_varint(&mut self.reader).unwrap();
            match pkt {
                1 => {
                    let (cols, nrows) = read_and_skip_data_block(&mut self.reader, self.rev);
                    if header_cols.is_empty() && !cols.is_empty() {
                        header_cols = cols;
                    }
                    total_rows += nrows;
                }
                2 => return Err(read_ch_exception(&mut self.reader)),
                3 => drain_progress(&mut self.reader, self.rev),
                5 => return Ok((header_cols, total_rows)),
                6 => drain_profile_info(&mut self.reader),
                other => panic!("unexpected packet {other} during SELECT"),
            }
        }
    }
}

fn write_ch_block_info<W: Write>(w: &mut W) {
    write_varint(w, 1).unwrap();
    w.write_all(&[0u8]).unwrap();
    write_varint(w, 2).unwrap();
    w.write_all(&(-1i32).to_le_bytes()).unwrap();
    write_varint(w, 0).unwrap();
}

fn write_ch_col_hdr<W: Write>(w: &mut W, rev: u64, name: &str, ch_type: &str) {
    write_ch_string(w, name).unwrap();
    write_ch_string(w, ch_type).unwrap();
    if rev >= 54454 {
        w.write_all(&[0u8]).unwrap();
    }
}

fn read_ch_exception<R: Read>(r: &mut R) -> ChException {
    let mut cbuf = [0u8; 4];
    r.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_string(r, 4096).unwrap();
    let message = read_ch_string(r, 65536).unwrap();
    let _stack = read_ch_string(r, 65536).unwrap();
    let mut nested = [0u8; 1];
    r.read_exact(&mut nested).unwrap();
    ChException { code, message }
}

fn drain_block_info<R: Read>(r: &mut R) {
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
            other => panic!("unknown block info field {other}"),
        }
    }
}

fn read_raw_block_header<R: Read>(r: &mut R, rev: u64) -> Vec<(String, String)> {
    let _tbl = read_ch_string(r, 4096).unwrap();
    drain_block_info(r);
    let ncols = read_varint(r).unwrap() as usize;
    let nrows = read_varint(r).unwrap() as usize;
    assert_eq!(nrows, 0, "expected 0-row sample/profile block");
    let mut cols = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        let cname = read_ch_string(r, 4096).unwrap();
        let ctype = read_ch_string(r, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
        }
        cols.push((cname, ctype));
    }
    cols
}

fn skip_col_data<R: Read>(r: &mut R, ctype: &str, nrows: usize) {
    if nrows == 0 {
        return;
    }
    let t = ctype.trim();
    if let Some(inner) = t.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut nulls = vec![0u8; nrows];
        r.read_exact(&mut nulls).unwrap();
        skip_col_data(r, inner, nrows);
        return;
    }
    if let Some(inner) = t.strip_prefix("Array(").and_then(|s| s.strip_suffix(')')) {
        let mut last_off = 0usize;
        for _ in 0..nrows {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).unwrap();
            last_off = u64::from_le_bytes(b) as usize;
        }
        skip_col_data(r, inner, last_off);
        return;
    }
    if let Some(inner) = t.strip_prefix("Tuple(").and_then(|s| s.strip_suffix(')')) {
        for part in inner.split(',') {
            skip_col_data(r, part.trim(), nrows);
        }
        return;
    }
    if let Some(inner) = t.strip_prefix("LowCardinality(").and_then(|s| s.strip_suffix(')')) {
        let read_u64 = |r: &mut R| {
            let mut bytes = [0u8; 8];
            r.read_exact(&mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        assert_eq!(read_u64(r), 1, "dictionary serialization version");
        let flags = read_u64(r);
        let keys = read_u64(r) as usize;
        assert!(keys <= nrows + 1);
        let inner = inner.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')).unwrap_or(inner);
        skip_col_data(r, inner, keys);
        assert_eq!(read_u64(r) as usize, nrows);
        let width = match flags & 0xff {
            0 => 1, 1 => 2, 2 => 4, 3 => 8, other => panic!("dictionary key type {other}"),
        };
        let mut bytes = [0; 8];
        for _ in 0..nrows {
            r.read_exact(&mut bytes[..width]).unwrap();
            assert!(u64::from_le_bytes(bytes) < keys as u64);
        }
        return;
    }
    match t {
        "UInt8" | "Int8" | "Bool" => {
            let mut b = vec![0u8; nrows];
            r.read_exact(&mut b).unwrap();
        }
        "UInt16" | "Int16" | "Date" => {
            let mut b = vec![0u8; nrows * 2];
            r.read_exact(&mut b).unwrap();
        }
        "UInt32" | "Int32" | "Float32" | "DateTime" | "Date32" | "IPv4" => {
            let mut b = vec![0u8; nrows * 4];
            r.read_exact(&mut b).unwrap();
        }
        "UInt64" | "Int64" | "Float64" => {
            let mut b = vec![0u8; nrows * 8];
            r.read_exact(&mut b).unwrap();
        }
        "UInt128" | "Int128" | "UUID" | "IPv6" => {
            let mut b = vec![0u8; nrows * 16];
            r.read_exact(&mut b).unwrap();
        }
        "String" => {
            for _ in 0..nrows {
                let _ = read_ch_string(r, 1024 * 1024).unwrap();
            }
        }
        _ if t.starts_with("DateTime64(") => {
            let mut b = vec![0u8; nrows * 8];
            r.read_exact(&mut b).unwrap();
        }
        _ if t.starts_with("FixedString(") => {
            let w: usize = t["FixedString(".len()..t.len() - 1].parse().unwrap();
            let mut b = vec![0u8; nrows * w];
            r.read_exact(&mut b).unwrap();
        }
        other => panic!("test skip_col_data unsupported type: {other}"),
    }
}

fn read_and_skip_data_block<R: Read>(r: &mut R, rev: u64) -> (Vec<(String, String)>, usize) {
    let _tbl = read_ch_string(r, 4096).unwrap();
    drain_block_info(r);
    let ncols = read_varint(r).unwrap() as usize;
    let nrows = read_varint(r).unwrap() as usize;
    let mut cols = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        let cname = read_ch_string(r, 4096).unwrap();
        let ctype = read_ch_string(r, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
        }
        if nrows > 0 {
            skip_col_data(r, &ctype, nrows);
        }
        cols.push((cname, ctype));
    }
    (cols, nrows)
}

fn drain_progress<R: Read>(r: &mut R, rev: u64) {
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

fn drain_profile_info<R: Read>(r: &mut R) {
    let _ = read_varint(r).unwrap();
    let _ = read_varint(r).unwrap();
    let _ = read_varint(r).unwrap();
    let mut b = [0u8; 1];
    r.read_exact(&mut b).unwrap();
    let _ = read_varint(r).unwrap();
    r.read_exact(&mut b).unwrap();
}

// ============================================================================
// TEST 1: ClickHouse Native TCP Multi-Type Inserts, Renamed `spans` Extension,
//         Anti-Spoofing, SQLi Rejection & Cross-Tenant RBAC (`Code: 497`)
// ============================================================================

fn make_role(name: &str, can_write: bool, allowed: &[&str], api_key: &str) -> RoleDef {
    RoleDef {
        role_name: name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: allowed.iter().map(|s| (*s).to_string()).collect::<HashSet<_>>(),
        api_key: Some(api_key.into()),
        created_ns: now_unix_nanos(),
    }
}

#[test]
fn tcp_use_scopes_reads_and_streaming_inserts() {
    let dir = TempDirGuard(temp_dir("tcp_use"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["tcp-use-test".into()];
    let db = TrajectDb::open(cfg).expect("open db");
    db.query("CREATE DATABASE analytics").expect("create database");
    db.query("CREATE TABLE analytics.events (id Int64) ENGINE = MergeTree ORDER BY id")
        .expect("create events");
    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn TCP");
    let connect = |name: &str| {
        ChTcpClient::connect_in_database(&tcp.addr_string(), "default", "tcp-use-test", name)
    };
    for name in ["missing", "bad.name", "   "] {
        let Err(err) = connect(name) else { panic!("accepted Hello database {name:?}") };
        assert_eq!(err.code, 81);
        assert!(err.message.contains("UNKNOWN_DATABASE"));
    }
    let mut client = ChTcpClient::connect(&tcp.addr_string(), "default", "tcp-use-test")
        .expect("connect");
    client.execute_select_headers("USE analytics").expect("USE");
    let mut block = Vec::new();
    write_ch_block_info(&mut block);
    write_varint(&mut block, 1).expect("column count");
    write_varint(&mut block, 1).expect("row count");
    write_ch_col_hdr(&mut block, client.rev, "id", "Int64");
    block.extend_from_slice(&7_i64.to_le_bytes());
    client.execute_streaming_insert("INSERT INTO events (id) VALUES", &block)
        .expect("insert through session database");
    assert_eq!(client.execute_select_headers("SELECT id FROM events").expect("read").1, 1);
    assert!(client.execute_select_headers("SELECT id FROM default.events").is_err());
    assert!(client.execute_streaming_insert("INSERT INTO default.events (id) VALUES", &block).is_err());
    assert_eq!(db.query("SELECT id FROM analytics.events").expect("verify").rows.len(), 1);
    drop(client);
    let mut scoped = connect("ANALYTICS").expect("existing Hello database");
    assert_eq!(scoped.execute_select_headers("SELECT id FROM events").expect("Hello scope").1, 1);
    drop(scoped);
    tcp.stop();
}

#[test]
fn e2e_tcp_native_multitype_inserts_renamed_spans_ext_and_cross_tenant_rejection() {
    let dir = TempDirGuard(temp_dir("tcp_multitype_rbac"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["sk-admin-audit".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    // Register Tenant A & Tenant B writer roles with strict project_id RLS policies!
    db.create_role(make_role("tenant_a_writer", true, &["*"], "sk-tenant-a-audit"))
        .expect("create role_a");
    db.create_policy(RlsPolicy {
        policy_name: "pol_a_all".into(),
        role_name: "tenant_a_writer".into(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: "proj-a".into(),
        created_ns: now_unix_nanos(),
    })
    .expect("policy a");

    db.create_role(make_role("tenant_b_writer", true, &["*"], "sk-tenant-b-audit"))
        .expect("create role_b");
    db.create_policy(RlsPolicy {
        policy_name: "pol_b_all".into(),
        role_name: "tenant_b_writer".into(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: "proj-b".into(),
        created_ns: now_unix_nanos(),
    })
    .expect("policy b");

    // Create a rich custom table exercising Decimal, Enum8, IPv4, IPv6, Date, Date32,
    // DateTime64Tz, Tuple, Vector, JSON, FixedString, Int128, UInt128!
    db.query(
        "CREATE TABLE audit_rich_types (\
            project_id String, \
            id UInt64, \
            amount Decimal(18, 4), \
            state Enum8('ok' = 1, 'err' = 2), \
            ip4 IPv4, \
            ip6 IPv6, \
            d Date, \
            d32 Date32, \
            ts DateTime64(6, 'UTC'), \
            tup Tuple(Int64, String), \
            emb Vector(3), \
            payload JSON, \
            code FixedString(8)\
        ) ENGINE = MergeTree ORDER BY (project_id, id)",
    )
    .expect("create audit_rich_types");

    // Create a tenant-scoped dictionary owned by tenant_b_writer
    let mut dict_def = DictionaryDef::new(
        "tenant_b_dict",
        DictionaryLayout::ComplexKeyHashed,
        vec!["id".into()],
        vec![
            DictionaryAttrDef::new(
                "project_id",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            ),
            DictionaryAttrDef::new(
                "label",
                DictionaryAttrType::String,
                DictValue::String(String::new()),
            ),
        ],
        DictionarySource::Inline,
        60,
    );
    dict_def.owner_role = Some("tenant_b_writer".into());
    dict_def.tenant_scope = Some("proj-b".into());
    db.dictionaries()
        .create_dictionary(dict_def, true)
        .expect("create tenant_b_dict");

    // Add & RENAME a built-in `spans` extension column!
    db.query("ALTER TABLE spans ADD COLUMN prompt_ver String DEFAULT 'v0'")
        .expect("add spans ext");
    db.query("ALTER TABLE spans RENAME COLUMN prompt_ver TO release_ring")
        .expect("rename spans ext");

    let tcp = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).expect("spawn ch tcp");
    let addr = tcp.addr_string();

    // 1. Admin client streams a 1-row binary block with ALL rich types into `audit_rich_types`!
    let mut admin = ChTcpClient::connect(&addr, "default", "sk-admin-audit").expect("admin login");
    let mut blk = Vec::new();
    write_ch_block_info(&mut blk);
    write_varint(&mut blk, 13).unwrap(); // 13 cols
    write_varint(&mut blk, 1).unwrap(); // 1 row

    write_ch_col_hdr(&mut blk, admin.rev, "project_id", "String");
    write_ch_string(&mut blk, "proj-a").unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "id", "UInt64");
    blk.write_all(&101u64.to_le_bytes()).unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "amount", "Decimal(18, 4)");
    blk.write_all(&123456i64.to_le_bytes()).unwrap(); // 12.3456

    write_ch_col_hdr(&mut blk, admin.rev, "state", "Enum8('ok' = 1, 'err' = 2)");
    blk.write_all(&[2u8]).unwrap(); // 'err'

    write_ch_col_hdr(&mut blk, admin.rev, "ip4", "IPv4");
    let ip4_u32: u32 = Ipv4Addr::new(10, 20, 30, 40).into();
    blk.write_all(&ip4_u32.to_le_bytes()).unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "ip6", "IPv6");
    let ip6: Ipv6Addr = "2001:db8::42".parse().unwrap();
    blk.write_all(&ip6.octets()).unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "d", "Date");
    blk.write_all(&20_000u16.to_le_bytes()).unwrap(); // 20000 days since epoch

    write_ch_col_hdr(&mut blk, admin.rev, "d32", "Date32");
    blk.write_all(&(-365i32).to_le_bytes()).unwrap(); // 1969-01-01

    write_ch_col_hdr(&mut blk, admin.rev, "ts", "DateTime64(6)");
    blk.write_all(&1_700_000_000_123_456i64.to_le_bytes()).unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "tup", "Tuple(Int64, String)");
    blk.write_all(&77i64.to_le_bytes()).unwrap();
    write_ch_string(&mut blk, "tuple-val").unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "emb", "Array(Float32)");
    blk.write_all(&3u64.to_le_bytes()).unwrap(); // offset = 3
    for f in [0.25f32, 0.5f32, 0.75f32] {
        blk.write_all(&f.to_le_bytes()).unwrap();
    }

    write_ch_col_hdr(&mut blk, admin.rev, "payload", "String");
    write_ch_string(&mut blk, r#"{"k":"v","n":42}"#).unwrap();

    write_ch_col_hdr(&mut blk, admin.rev, "code", "FixedString(8)");
    blk.write_all(b"ABCD\0\0\0\0").unwrap();

    let sample_cols = admin
        .execute_streaming_insert(
            "INSERT INTO audit_rich_types (project_id, id, amount, state, ip4, ip6, d, d32, ts, tup, emb, payload, code) VALUES",
            &blk,
        )
        .expect("rich multi-type INSERT must succeed");

    // Verify sample block wire types for ALL rich columns!
    let sample_map: HashMap<String, String> = sample_cols.into_iter().collect();
    assert_eq!(sample_map.get("amount").map(String::as_str), Some("Decimal(18, 4)"));
    assert_eq!(
        sample_map.get("state").map(String::as_str),
        Some("Enum8('ok' = 1, 'err' = 2)")
    );
    assert_eq!(sample_map.get("ip4").map(String::as_str), Some("IPv4"));
    assert_eq!(sample_map.get("ip6").map(String::as_str), Some("IPv6"));
    assert_eq!(sample_map.get("d").map(String::as_str), Some("Date"));
    assert_eq!(sample_map.get("d32").map(String::as_str), Some("Date32"));
    assert_eq!(
        sample_map.get("ts").map(String::as_str),
        Some("DateTime64(6, 'UTC')")
    );
    assert_eq!(
        sample_map.get("tup").map(String::as_str),
        Some("Tuple(Int64, String)")
    );
    assert_eq!(
        sample_map.get("emb").map(String::as_str),
        Some("Array(Float32)")
    );
    assert_eq!(sample_map.get("payload").map(String::as_str), Some("String"));
    assert_eq!(
        sample_map.get("code").map(String::as_str),
        Some("FixedString(8)")
    );

    // Verify exact values persisted in DB AND verify SELECT wire types for Tuple & Vector!
    let qr = db
        .query("SELECT id, amount, state, ip4, ip6, d, d32, ts, tup, emb, payload, code FROM audit_rich_types")
        .expect("query audit_rich_types");
    assert_eq!(qr.rows.len(), 1);
    let r = &qr.rows[0];
    assert_eq!(r[0], JsonValue::Int(101));
    assert!((r[1].as_f64().unwrap() - 12.3456).abs() < 1e-6);
    assert_eq!(r[2].as_str(), Some("err"));
    assert_eq!(r[3].as_str(), Some("10.20.30.40"));
    assert_eq!(r[4].as_str(), Some("2001:db8::42"));
    assert_eq!(r[5], JsonValue::Int(20_000i64 * 86_400_000_000_000));
    assert_eq!(r[6], JsonValue::Int(-365i64 * 86_400_000_000_000));
    assert_eq!(r[7], JsonValue::Int(1_700_000_000_123_456_000));
    assert_eq!(
        r[8],
        JsonValue::Array(vec![JsonValue::Int(77), JsonValue::String("tuple-val".into())])
    );
    assert_eq!(r[9].as_array().unwrap().len(), 3);
    assert_eq!(r[10].get("k").and_then(|v| v.as_str()), Some("v"));
    assert_eq!(r[11].as_str(), Some("ABCD"));

    // Verify SELECT over Native TCP returns true wire types `Tuple(Int64, String)` and `Array(Float32)`!
    let (sel_cols, sel_rows) = admin
        .execute_select_headers("SELECT tup, emb FROM audit_rich_types")
        .expect("TCP SELECT tup, emb");
    assert_eq!(sel_rows, 1);
    assert_eq!(sel_cols[0], ("tup".into(), "Tuple(Int64, String)".into()));
    assert_eq!(sel_cols[1], ("emb".into(), "Array(Float32)".into()));

    // 2. Streaming TCP INSERT into `spans` with RENAMED extension `release_ring` + spoofed `__trajectdb_raw_parent_span_id` inside JSON `metadata`!
    let mut sp_blk = Vec::new();
    write_ch_block_info(&mut sp_blk);
    write_varint(&mut sp_blk, 6).unwrap();
    write_varint(&mut sp_blk, 1).unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "trace_id", "String");
    write_ch_string(&mut sp_blk, "11111111-2222-3333-4444-555555555555").unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "span_id", "String");
    write_ch_string(&mut sp_blk, "span-renamed-ext-1").unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "name", "String");
    write_ch_string(&mut sp_blk, "renamed_ext_span").unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "project_id", "String");
    write_ch_string(&mut sp_blk, "proj-a").unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "release_ring", "String");
    write_ch_string(&mut sp_blk, "canary-v9").unwrap();
    write_ch_col_hdr(&mut sp_blk, admin.rev, "metadata", "String");
    write_ch_string(
        &mut sp_blk,
        r#"{"__trajectdb_raw_parent_span_id":"SPOOFED_PARENT","safe":"yes"}"#,
    )
    .unwrap();

    admin
        .execute_streaming_insert(
            "INSERT INTO spans (trace_id, span_id, name, project_id, release_ring, metadata) VALUES",
            &sp_blk,
        )
        .expect("spans renamed ext INSERT must succeed");

    let sp_q = db
        .query("SELECT trace_id, span_id, release_ring, attributes FROM spans WHERE name = 'renamed_ext_span'")
        .expect("select renamed ext span");
    assert_eq!(sp_q.rows.len(), 1);
    assert_eq!(
        sp_q.rows[0][0].as_str(),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(sp_q.rows[0][1].as_str(), Some("span-renamed-ext-1"));
    assert_eq!(sp_q.rows[0][2].as_str(), Some("canary-v9"));
    let attrs_str = sp_q.rows[0][3].to_canonical_string();
    assert!(
        !attrs_str.contains("SPOOFED_PARENT") && !attrs_str.contains("__trajectdb_raw_"),
        "spoofed internal attr leaked into attributes: {attrs_str}"
    );

    // 3. Reject direct top-level `__trajectdb_raw_trace_id` column in INSERT with Code 497!
    let ex_spoof = admin
        .execute_streaming_insert(
            "INSERT INTO spans (trace_id, __trajectdb_raw_trace_id) VALUES",
            &[],
        )
        .expect_err("must reject __trajectdb_raw_trace_id column");
    assert_eq!(ex_spoof.code, CH_ERR_ACCESS_DENIED);
    assert!(
        ex_spoof.message.contains("__trajectdb_raw_trace_id"),
        "unexpected message: {}",
        ex_spoof.message
    );

    // 4. Cross-tenant write rejections (`Code: 497`) for Tenant A attempting to write `proj-b`
    //    into `spans`, `audit_rich_types` (custom table), AND `tenant_b_dict` (dictionary)!
    let mut tenant_a =
        ChTcpClient::connect(&addr, "tenant_a_writer", "sk-tenant-a-audit").expect("tenant_a login");

    // 4a. Cross-tenant `spans` write -> Code 497
    let mut cross_sp = Vec::new();
    write_ch_block_info(&mut cross_sp);
    write_varint(&mut cross_sp, 3).unwrap();
    write_varint(&mut cross_sp, 1).unwrap();
    write_ch_col_hdr(&mut cross_sp, tenant_a.rev, "name", "String");
    write_ch_string(&mut cross_sp, "evil_cross_span").unwrap();
    write_ch_col_hdr(&mut cross_sp, tenant_a.rev, "project_id", "String");
    write_ch_string(&mut cross_sp, "proj-b").unwrap();
    write_ch_col_hdr(&mut cross_sp, tenant_a.rev, "model", "String");
    write_ch_string(&mut cross_sp, "gpt-4o").unwrap();
    let ex_sp = tenant_a
        .execute_streaming_insert("INSERT INTO spans (name, project_id, model) VALUES", &cross_sp)
        .expect_err("cross-tenant spans INSERT must fail with 497");
    assert_eq!(ex_sp.code, CH_ERR_ACCESS_DENIED, "got: {ex_sp:?}");

    // 4b. Cross-tenant custom table write -> Code 497
    let mut cross_ct = Vec::new();
    write_ch_block_info(&mut cross_ct);
    write_varint(&mut cross_ct, 2).unwrap();
    write_varint(&mut cross_ct, 1).unwrap();
    write_ch_col_hdr(&mut cross_ct, tenant_a.rev, "project_id", "String");
    write_ch_string(&mut cross_ct, "proj-b").unwrap();
    write_ch_col_hdr(&mut cross_ct, tenant_a.rev, "id", "UInt64");
    cross_ct.write_all(&999u64.to_le_bytes()).unwrap();
    let ex_ct = tenant_a
        .execute_streaming_insert(
            "INSERT INTO audit_rich_types (project_id, id) VALUES",
            &cross_ct,
        )
        .expect_err("cross-tenant custom table INSERT must fail with 497");
    assert_eq!(ex_ct.code, CH_ERR_ACCESS_DENIED, "got: {ex_ct:?}");

    // 4c. Cross-tenant dictionary probe/write -> Code 497 at describe_insert_target!
    let ex_dict = tenant_a
        .execute_streaming_insert("INSERT INTO tenant_b_dict (id, project_id, label) VALUES", &[])
        .expect_err("cross-tenant dictionary INSERT must fail with 497");
    assert_eq!(ex_dict.code, CH_ERR_ACCESS_DENIED, "got: {ex_dict:?}");

    // 4d. SQL literal escaping attempt in INSERT target name must fail cleanly (never drop `spans`)!
    let ex_sqli = admin
        .execute_streaming_insert("INSERT INTO bad; DROP TABLE spans VALUES", &[])
        .expect_err("SQLi INSERT target must fail");
    assert_ne!(ex_sqli.code, 0);
    assert!(db.query("SELECT count() FROM spans").is_ok());

    tcp.stop();
}

// ============================================================================
// TEST 2: CLI `trajectdb shell` Quote/Comment-Aware Statement Splitting &
//         API Key Non-Leakage on HTTP 4xx/5xx Errors
// ============================================================================

#[test]
fn e2e_cli_shell_semicolons_in_strings_multiline_meta_and_secret_redaction() {
    let dir = TempDirGuard(temp_dir("cli_shell_audit"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["sk-shell-secret-998877".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    let bind = free_addr();
    let base_url = format!("http://{bind}");
    let mut http_cfg = HttpServerConfig::new(bind);
    http_cfg.workers = 4;
    let srv = spawn_server_with_config(db, http_cfg).expect("spawn http");

    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Run `trajectdb shell` with:
    //    - Semicolon INSIDE a multi-line single-quoted string literal ('hello;\nworld;')
    //    - Semicolon INSIDE a `--` SQL comment before continuation line
    //    - `\dt` meta command
    //    - `\q` clean exit
    let mut child = Command::new(bin)
        .args([
            "shell",
            "--url",
            &base_url,
            "--api-key",
            "sk-shell-secret-998877",
        ])
        .env_remove("TRAJECTDB_URL")
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn trajectdb shell");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            "SELECT 'alpha;beta'\nAS semi_str;\n\
             SELECT 'multi_line;\nkept_together' AS ml_str;\n\
             SELECT 40 -- trailing comment with;\n+ 2 AS sum_val;\n\
             \\dt\n\
             \\q"
        )
        .expect("write shell stdin");
    }

    let out = child.wait_with_output().expect("wait shell");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "trajectdb shell failed: status={:?}\nstdout={stdout}\nstderr={stderr}",
        out.status
    );
    assert!(
        stdout.contains("alpha;beta"),
        "expected 'alpha;beta' in shell output:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("multi_line;") && stdout.contains("kept_together"),
        "multi-line string with ';' was split prematurely!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("42"),
        "comment with ';' broke multi-line SQL!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("spans"),
        "\\dt meta command should list 'spans':\n{stdout}"
    );
    assert!(
        !stdout.contains("sk-shell-secret-998877") && !stderr.contains("sk-shell-secret-998877"),
        "API key MUST NEVER appear in shell stdout/stderr!"
    );

    // 2. Verify HTTP 401 auth failure exits non-zero AND never prints the supplied API key!
    let bad_key = "sk-wrong-secret-leakcheck-xyz";
    let bad_out = Command::new(bin)
        .args([
            "query",
            "--url",
            &base_url,
            "--api-key",
            bad_key,
            "SELECT 1",
        ])
        .env_remove("TRAJECTDB_URL")
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .output()
        .expect("run query with bad key");
    assert!(
        !bad_out.status.success(),
        "invalid API key must exit non-zero!"
    );
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !bad_stdout.contains(bad_key) && !bad_stderr.contains(bad_key),
        "API key leaked on 401 error! stdout={bad_stdout} stderr={bad_stderr}"
    );

    // 3. Verify `trajectdb query -f` handles large UTF-8 SQL file cleanly!
    let sql_file = dir.0.join("utf8_multi.sql");
    let big_pad = "x".repeat(64 * 1024);
    fs::write(
        &sql_file,
        format!(
            "\u{FEFF}-- UTF-8 BOM + multi-byte comment 🚀\n\
             SELECT 'héllo;世界' AS greeting;\n\
             SELECT length('{big_pad}') AS big_len;\n"
        ),
    )
    .expect("write sql file");
    let file_out = Command::new(bin)
        .args([
            "query",
            "--url",
            &base_url,
            "--api-key",
            "sk-shell-secret-998877",
            "--format",
            "json",
            "-f",
            sql_file.to_str().unwrap(),
        ])
        .env_remove("TRAJECTDB_URL")
        .env_remove("TRAJECTDB_API_KEY")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .output()
        .expect("run query -f");
    assert!(
        file_out.status.success(),
        "query -f failed: {}",
        String::from_utf8_lossy(&file_out.stderr)
    );
    let f_stdout = String::from_utf8_lossy(&file_out.stdout);
    assert!(f_stdout.contains("héllo;世界"), "UTF-8 string lost: {f_stdout}");
    assert!(f_stdout.contains("65536"), "large SQL payload failed: {f_stdout}");

    srv.stop();
}

// ============================================================================
// TEST 3: Concurrent `compact` + `vacuum` + `check_spans_integrity` +
//         `backup_to` + Custom Tables Stress + Corrupt File Detection
// ============================================================================

#[test]
fn e2e_concurrent_optimize_vacuum_integrity_backup_and_corrupt_detection() {
    let dir = TempDirGuard(temp_dir("engine_stress"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE TABLE stress_custom (id UInt64, note String, _version UInt64) \
         ENGINE = ReplacingMergeTree(_version) ORDER BY id",
    )
    .expect("create stress_custom");

    // Seed initial spans + flush so segments exist on disk immediately
    for i in 0..4u64 {
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("seed_span_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000_000,
            output_text: format!("seed_payload_{i}"),
            ..Span::default()
        };
        db.ingest_spans(vec![sp]).expect("seed span");
        db.flush().expect("flush seed");
    }

    // Verify `merges_paused` pauses BOTH `compact()` and `vacuum()` cleanly!
    db.set_merges_paused(true);
    let (sc_p, sst_p) = db.compact().expect("compact while paused");
    assert_eq!((sc_p, sst_p), (0, 0), "compact must no-op when merges_paused=true");
    let vac_p = db.vacuum().expect("vacuum while paused");
    assert_eq!(vac_p.get("merges_paused"), Some(&JsonValue::Bool(true)));
    assert_eq!(vac_p.get("segments_compacted"), Some(&JsonValue::Int(0)));
    db.set_merges_paused(false);

    // Launch 7 concurrent threads hitting compact, vacuum, check_spans_integrity,
    // list_span_parts, backup_to, span ingest, and custom table writes simultaneously!
    let stop = Arc::new(AtomicBool::new(false));
    let failed_integrity = Arc::new(AtomicU64::new(0));
    let ops_done = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();

    // Thread 1-2: Span writers + flushes
    for wid in 0..2u64 {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let ops_c = ops_done.clone();
        handles.push(thread::spawn(move || {
            let mut seq = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                seq += 1;
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("stress_w{wid}_{seq}"),
                    kind: SpanKind::Llm,
                    status: SpanStatus::Ok,
                    start_ns: now_unix_nanos(),
                    end_ns: now_unix_nanos() + 1_000_000,
                    output_text: format!("concurrent_stress_body_{wid}_{seq}"),
                    ..Span::default()
                };
                db_c.ingest_spans(vec![sp]).expect("ingest stress span");
                if seq.is_multiple_of(3) {
                    db_c.flush().expect("flush stress span");
                }
                ops_c.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    // Thread 3: Custom table writer + compact_table
    {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let ops_c = ops_done.clone();
        handles.push(thread::spawn(move || {
            let mut seq = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                seq += 1;
                let mut row = BTreeMap::new();
                row.insert("id".into(), JsonValue::Int((seq % 50) as i64));
                row.insert("note".into(), JsonValue::String(format!("v{seq}")));
                row.insert("_version".into(), JsonValue::Int(seq as i64));
                db_c.insert_custom_rows("stress_custom", vec![row])
                    .expect("insert custom row");
                if seq.is_multiple_of(5) {
                    let _ = db_c.custom_tables().compact_table("stress_custom");
                }
                ops_c.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    // Thread 4: `compact()` loop
    {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let ops_c = ops_done.clone();
        handles.push(thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match db_c.compact() {
                    Ok(_) => {
                        ops_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if e.to_string().contains("compaction inputs kept changing") => {}
                    Err(e) => panic!("concurrent compact: {e:?}"),
                }
                thread::sleep(Duration::from_millis(15));
            }
        }));
    }

    // Thread 5: `vacuum()` loop
    {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let ops_c = ops_done.clone();
        handles.push(thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match db_c.vacuum() {
                    Ok(_) => {
                        ops_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) if e.to_string().contains("compaction inputs kept changing") => {}
                    Err(e) => panic!("concurrent vacuum: {e:?}"),
                }
                thread::sleep(Duration::from_millis(25));
            }
        }));
    }

    // Thread 6: `check_spans_integrity()` + `list_span_parts()` loop (MUST report 0 failures!)
    {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let fail_c = failed_integrity.clone();
        let ops_c = ops_done.clone();
        handles.push(thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                let _parts = db_c.list_span_parts();
                let reports = db_c
                    .check_spans_integrity()
                    .expect("concurrent check_spans_integrity");
                for r in reports {
                    if !r.passed {
                        eprintln!("UNEXPECTED INTEGRITY FAILURE: {r:?}");
                        fail_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
                ops_c.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(10));
            }
        }));
    }

    // Thread 7: `backup_to()` + `verify_backup()` loop
    {
        let db_c = db.clone();
        let stop_c = stop.clone();
        let ops_c = ops_done.clone();
        let base_backup = dir.0.join("backups");
        handles.push(thread::spawn(move || {
            let mut bseq = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                bseq += 1;
                let dst = base_backup.join(format!("snap_{bseq}"));
                db_c.backup_to(&dst).expect("concurrent backup_to");
                TrajectDb::verify_backup(&dst).expect("verify_backup");
                let _ = fs::remove_dir_all(&dst);
                ops_c.fetch_add(1, Ordering::Relaxed);
                thread::sleep(Duration::from_millis(40));
            }
        }));
    }

    let deadline = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::SeqCst);

    for h in handles {
        h.join().expect("worker thread panicked (or deadlocked!)");
    }
    assert!(ops_done.load(Ordering::Relaxed) > 20, "expected real concurrent progress");
    assert_eq!(
        failed_integrity.load(Ordering::Relaxed),
        0,
        "concurrent check_spans_integrity reported false corruption!"
    );

    // Now test panic-free corruption reporting on `.tseg`, `.tidx`, `.tdv`, and `.wal` files!
    let corrupt_dir = TempDirGuard(temp_dir("corrupt_integrity"));
    let cdb = TrajectDb::open(DbConfig::new(&corrupt_dir.0)).expect("open corrupt test db");
    let sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "corrupt_probe".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000_000,
        output_text: "unique_searchable_token_xyz".into(),
        ..Span::default()
    };
    cdb.ingest_spans(vec![sp]).expect("ingest probe");
    cdb.flush().expect("flush probe");

    let segs_dir = corrupt_dir.0.join("segments");
    let wal_dir = corrupt_dir.0.join("wal");
    fs::create_dir_all(&segs_dir).unwrap();
    fs::create_dir_all(&wal_dir).unwrap();
    // Inject truncated/corrupted files of EVERY watched extension
    fs::write(segs_dir.join("seg_99990001.tseg"), b"BAD_TSEG_DATA").unwrap();
    fs::write(segs_dir.join("seg_99990001.tidx"), b"BAD_TIDX_DATA").unwrap();
    fs::write(segs_dir.join("seg_99990001.tdv"), b"BAD_TDV_DATA").unwrap();
    fs::write(wal_dir.join("wal_99990001.wal"), b"TWAL\x01\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00").unwrap();

    let reports = cdb
        .check_spans_integrity()
        .expect("check_spans_integrity must not panic or error on corrupt files");
    let failed_names: Vec<String> = reports
        .iter()
        .filter(|r| !r.passed)
        .map(|r| r.part_name.clone())
        .collect();
    for expected in [
        "seg_99990001.tseg",
        "seg_99990001.tidx",
        "seg_99990001.tdv",
        "wal/wal_99990001.wal",
    ] {
        assert!(
            failed_names.iter().any(|n| n == expected),
            "expected '{expected}' to be reported as failed; got {failed_names:?}"
        );
    }
}

// ============================================================================
// Minimal HTTP/2 gRPC Test Client Helpers for Arrow Flight SQL Verification
// ============================================================================

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_write_frame<W: Write>(w: &mut W, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    w.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        w.write_all(payload).unwrap();
    }
}

fn h2_read_frame<R: Read>(r: &mut R) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).ok()?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).ok()?;
    }
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    Some((hdr[3], hdr[4], sid, payload))
}

fn hpack_lit(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_int(out, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_int(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_int(out: &mut Vec<u8>, mut val: usize) {
    if val < 127 {
        out.push(val as u8);
    } else {
        out.push(127);
        val -= 127;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_decode_simple(data: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            pos += 1;
            continue;
        }
        pos += 1;
        let read_s = |p: &mut usize| -> Option<String> {
            if *p >= data.len() {
                return None;
            }
            let mut len = (data[*p] & 0x7f) as usize;
            *p += 1;
            if len == 127 {
                let mut shift = 0u32;
                loop {
                    let byte = *data.get(*p)?;
                    *p += 1;
                    len += ((byte & 0x7f) as usize) << shift;
                    if (byte & 0x80) == 0 {
                        break;
                    }
                    shift += 7;
                }
            }
            let s = String::from_utf8(data.get(*p..*p + len)?.to_vec()).ok()?;
            *p += len;
            Some(s)
        };
        let Some(k) = read_s(&mut pos) else { break };
        let Some(v) = read_s(&mut pos) else { break };
        out.insert(k.to_ascii_lowercase(), v);
    }
    out
}

fn grpc_call(addr: &str, path: &str, proto: &[u8], api_key: Option<&str>) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write_frame(&mut s, 0x4, 0, 0, &[]); // SETTINGS

    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(&mut hdrs, ":path", path);
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    if let Some(k) = api_key {
        hpack_lit(&mut hdrs, "authorization", &format!("Bearer {k}"));
    }
    h2_write_frame(&mut s, 0x1, 0x4, 1, &hdrs); // HEADERS | END_HEADERS

    let mut framed = Vec::with_capacity(5 + proto.len());
    framed.push(0u8);
    framed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    framed.extend_from_slice(proto);
    h2_write_frame(&mut s, 0x0, 0x1, 1, &framed); // DATA | END_STREAM
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Some((ftype, flags, sid, payload)) = h2_read_frame(&mut s) {
        if ftype == 0x4 && (flags & 0x1) == 0 {
            h2_write_frame(&mut s, 0x4, 0x1, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ftype == 0x1 {
            resp_hdrs.extend(hpack_decode_simple(&payload));
            if (flags & 0x1) != 0 {
                break;
            }
        } else if sid == 1 && ftype == 0x0 {
            resp_data.extend_from_slice(&payload);
            if (flags & 0x1) != 0 {
                break;
            }
        }
    }
    let status = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(99);
    let msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + mlen > resp_data.len() {
            break;
        }
        msgs.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
        pos += 5 + mlen;
    }
    (status, msg, msgs)
}

fn decode_flight_data_batches(flight_msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let mut ipc_stream = Vec::new();
    let opts = IpcWriteOptions::default();
    for msg in flight_msgs {
        let mut r = ProtoReader::new(msg);
        let mut hdr = Vec::new();
        let mut body = Vec::new();
        while let Ok(Some((field, wire))) = r.read_tag() {
            match (field, wire) {
                (2, WireType::LengthDelimited) => hdr = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => body = r.read_bytes().unwrap().to_vec(),
                _ => {
                    let _ = r.skip(wire);
                }
            }
        }
        let enc = EncodedData {
            ipc_message: hdr,
            arrow_data: body,
        };
        write_message(&mut ipc_stream, enc, &opts).unwrap();
    }
    ipc_stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]);
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None).unwrap();
    let schema = reader.schema();
    let batches: Vec<RecordBatch> = reader.map(|b| b.unwrap()).collect();
    (schema, batches)
}

fn pb_any(type_url: &str, val: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !val.is_empty() {
        pw.write_bytes(2, val);
    }
    pw.into_bytes()
}

fn extract_ticket_from_flight_info(info: &[u8]) -> Vec<u8> {
    let mut r = ProtoReader::new(info);
    while let Ok(Some((field, wire))) = r.read_tag() {
        if field == 3 && wire == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Ok(Some((ef, ew))) = er.read_tag() {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let tk = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tk);
                    while let Ok(Some((tf, tw))) = tr.read_tag() {
                        if tf == 1 && tw == WireType::LengthDelimited {
                            return tr.read_bytes().unwrap().to_vec();
                        }
                        let _ = tr.skip(tw);
                    }
                }
                let _ = er.skip(ew);
            }
        } else {
            let _ = r.skip(wire);
        }
    }
    Vec::new()
}

// ============================================================================
// TEST 4: Arrow Flight SQL RBAC Fail-Closed Auth, Tenant RLS Isolation,
//         Lossless UUIDs, Spans Extensions, OTLP Cross-Tenant Rejection &
//         Malformed Ticket Safety
// ============================================================================

#[test]
fn e2e_arrow_flight_sql_rbac_rls_lossless_ids_extensions_and_malformed_tickets() {
    let dir = TempDirGuard(temp_dir("flight_sql_audit"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["sk-flight-admin".into()];
    let db = TrajectDb::open(cfg).expect("open db");

    // Tenant A read-only role (RLS: project_id = 'proj-a')
    db.create_role(make_role("flight_reader_a", false, &["spans"], "sk-flight-reader-a"))
        .expect("create role_a");
    db.create_policy(RlsPolicy {
        policy_name: "flight_pol_a".into(),
        role_name: "flight_reader_a".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "proj-a".into(),
        created_ns: now_unix_nanos(),
    })
    .expect("pol_a");

    // Tenant B writer role (RLS: project_id = 'proj-b')
    db.create_role(make_role("flight_writer_b", true, &["spans"], "sk-flight-writer-b"))
        .expect("create role_b");
    db.create_policy(RlsPolicy {
        policy_name: "flight_pol_b".into(),
        role_name: "flight_writer_b".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "proj-b".into(),
        created_ns: now_unix_nanos(),
    })
    .expect("pol_b");

    // Add built-in `spans` extension column
    db.query("ALTER TABLE spans ADD COLUMN flight_ext String DEFAULT 'f_def'")
        .expect("add flight_ext");

    // Ingest lossless dashed UUID span for Tenant A & Tenant B
    let sp_a_json = trajectdb::codec::json::parse(
        r#"{
            "trace_id": "aaaaaaaa-1111-2222-3333-444444444444",
            "span_id": "custom-span-a-001",
            "name": "tenant_a_flight_span",
            "project_id": "proj-a",
            "attributes": {"project_id": "proj-a", "flight_ext": "ext_alpha", "nested": {"k": "v"}},
            "start_ns": 1700000000000000000,
            "end_ns": 1700000000050000000
        }"#,
    )
    .unwrap();
    let sp_b_json = trajectdb::codec::json::parse(
        r#"{
            "trace_id": "bbbbbbbb-1111-2222-3333-444444444444",
            "span_id": "custom-span-b-002",
            "name": "tenant_b_secret_span",
            "project_id": "proj-b",
            "attributes": {"project_id": "proj-b", "flight_ext": "ext_beta"},
            "start_ns": 1700000000000000000,
            "end_ns": 1700000000050000000
        }"#,
    )
    .unwrap();
    db.ingest_spans(vec![
        Span::from_json(&sp_a_json).unwrap(),
        Span::from_json(&sp_b_json).unwrap(),
    ])
    .expect("ingest spans");

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
        .expect("spawn grpc");

    // 1. Fail-closed unauthenticated rejection (`GRPC_UNAUTHENTICATED = 16`) across EVERY Flight RPC!
    for rpc in [
        "/arrow.flight.protocol.FlightService/Handshake",
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        "/arrow.flight.protocol.FlightService/GetSchema",
        "/arrow.flight.protocol.FlightService/ListFlights",
        "/arrow.flight.protocol.FlightService/DoGet",
        "/arrow.flight.protocol.FlightService/DoPut",
        "/arrow.flight.protocol.FlightService/DoAction",
    ] {
        let (st, _, _) = grpc_call(&srv.addr, rpc, &[], None);
        assert_eq!(st, 16, "{rpc} must fail-closed with GRPC_UNAUTHENTICATED (16), got {st}");
    }

    // 2. Read-only role calling DoPut / DoAction -> GRPC_PERMISSION_DENIED (7)!
    for rpc in [
        "/arrow.flight.protocol.FlightService/DoPut",
        "/arrow.flight.protocol.FlightService/DoAction",
    ] {
        let (st, _, _) = grpc_call(&srv.addr, rpc, &[], Some("sk-flight-reader-a"));
        assert_eq!(
            st, 7,
            "{rpc} by read-only role must return GRPC_PERMISSION_DENIED (7), got {st}"
        );
    }

    // 3. OTLP/gRPC cross-tenant write rejection: Tenant B trying to ingest `project_id = 'proj-a'` -> GRPC_PERMISSION_DENIED (7)!
    let mut kv_val = ProtoWriter::new();
    kv_val.write_string(1, "proj-a");
    let mut kv_pw = ProtoWriter::new();
    kv_pw.write_string(1, "project_id");
    kv_pw.write_message(2, &kv_val.into_bytes());
    let mut span_pw = ProtoWriter::new();
    span_pw.write_bytes(1, &[0xCC; 16]);
    span_pw.write_bytes(2, &[0xDD; 8]);
    span_pw.write_string(5, "cross_tenant_otlp");
    span_pw.write_fixed64(7, 1_700_000_000_000_000_000);
    span_pw.write_fixed64(8, 1_700_000_000_010_000_000);
    span_pw.write_message(9, &kv_pw.into_bytes());
    let mut scope_pw = ProtoWriter::new();
    scope_pw.write_message(2, &span_pw.into_bytes());
    let mut res_pw = ProtoWriter::new();
    res_pw.write_message(2, &scope_pw.into_bytes());
    let mut exp_pw = ProtoWriter::new();
    exp_pw.write_message(1, &res_pw.into_bytes());

    let (st_otlp_cross, msg_otlp, _) = grpc_call(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &exp_pw.into_bytes(),
        Some("sk-flight-writer-b"),
    );
    assert_eq!(
        st_otlp_cross, 7,
        "cross-tenant OTLP/gRPC Export must return GRPC_PERMISSION_DENIED (7), got {st_otlp_cross}: {msg_otlp}"
    );

    // 4. Tenant A Flight SQL `CommandStatementQuery`: verifies RLS isolation, lossless UUIDs,
    //    `flight_ext` extension column, and ZERO `__trajectdb_raw_*` leakage in Arrow batches!
    let mut stmt_pw = ProtoWriter::new();
    stmt_pw.write_string(
        1,
        "SELECT trace_id, span_id, name, flight_ext, attributes FROM spans ORDER BY name ASC",
    );
    let any_stmt = pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &stmt_pw.into_bytes());
    let mut fd_pw = ProtoWriter::new();
    fd_pw.write_bytes(2, &any_stmt);

    let (st_fi, msg_fi, msgs_fi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &fd_pw.into_bytes(),
        Some("sk-flight-reader-a"),
    );
    assert_eq!(st_fi, 0, "GetFlightInfo failed: {msg_fi}");
    let ticket_a = extract_ticket_from_flight_info(&msgs_fi[0]);
    assert!(!ticket_a.is_empty());

    let mut tk_pw = ProtoWriter::new();
    tk_pw.write_bytes(1, &ticket_a);
    let tk_bytes = tk_pw.into_bytes();
    let (st_dg, msg_dg, msgs_dg) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_bytes,
        Some("sk-flight-reader-a"),
    );
    assert_eq!(st_dg, 0, "DoGet failed: {msg_dg}");
    let (_schema, batches) = decode_flight_data_batches(&msgs_dg);
    assert_eq!(batches.len(), 1);
    let b = &batches[0];
    assert_eq!(
        b.num_rows(),
        1,
        "Tenant A RLS must see ONLY 1 row (never Tenant B's row!)"
    );
    let trace_col = b.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    let span_col = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
    let name_col = b.column(2).as_any().downcast_ref::<StringArray>().unwrap();
    let ext_col = b.column(3).as_any().downcast_ref::<StringArray>().unwrap();
    let attrs_col = b.column(4).as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(trace_col.value(0), "aaaaaaaa-1111-2222-3333-444444444444");
    assert_eq!(span_col.value(0), "custom-span-a-001");
    assert_eq!(name_col.value(0), "tenant_a_flight_span");
    assert_eq!(ext_col.value(0), "ext_alpha");
    assert!(
        !attrs_col.value(0).contains("__trajectdb_raw_"),
        "Flight SQL leaked internal raw ID attr: {}",
        attrs_col.value(0)
    );

    // 5. Cross-role ticket replay MUST be rejected with GRPC_PERMISSION_DENIED (7)!
    let (st_replay, msg_replay, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_bytes,
        Some("sk-flight-writer-b"),
    );
    assert_eq!(
        st_replay, 7,
        "cross-role ticket replay must return GRPC_PERMISSION_DENIED (7), got {st_replay}: {msg_replay}"
    );

    // 6. `CommandGetTables(include_schema=true)` exposes `flight_ext` inside `spans` schema!
    let mut gt_pw = ProtoWriter::new();
    gt_pw.write_string(3, "spans");
    gt_pw.write_varint(5, 1); // include_schema = true
    let any_gt = pb_any(FLIGHT_SQL_CMD_GET_TABLES, &gt_pw.into_bytes());
    let mut fd_gt = ProtoWriter::new();
    fd_gt.write_bytes(2, &any_gt);
    let (st_gt_fi, _, msgs_gt_fi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &fd_gt.into_bytes(),
        Some("sk-flight-admin"),
    );
    assert_eq!(st_gt_fi, 0);
    let tk_gt = extract_ticket_from_flight_info(&msgs_gt_fi[0]);
    let mut tk_gt_pw = ProtoWriter::new();
    tk_gt_pw.write_bytes(1, &tk_gt);
    let (st_gt_dg, _, msgs_gt_dg) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_gt_pw.into_bytes(),
        Some("sk-flight-admin"),
    );
    assert_eq!(st_gt_dg, 0);
    let (_, gt_batches) = decode_flight_data_batches(&msgs_gt_dg);
    let schema_bin = gt_batches[0]
        .column(4)
        .as_any()
        .downcast_ref::<arrow_array::BinaryArray>()
        .unwrap()
        .value(0);
    let mut schema_stream = schema_bin.to_vec();
    schema_stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]);
    let spans_ipc_schema = ArrowIpcStreamReader::try_new(Cursor::new(schema_stream), None)
        .unwrap()
        .schema();
    assert!(
        spans_ipc_schema.field_with_name("flight_ext").is_ok(),
        "CommandGetTables spans schema missing built-in extension `flight_ext`: {:?}",
        spans_ipc_schema.fields()
    );

    // 7. Malformed / truncated / garbage / forged Flight tickets & descriptors MUST NEVER panic!
    let malformed_payloads: &[&[u8]] = &[
        b"",
        b"\xff\xfe\xfd\xfc",
        b"TFS1\x01\xff\xfftruncated",
        b"TFS1\x01\x00\x04\xff\xfe\xfd\xfc\x00\x00\x00\x0001234567890123456789012345678901",
    ];
    for bad in malformed_payloads {
        let mut p = ProtoWriter::new();
        p.write_bytes(1, bad);
        let (st, _, _) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &p.into_bytes(),
            Some("sk-flight-admin"),
        );
        assert!(
            st == 3 || st == 7,
            "malformed ticket must return INVALID_ARGUMENT (3) or PERMISSION_DENIED (7), got {st}"
        );

        let mut d = ProtoWriter::new();
        d.write_bytes(2, bad);
        let (st_d, _, _) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &d.into_bytes(),
            Some("sk-flight-admin"),
        );
        assert_eq!(
            st_d, 3,
            "malformed descriptor must return INVALID_ARGUMENT (3), got {st_d}"
        );
    }

    // Confirm server is still 100% healthy after malformed traffic!
    let (st_h, _, _) = grpc_call(&srv.addr, "/grpc.health.v1.Health/Check", &[], None);
    assert_eq!(st_h, 0);

    // Keep unused imports warnings clean via quick type sanity check
    let _: Option<(&Float32Array, &Int64Array)> = None;

    srv.stop();
}

#[test]
fn test_native_insert_rejects_short_vector() {
    let dir = TempDirGuard(temp_dir("vector_dim"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.query("CREATE TABLE vdim (emb Vector(4)) ENGINE = MergeTree ORDER BY tuple()").unwrap();
    let server = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    let mut client = ChTcpClient::connect(&server.addr_string(), "default", "").unwrap();
    let mut block = Vec::new();
    write_ch_block_info(&mut block);
    write_varint(&mut block, 1).unwrap();
    write_varint(&mut block, 1).unwrap();
    write_ch_col_hdr(&mut block, client.rev, "emb", "Array(Float32)");
    block.extend_from_slice(&3u64.to_le_bytes());
    for f in [1.0f32, 2.0, 3.0] {
        block.extend_from_slice(&f.to_le_bytes());
    }
    let err = client.execute_streaming_insert("INSERT INTO vdim (emb) VALUES", &block).unwrap_err();
    assert!(err.message.contains("dimension"), "{err:?}");
    assert_eq!(db.query("SELECT count(*) FROM vdim").unwrap().rows[0][0].as_i64(), Some(0));
    drop(client);
    server.stop();
}
