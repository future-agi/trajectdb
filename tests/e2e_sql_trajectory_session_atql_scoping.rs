//! Integration tests for SQL `session_id` filtering across flush/compaction, whole-trace
//! `TRAJECTORY` evaluation across segments/filters/zero-repeat/wide-name-sets, write-order
//! `ALTER TABLE spans CLEAR COLUMN`, and full `WHERE` scoping on `ANALYZE KV_CACHE` /
//! `DETECT AGENT_LOOPS`.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{
    encode_apply_level_state, APPLY_LEVEL_STATE_FILE,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftCmd, ReplicatedPrincipal, ShardRaftConfig, ShardRaftGroup,
};
use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry};
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{now_unix_nanos, ATTR_WRITE_EPOCH};
use trajectdb::server::clickhouse_tcp::{write_ch_string, write_varint};
use trajectdb::{ChatMessage, DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_sql_traj_{prefix}_{}_{}",
            std::process::id(),
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn query_count(db: &TrajectDb, sql: &str) -> i64 {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    res.rows[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("expected integer count for {sql}, got {:?}", res.rows))
}

fn query_sorted_strings(db: &TrajectDb, sql: &str) -> Vec<String> {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let mut vals: Vec<String> = res
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or("").to_string())
        .collect();
    vals.sort();
    vals
}

fn mk_span(trace_id: TraceId, step: u32, start_ns: u64, kind: SpanKind) -> Span {
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        step_index: step,
        start_ns,
        end_ns: start_ns + 1_000,
        kind,
        status: SpanStatus::Ok,
        ..Span::default()
    }
}

fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_for_http_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.write_all(
                b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf)
                && n > 0
                && String::from_utf8_lossy(&buf[..n]).contains("200")
            {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server at {addr} did not become ready in time");
}

fn write_varuint(buf: &mut Vec<u8>, v: u64) {
    write_varint(buf, v).unwrap();
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    write_ch_string(buf, s).unwrap();
}

fn send_clickhouse_native_span_insert(
    tcp_addr: &str,
    trace_hex: &str,
    span_hex: &str,
    name: &str,
    start_ns: i64,
    end_ns: i64,
    cc_val: i64,
) {
    let mut stream = TcpStream::connect(tcp_addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // Client Hello (packet 0)
    let mut hello = Vec::new();
    write_varuint(&mut hello, 0);
    write_str(&mut hello, "test-client");
    write_varuint(&mut hello, 24);
    write_varuint(&mut hello, 8);
    write_varuint(&mut hello, 54460);
    write_str(&mut hello, "default");
    write_str(&mut hello, "default");
    write_str(&mut hello, "");
    stream.write_all(&hello).unwrap();
    stream.flush().unwrap();

    let read_uvar = |s: &mut TcpStream| -> u64 {
        let mut res = 0u64;
        let mut shift = 0u32;
        loop {
            let mut b = [0u8; 1];
            s.read_exact(&mut b).unwrap();
            res |= u64::from(b[0] & 0x7f) << shift;
            if (b[0] & 0x80) == 0 {
                return res;
            }
            shift += 7;
        }
    };
    let read_str = |s: &mut TcpStream| -> String {
        let len = read_uvar(s) as usize;
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    };
    let skip_block_info = |s: &mut TcpStream| loop {
        match read_uvar(s) {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    };

    let srv_pkt = read_uvar(&mut stream);
    assert_eq!(srv_pkt, 0, "expected ClickHouse Server Hello");
    let _srv_name = read_str(&mut stream);
    let _maj = read_uvar(&mut stream);
    let _min = read_uvar(&mut stream);
    let rev = read_uvar(&mut stream);
    if rev >= 54058 {
        let _tz = read_str(&mut stream);
    }
    if rev >= 54372 {
        let _disp = read_str(&mut stream);
    }
    if rev >= 54401 {
        let _patch = read_uvar(&mut stream);
    }
    if rev >= 54458 {
        let mut add = Vec::new();
        write_str(&mut add, "");
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }

    let push_empty_block = |buf: &mut Vec<u8>| {
        write_varuint(buf, 1);
        buf.push(0);
        write_varuint(buf, 2);
        buf.extend_from_slice(&(-1i32).to_le_bytes());
        write_varuint(buf, 0);
        write_varuint(buf, 0);
        write_varuint(buf, 0);
    };

    // Client Query (packet 1) + empty ExternalTables Data block (packet 2)
    let sql = "INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns, cc) VALUES";
    let mut q = Vec::new();
    write_varuint(&mut q, 1);
    write_str(&mut q, "q-clear-col");
    q.push(0); // ClientInfo = NoQuery
    write_str(&mut q, ""); // settings terminator
    if rev >= 54441 {
        write_str(&mut q, ""); // interserver secret
    }
    write_varuint(&mut q, 2); // Stage = Complete
    write_varuint(&mut q, 0); // Compression = Disable
    write_str(&mut q, sql);
    if rev >= 54459 {
        write_str(&mut q, ""); // query parameters terminator
    }
    write_varuint(&mut q, 2);
    write_str(&mut q, "");
    push_empty_block(&mut q);
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    // Sample Server::Data header block
    let pt = read_uvar(&mut stream);
    assert_eq!(pt, 1, "expected sample Server::Data block");
    let _tbl = read_str(&mut stream);
    skip_block_info(&mut stream);
    let sncols = read_uvar(&mut stream);
    let _snrows = read_uvar(&mut stream);
    for _ in 0..sncols {
        let _cn = read_str(&mut stream);
        let _ct = read_str(&mut stream);
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            stream.read_exact(&mut cs).unwrap();
        }
    }

    // Send 1-row Data block + empty terminating Data block
    let mut dpkt = Vec::new();
    write_varuint(&mut dpkt, 2);
    write_str(&mut dpkt, "");
    write_varuint(&mut dpkt, 1);
    dpkt.push(0);
    write_varuint(&mut dpkt, 2);
    dpkt.extend_from_slice(&(-1i32).to_le_bytes());
    write_varuint(&mut dpkt, 0);
    write_varuint(&mut dpkt, 6);
    write_varuint(&mut dpkt, 1);

    let push_col_hdr = |buf: &mut Vec<u8>, cname: &str, ctype: &str| {
        write_str(buf, cname);
        write_str(buf, ctype);
        if rev >= 54454 {
            buf.push(0);
        }
    };
    push_col_hdr(&mut dpkt, "trace_id", "String");
    write_str(&mut dpkt, trace_hex);
    push_col_hdr(&mut dpkt, "span_id", "String");
    write_str(&mut dpkt, span_hex);
    push_col_hdr(&mut dpkt, "name", "String");
    write_str(&mut dpkt, name);
    push_col_hdr(&mut dpkt, "start_ns", "Int64");
    dpkt.extend_from_slice(&start_ns.to_le_bytes());
    push_col_hdr(&mut dpkt, "end_ns", "Int64");
    dpkt.extend_from_slice(&end_ns.to_le_bytes());
    push_col_hdr(&mut dpkt, "cc", "Int64");
    dpkt.extend_from_slice(&cc_val.to_le_bytes());

    write_varuint(&mut dpkt, 2);
    write_str(&mut dpkt, "");
    push_empty_block(&mut dpkt);
    stream.write_all(&dpkt).unwrap();
    stream.flush().unwrap();

    loop {
        let pkt = read_uvar(&mut stream);
        match pkt {
            5 => break, // EndOfStream
            2 => {
                let code = {
                    let mut b = [0u8; 4];
                    stream.read_exact(&mut b).unwrap();
                    i32::from_le_bytes(b)
                };
                let ename = read_str(&mut stream);
                let msg = read_str(&mut stream);
                panic!("ClickHouse Native INSERT returned exception {code} ({ename}): {msg}");
            }
            3 => {
                for _ in 0..3 {
                    let _ = read_uvar(&mut stream);
                }
                if rev >= 54420 {
                    let _ = read_uvar(&mut stream);
                    let _ = read_uvar(&mut stream);
                }
                if rev >= 54459 {
                    let _ = read_uvar(&mut stream);
                }
            }
            14 => {
                let _tbl = read_str(&mut stream);
                skip_block_info(&mut stream);
                let ncols = read_uvar(&mut stream);
                let _nrows = read_uvar(&mut stream);
                for _ in 0..ncols {
                    let _cn = read_str(&mut stream);
                    let _ct = read_str(&mut stream);
                    if rev >= 54454 {
                        let mut cs = [0u8; 1];
                        stream.read_exact(&mut cs).unwrap();
                    }
                }
            }
            other => panic!("unexpected ClickHouse server packet type {other}"),
        }
    }
}

#[test]
fn test_session_id_filter_consistent_across_flush_and_optimize() {
    let dir = TempDirGuard::new("session_id_flush");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let tx = TraceId::new_random();
    let ty = TraceId::new_random();
    let tz = TraceId::new_random();

    // Trace X: root AGENT with session_id=s1, user_id=u1, conversation_id=c1 + two children without them.
    let mut x0 = mk_span(tx, 0, 1_000, SpanKind::Agent);
    x0.session_id = "s1".into();
    x0.user_id = "u1".into();
    x0.conversation_id = "c1".into();
    let x1 = mk_span(tx, 1, 2_000, SpanKind::Llm);
    let x2 = mk_span(tx, 2, 3_000, SpanKind::Tool);

    // Trace Y: two spans both with session_id=s2, user_id=u2, conversation_id=c2.
    let mut y0 = mk_span(ty, 0, 4_000, SpanKind::Agent);
    y0.session_id = "s2".into();
    y0.user_id = "u2".into();
    y0.conversation_id = "c2".into();
    let mut y1 = mk_span(ty, 1, 5_000, SpanKind::Llm);
    y1.session_id = "s2".into();
    y1.user_id = "u2".into();
    y1.conversation_id = "c2".into();

    // Trace Z (control): two spans with only session_id='sonly'.
    let mut z0 = mk_span(tz, 0, 6_000, SpanKind::Agent);
    z0.session_id = "sonly".into();
    let mut z1 = mk_span(tz, 1, 7_000, SpanKind::Llm);
    z1.session_id = "sonly".into();

    db.ingest_spans(vec![x0, x1, x2, y0, y1, z0, z1]).unwrap();

    let assert_all = |stage: &str| {
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE session_id = 's2'"),
            2,
            "stage={stage}: session_id='s2' count"
        );
        assert_eq!(
            query_count(
                &db,
                "SELECT count() FROM spans WHERE trace_session_id = 's2'"
            ),
            2,
            "stage={stage}: trace_session_id='s2' count"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE session_id = 's2'"
            ),
            vec![ty.to_hex()],
            "stage={stage}: DISTINCT trace_id WHERE session_id='s2'"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE session_id = 's1'"),
            1,
            "stage={stage}: session_id='s1' count"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE session_id = 'sonly'"),
            2,
            "stage={stage}: control session_id='sonly' count"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE user_id = 'u1'"),
            1,
            "stage={stage}: user_id='u1'"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE user_id = 'u2'"),
            2,
            "stage={stage}: user_id='u2'"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE conversation_id = 'c1'"),
            1,
            "stage={stage}: conversation_id='c1'"
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE conversation_id = 'c2'"),
            2,
            "stage={stage}: conversation_id='c2'"
        );
    };

    assert_all("memtable");
    db.flush().unwrap();
    assert_all("after_flush");
    db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_all("after_optimize");

    // Also verify a >=3-byte session_id differing from conversation_id across two segments
    // (one matching segment, one non-matching segment).
    let tw = TraceId::new_random();
    let mut w0 = mk_span(tw, 0, 8_000, SpanKind::Agent);
    w0.session_id = "sess_long_2".into();
    w0.conversation_id = "conv_long_2".into();
    w0.attributes
        .insert("project_id".into(), JsonValue::String("proj-sess".into()));
    db.ingest_spans(vec![w0]).unwrap();
    db.flush().unwrap();

    assert_eq!(
        query_count(
            &db,
            "SELECT count() FROM spans WHERE session_id = 'sess_long_2'"
        ),
        1,
        "3+ byte session_id differing from conversation_id across multiple segments"
    );
    assert_eq!(
        query_count(
            &db,
            "SELECT count() FROM spans WHERE session_id = 'sess_missing_99'"
        ),
        0,
        "non-matching 3+ byte session_id must prune cleanly"
    );

    // Verify RLS policy on `session_id` returns rows after flush on both SELECT and
    // scan_spans_bounded callers (`ANALYZE KV_CACHE`).
    db.query("CREATE ROLE sess_reader").unwrap();
    db.query("GRANT SELECT ON spans TO sess_reader").unwrap();
    db.query("CREATE POLICY p_sess ON spans FOR sess_reader USING (session_id = 's2')")
        .unwrap();
    let rls_res = db
        .query_as_role("SELECT count() FROM spans", Some("sess_reader"))
        .unwrap();
    assert_eq!(rls_res.rows[0][0].as_i64(), Some(2));
    let kv_rls = db
        .query_as_role("ANALYZE KV_CACHE", Some("sess_reader"))
        .unwrap();
    assert_eq!(
        kv_rls
            .extra_json
            .as_ref()
            .and_then(|j| j.get("spans_analyzed"))
            .and_then(JsonValue::as_i64),
        Some(2),
        "scan_spans_bounded under session_id RLS must see flushed spans with differing conversation_id"
    );
}

#[test]
fn test_trajectory_preserves_full_trace_with_root_identity_and_long_time_windows() {
    let dir = TempDirGuard::new("traj_root_and_window");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let tu = TraceId::new_random();
    let tn = TraceId::new_random();
    let tfr = TraceId::new_random();
    let base_ns: u64 = 1_750_000_000_000_000_000;

    // Trace U: root AGENT carries user_id/session_id/conversation_id; children do not.
    let mut u0 = mk_span(tu, 0, base_ns, SpanKind::Agent);
    u0.user_id = "u1".into();
    u0.session_id = "s1".into();
    u0.conversation_id = "c1".into();
    let u1 = mk_span(tu, 1, base_ns + 10_000, SpanKind::Llm);
    let mut u2 = mk_span(tu, 2, base_ns + 20_000, SpanKind::Tool);
    u2.tool_name = "bash".into();

    // Trace N: AGENT at t, LLM at t + 10 min.
    let n0 = mk_span(tn, 0, base_ns, SpanKind::Agent);
    let n1 = mk_span(tn, 1, base_ns + 600_000_000_000, SpanKind::Llm);

    // Trace Fr: AGENT at t, LLM at t + 2 hours.
    let fr_llm_start = base_ns + 7_200_000_000_000;
    let fr0 = mk_span(tfr, 0, base_ns, SpanKind::Agent);
    let fr1 = mk_span(tfr, 1, fr_llm_start, SpanKind::Llm);

    db.ingest_spans(vec![u0, u1, u2, n0, n1, fr0, fr1]).unwrap();

    let cutoff = fr_llm_start - 60_000_000_000;
    let assert_all = |stage: &str| {
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE user_id = 'u1' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
            ),
            vec![tu.to_hex()],
            "stage={stage}: spans user_id + TRAJECTORY"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT trace_id FROM traces WHERE user_id = 'u1' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
            ),
            vec![tu.to_hex()],
            "stage={stage}: traces user_id + TRAJECTORY"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE conversation_id = 'c1' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
            ),
            vec![tu.to_hex()],
            "stage={stage}: spans conversation_id + TRAJECTORY"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT trace_id FROM traces WHERE conversation_id = 'c1' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
            ),
            vec![tu.to_hex()],
            "stage={stage}: traces conversation_id + TRAJECTORY"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE session_id = 's1' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
            ),
            vec![tu.to_hex()],
            "stage={stage}: spans session_id + TRAJECTORY"
        );
        let q_ns = format!(
            "SELECT DISTINCT trace_id FROM spans WHERE start_ns >= {cutoff} AND TRAJECTORY 'AGENT >> LLM' AND trace_id = '{}'",
            tfr.to_hex()
        );
        let q_ts = format!(
            "SELECT DISTINCT trace_id FROM spans WHERE start_time >= fromUnixTimestamp64Nano({cutoff}) AND TRAJECTORY 'AGENT >> LLM' AND trace_id = '{}'",
            tfr.to_hex()
        );
        assert_eq!(
            query_sorted_strings(&db, &q_ns),
            vec![tfr.to_hex()],
            "stage={stage}: start_ns >= cutoff + TRAJECTORY on 2h trace"
        );
        assert_eq!(
            query_sorted_strings(&db, &q_ts),
            vec![tfr.to_hex()],
            "stage={stage}: start_time >= fromUnixTimestamp64Nano(cutoff) + TRAJECTORY on 2h trace"
        );
    };

    assert_all("memtable");
    db.flush().unwrap();
    assert_all("after_flush");

    // Also verify when root span (carrying user_id) and child TOOL span sit in DIFFERENT segments!
    let dir2 = TempDirGuard::new("traj_root_split_segs");
    let db2 = TrajectDb::open_path(&dir2.0).unwrap();
    let ts = TraceId::new_random();
    let mut s0 = mk_span(ts, 0, base_ns, SpanKind::Agent);
    s0.user_id = "u-split".into();
    s0.conversation_id = "c-split".into();
    db2.ingest_spans(vec![s0]).unwrap();
    db2.flush().unwrap();
    let mut s1 = mk_span(ts, 1, base_ns + 5_000, SpanKind::Tool);
    s1.tool_name = "bash".into();
    db2.ingest_spans(vec![s1]).unwrap();
    db2.flush().unwrap();
    assert_eq!(
        query_sorted_strings(
            &db2,
            "SELECT DISTINCT trace_id FROM spans WHERE user_id = 'u-split' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
        ),
        vec![ts.to_hex()]
    );
    assert_eq!(
        query_sorted_strings(
            &db2,
            "SELECT trace_id FROM traces WHERE user_id = 'u-split' AND TRAJECTORY 'AGENT >> TOOL(bash)'"
        ),
        vec![ts.to_hex()]
    );
}

#[test]
fn test_trajectory_with_selective_filters_across_segments_and_memtable() {
    let dir = TempDirGuard::new("traj_cross_seg");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let tf = TraceId::new_random();
    let th = TraceId::new_random();
    let tm = TraceId::new_random();
    let t0: u64 = 1_750_000_100_000_000_000;

    // Trace F: AGENT in segment 1, LLM (model='m-needle', output_text='needlexyz found') in segment 2.
    let mut f0 = mk_span(tf, 0, t0, SpanKind::Agent);
    f0.name = "plain".into();
    f0.output_text = "nothing here".into();
    // Trace H (hybrid): AGENT flushed in segment 1, LLM left in memtable.
    let mut h0 = mk_span(th, 0, t0 + 100, SpanKind::Agent);
    h0.name = "plain".into();
    h0.output_text = "nothing here".into();
    db.ingest_spans(vec![f0, h0]).unwrap();
    db.flush().unwrap();

    let mut f1 = mk_span(tf, 1, t0 + 5_000, SpanKind::Llm);
    f1.model = "m-needle".into();
    f1.output_text = "needlexyz found".into();
    f1.status = SpanStatus::Error;
    db.ingest_spans(vec![f1]).unwrap();
    db.flush().unwrap();

    // Trace M (memtable) + Trace H's LLM span (memtable).
    let mut m0 = mk_span(tm, 0, t0 + 200, SpanKind::Agent);
    m0.name = "plain".into();
    m0.output_text = "nothing here".into();
    let mut m1 = mk_span(tm, 1, t0 + 5_200, SpanKind::Llm);
    m1.model = "m-needle".into();
    m1.output_text = "needlexyz found".into();
    m1.status = SpanStatus::Error;

    let mut h1 = mk_span(th, 1, t0 + 5_100, SpanKind::Llm);
    h1.model = "m-needle".into();
    h1.output_text = "needlexyz found".into();
    h1.status = SpanStatus::Error;

    db.ingest_spans(vec![m0, m1, h1]).unwrap();

    let mut expected = vec![tf.to_hex(), th.to_hex(), tm.to_hex()];
    expected.sort();

    let assert_all = |stage: &str| {
        for op in [">>", "->"] {
            for filter in [
                "kind = 'LLM'",
                "model = 'm-needle'",
                "output_text ILIKE '%needlexyz%'",
                "SEARCH_TEXT('needlexyz')",
            ] {
                let sql = format!(
                    "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'AGENT {op} LLM' AND {filter}"
                );
                assert_eq!(
                    query_sorted_strings(&db, &sql),
                    expected,
                    "stage={stage}: {sql}"
                );
            }
        }
    };

    assert_all("split_segments_and_memtable");
    db.flush().unwrap();
    assert_all("all_flushed_multi_segment");
    db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_all("after_optimize");
}

#[test]
fn test_trajectory_zero_repeat_quantifiers() {
    let dir = TempDirGuard::new("traj_zero_repeat");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let tz = TraceId::new_random(); // AGENT, LLM
    let to = TraceId::new_random(); // AGENT, TOOL(bash)
    let tt = TraceId::new_random(); // AGENT, TOOL(bash), TOOL(bash)
    let tc = TraceId::new_random(); // AGENT, CUSTOM
    let t0: u64 = 1_750_000_200_000_000_000;

    let mut o1 = mk_span(to, 1, t0 + 1_000, SpanKind::Tool);
    o1.tool_name = "bash".into();
    let mut t1 = mk_span(tt, 1, t0 + 1_000, SpanKind::Tool);
    t1.tool_name = "bash".into();
    let mut t2 = mk_span(tt, 2, t0 + 2_000, SpanKind::Tool);
    t2.tool_name = "bash".into();

    db.ingest_spans(vec![
        mk_span(tz, 0, t0, SpanKind::Agent),
        mk_span(tz, 1, t0 + 1_000, SpanKind::Llm),
        mk_span(to, 0, t0, SpanKind::Agent),
        o1,
        mk_span(tt, 0, t0, SpanKind::Agent),
        t1,
        t2,
        mk_span(tc, 0, t0, SpanKind::Agent),
        mk_span(tc, 1, t0 + 1_000, SpanKind::Custom),
    ])
    .unwrap();

    let mut zero_expected = vec![tz.to_hex(), tc.to_hex()];
    zero_expected.sort();
    let mut all_expected = vec![tz.to_hex(), to.to_hex(), tt.to_hex(), tc.to_hex()];
    all_expected.sort();
    let mut ge1_expected = vec![to.to_hex(), tt.to_hex()];
    ge1_expected.sort();

    let assert_all = |stage: &str| {
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{==0}'"
            ),
            zero_expected,
            "stage={stage}: spans TOOL{{==0}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'AGENT -> TOOL{==0}'"
            ),
            zero_expected,
            "stage={stage}: traces AGENT -> TOOL{{==0}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'AGENT >> TOOL{==0}'"
            ),
            zero_expected,
            "stage={stage}: traces AGENT >> TOOL{{==0}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{>=0}'"
            ),
            all_expected,
            "stage={stage}: spans TOOL{{>=0}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{==1}'"
            ),
            vec![to.to_hex()],
            "stage={stage}: TOOL{{==1}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{==2}'"
            ),
            vec![tt.to_hex()],
            "stage={stage}: TOOL{{==2}}"
        );
        assert_eq!(
            query_sorted_strings(
                &db,
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{>=1}'"
            ),
            ge1_expected,
            "stage={stage}: TOOL{{>=1}}"
        );
    };

    assert_all("memtable");
    db.flush().unwrap();
    assert_all("after_flush");
}

#[test]
fn test_trajectory_more_than_64_distinct_pattern_names() {
    let dir = TempDirGuard::new("traj_wide_names");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let t0: u64 = 1_750_000_300_000_000_000;

    let mut t1_tool = mk_span(t1, 2, t0 + 2_000, SpanKind::Tool);
    t1_tool.tool_name = "bash".into();
    let mut t2_tool = mk_span(t2, 1, t0 + 1_000, SpanKind::Tool);
    t2_tool.tool_name = "bash".into();

    db.ingest_spans(vec![
        mk_span(t1, 0, t0, SpanKind::Agent),
        mk_span(t1, 1, t0 + 1_000, SpanKind::Llm),
        t1_tool,
        mk_span(t2, 0, t0, SpanKind::Agent),
        t2_tool,
    ])
    .unwrap();

    let mut both = vec![t1.to_hex(), t2.to_hex()];
    both.sort();

    let make_or_clause = |total_names: usize| -> String {
        let mut parts = Vec::with_capacity(total_names);
        parts.push("TRAJECTORY 'TOOL(bash)'".to_string());
        for i in 0..(total_names - 1) {
            parts.push(format!("TRAJECTORY 'TOOL(unused{i:03})'"));
        }
        parts.join(" OR ")
    };
    let make_and_not_clause = |not_count: usize| -> String {
        let mut parts = Vec::with_capacity(not_count + 1);
        parts.push("TRAJECTORY 'TOOL(bash)'".to_string());
        for i in 0..not_count {
            parts.push(format!("NOT TRAJECTORY 'TOOL(unused{i:03})'"));
        }
        parts.join(" AND ")
    };

    let assert_all = |stage: &str| {
        for n in [64usize, 65, 100] {
            let clause = make_or_clause(n);
            assert_eq!(
                query_sorted_strings(
                    &db,
                    &format!("SELECT DISTINCT trace_id FROM spans WHERE {clause}")
                ),
                both,
                "stage={stage}: spans OR with {n} names"
            );
            assert_eq!(
                query_sorted_strings(&db, &format!("SELECT trace_id FROM traces WHERE {clause}")),
                both,
                "stage={stage}: traces OR with {n} names"
            );
            assert_eq!(
                query_count(&db, &format!("SELECT count() FROM spans WHERE {clause}")),
                5,
                "stage={stage}: count() OR with {n} names"
            );
        }
        let not_clause = make_and_not_clause(64);
        assert_eq!(
            query_count(&db, &format!("SELECT count() FROM spans WHERE {not_clause}")),
            5,
            "stage={stage}: count() AND 64x NOT"
        );
    };

    assert_all("memtable");
    db.flush().unwrap();
    assert_all("after_flush");
}

#[test]
fn test_spans_clear_column_masks_by_write_order_across_flush_restart_protocols_and_raft() {
    // 1. Direct engine + FLUSH + restart + second CLEAR + hidden internal attribute check.
    let dir = TempDirGuard::new("clear_col_write_order");
    let now = now_unix_nanos();
    {
        let db = TrajectDb::open_path(&dir.0).unwrap();
        db.query("ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7")
            .unwrap();

        let mk_cc = |name: &str, start_ns: u64, end_ns: u64, cc: i64| {
            let mut sp = mk_span(TraceId::new_random(), 0, start_ns, SpanKind::Agent);
            sp.name = name.into();
            sp.end_ns = end_ns;
            sp.attributes.insert("cc".into(), JsonValue::Int(cc));
            sp
        };

        // Written BEFORE CLEAR (including an in-flight span ending 1 hour in the future).
        db.ingest_spans(vec![
            mk_cc("before-ended", now - 2_000_000_000, now - 1_000_000_000, 101),
            mk_cc(
                "before-inflight",
                now,
                now + 3_600_000_000_000,
                109,
            ),
        ])
        .unwrap();

        db.query("ALTER TABLE spans CLEAR COLUMN cc").unwrap();
        let after_clear = now_unix_nanos();

        // Written AFTER CLEAR (including late-arriving and 1h-old backfilled spans).
        db.ingest_spans(vec![
            mk_cc(
                "after-late",
                after_clear - 7_000_000_000,
                after_clear - 5_000_000_000,
                103,
            ),
            mk_cc(
                "after-backfill",
                after_clear - 3_600_000_000_000,
                after_clear - 3_599_000_000_000,
                105,
            ),
            mk_cc(
                "after-new",
                after_clear + 1_000_000,
                after_clear + 2_000_000,
                107,
            ),
        ])
        .unwrap();

        let assert_cc = |d: &TrajectDb, stage: &str| {
            let res = d
                .query("SELECT name, cc, attributes FROM spans ORDER BY name")
                .unwrap();
            let got: Vec<(String, i64)> = res
                .rows
                .iter()
                .map(|r| {
                    let attr_str = r[2].to_canonical_string();
                    assert!(
                        !attr_str.contains(ATTR_WRITE_EPOCH),
                        "stage={stage}: internal write epoch must not appear in attributes: {attr_str}"
                    );
                    (
                        r[0].as_str().unwrap().to_string(),
                        r[1].as_i64().unwrap(),
                    )
                })
                .collect();
            assert_eq!(
                got,
                vec![
                    ("after-backfill".into(), 105),
                    ("after-late".into(), 103),
                    ("after-new".into(), 107),
                    ("before-ended".into(), 7),
                    ("before-inflight".into(), 7),
                ],
                "stage={stage}: unexpected cc column values"
            );
            assert_eq!(
                query_count(d, "SELECT count() FROM spans WHERE cc = 103"),
                1,
                "stage={stage}: WHERE cc = 103"
            );
            assert_eq!(
                query_count(d, "SELECT count() FROM spans WHERE cc = 7"),
                2,
                "stage={stage}: WHERE cc = 7"
            );
        };

        assert_cc(&db, "memtable");
        db.flush().unwrap();
        assert_cc(&db, "after_flush");
    }

    // Reopen (restart) and verify persisted epoch + second CLEAR COLUMN.
    {
        let db = TrajectDb::open_path(&dir.0).unwrap();
        let res = db
            .query("SELECT name, cc FROM spans ORDER BY name")
            .unwrap();
        let got: Vec<(String, i64)> = res
            .rows
            .iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("after-backfill".into(), 105),
                ("after-late".into(), 103),
                ("after-new".into(), 107),
                ("before-ended".into(), 7),
                ("before-inflight".into(), 7),
            ],
            "after restart"
        );

        // Second CLEAR COLUMN must mask epoch-1 rows too while newer backfills keep their value.
        db.query("ALTER TABLE spans CLEAR COLUMN cc").unwrap();
        let mut after2 = mk_span(
            TraceId::new_random(),
            0,
            now - 7_200_000_000_000,
            SpanKind::Agent,
        );
        after2.name = "after-second-clear".into();
        after2.end_ns = now - 7_199_000_000_000;
        after2.attributes.insert("cc".into(), JsonValue::Int(202));
        db.ingest_span(after2).unwrap();
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE cc = 7"),
            5
        );
        assert_eq!(
            query_count(&db, "SELECT count() FROM spans WHERE cc = 202"),
            1
        );
    }

    // 2. End-to-end HTTP protocols: POST /api/v1/spans, OTLP /v1/traces, ClickHouse HTTP, ClickHouse Native TCP.
    let srv_dir = TempDirGuard::new("clear_col_protocols");
    let http_port = free_port();
    let ch_tcp_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let ch_tcp_port_str = ch_tcp_port.to_string();
    let ch_tcp_addr = format!("127.0.0.1:{ch_tcp_port}");
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--data",
            srv_dir.0.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--clickhouse-tcp-port",
            &ch_tcp_port_str,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");
    let _child_guard = ChildGuard(child);
    wait_for_http_ready(&http_addr);

    let run_sql = |sql: &str| -> JsonValue {
        let body = format!(r#"{{"sql":{}}}"#, JsonValue::String(sql.into()).to_canonical_string());
        let (st, resp) = send_http(
            &http_addr,
            "POST",
            "/api/v1/query",
            "application/json",
            body.as_bytes(),
        );
        assert_eq!(st, 200, "SQL `{sql}` failed with status {st}: {resp}");
        json::parse(&resp).unwrap()
    };

    run_sql("ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7");
    let t0 = now_unix_nanos();

    // Pre-clear in-flight span via POST /api/v1/spans (ends +1h).
    let pre_body = format!(
        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"pre-http-inflight","start_ns":{},"end_ns":{},"attributes":{{"cc":109}}}}"#,
        1u128,
        1u64,
        t0,
        t0 + 3_600_000_000_000
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/api/v1/spans",
        "application/json",
        pre_body.as_bytes(),
    );
    assert!(
        (200..300).contains(&st),
        "pre-clear POST /api/v1/spans failed: {st} {resp}"
    );

    run_sql("ALTER TABLE spans CLEAR COLUMN cc");
    let t_clear = now_unix_nanos();
    let old_start = t_clear - 3_600_000_000_000;
    let old_end = t_clear - 3_599_000_000_000;

    // Post-clear backfilled span via POST /api/v1/spans.
    let post_http = format!(
        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"post-http-backfill","start_ns":{old_start},"end_ns":{old_end},"attributes":{{"cc":201}}}}"#,
        2u128, 2u64
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/api/v1/spans",
        "application/json",
        post_http.as_bytes(),
    );
    assert!((200..300).contains(&st), "post-http failed: {st} {resp}");

    // Post-clear backfilled span via OTLP HTTP /v1/traces.
    let otlp_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{:032x}","spanId":"{:016x}","name":"post-otlp-backfill","startTimeUnixNano":"{old_start}","endTimeUnixNano":"{old_end}","attributes":[{{"key":"cc","value":{{"intValue":"202"}}}}]}}]}}]}}]}}"#,
        3u128, 3u64
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/v1/traces",
        "application/json",
        otlp_body.as_bytes(),
    );
    assert!((200..300).contains(&st), "post-otlp failed: {st} {resp}");

    // Post-clear backfilled span via ClickHouse HTTP INSERT.
    let ch_http_body = format!(
        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"post-ch-http-backfill","start_ns":{old_start},"end_ns":{old_end},"cc":203}}"#,
        4u128, 4u64
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
        "application/json",
        ch_http_body.as_bytes(),
    );
    assert!((200..300).contains(&st), "post-ch-http failed: {st} {resp}");

    // Post-clear backfilled span via ClickHouse Native TCP INSERT.
    send_clickhouse_native_span_insert(
        &ch_tcp_addr,
        &format!("{:032x}", 5u128),
        &format!("{:016x}", 5u64),
        "post-ch-native-backfill",
        old_start as i64,
        old_end as i64,
        204,
    );

    let check_http_rows = |label: &str| {
        let j = run_sql("SELECT name, cc FROM spans ORDER BY name");
        let rows = j.get("rows").and_then(JsonValue::as_array).unwrap();
        let pairs: Vec<(String, i64)> = rows
            .iter()
            .map(|r| {
                if let Some(arr) = r.as_array() {
                    (
                        arr[0].as_str().unwrap().to_string(),
                        arr[1].as_i64().unwrap(),
                    )
                } else {
                    (
                        r.get("name").and_then(JsonValue::as_str).unwrap().to_string(),
                        r.get("cc").and_then(JsonValue::as_i64).unwrap(),
                    )
                }
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("post-ch-http-backfill".into(), 203),
                ("post-ch-native-backfill".into(), 204),
                ("post-http-backfill".into(), 201),
                ("post-otlp-backfill".into(), 202),
                ("pre-http-inflight".into(), 7),
            ],
            "label={label}"
        );
    };
    check_http_rows("http_before_flush");
    let (st, resp) = send_http(&http_addr, "POST", "/api/v1/admin/flush", "application/json", b"{}");
    assert_eq!(st, 200, "flush failed: {st} {resp}");
    check_http_rows("http_after_flush");

    // 3. Multi-Raft leader + follower replication of CLEAR COLUMN and pre/post-clear spans
    // at apply level 2 (write-order clear epoch).
    let raft_dir = TempDirGuard::new("clear_col_raft");
    let leader_raft_dir = raft_dir.0.join("raft_leader");
    let follower_raft_dir = raft_dir.0.join("raft_follower");
    for rdir in [&leader_raft_dir, &follower_raft_dir] {
        let shard_dir = rdir.join("multi_raft").join("shard_0");
        std::fs::create_dir_all(&shard_dir).unwrap();
        std::fs::write(
            shard_dir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(2),
        )
        .unwrap();
    }
    let leader_db = Arc::new(TrajectDb::open(DbConfig::new(raft_dir.0.join("db_leader"))).unwrap());
    let follower_db =
        Arc::new(TrajectDb::open(DbConfig::new(raft_dir.0.join("db_follower"))).unwrap());
    let leader = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        &leader_raft_dir,
        leader_db.clone(),
    ))
    .unwrap();
    assert!(leader.trigger_election().unwrap().is_none());
    let follower = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        2,
        "127.0.0.1:0",
        HashMap::from([(1u64, "127.0.0.1:1".into())]),
        &follower_raft_dir,
        follower_db.clone(),
    ))
    .unwrap();

    let stamp_apply_level = |bytes: Vec<u8>, level: u32| -> Vec<u8> {
        let mut v = json::parse(&String::from_utf8(bytes).unwrap()).unwrap();
        if let JsonValue::Object(ref mut m) = v {
            m.insert("apply_level".into(), JsonValue::Int(i64::from(level)));
        }
        v.to_canonical_string().into_bytes()
    };

    let admin_p = ReplicatedPrincipal {
        actor: "admin".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "local_open".into(),
    };
    let span_write = |name: &str, start_ns: u64, end_ns: u64, cc: i64| {
        let body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{name}","start_ns":{start_ns},"end_ns":{end_ns},"attributes":{{"cc":{cc}}}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex()
        );
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: String::new(),
            body_b64: base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p.clone()),
        }
    };

    let rt0 = now_unix_nanos();
    let rt_clear = rt0 + 1_000_000;
    let cmds = vec![
        MultiRaftCmd::execute_ddl(
            0,
            "ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7".into(),
            None,
        ),
        span_write("raft-before-inflight", rt0, rt0 + 3_600_000_000_000, 301),
        MultiRaftCmd::execute_ddl(0, "ALTER TABLE spans CLEAR COLUMN cc".into(), None),
        span_write(
            "raft-after-backfill",
            rt_clear - 3_600_000_000_000,
            rt_clear - 3_599_000_000_000,
            302,
        ),
    ];

    let mut log_entries = Vec::with_capacity(cmds.len());
    let mut commit_term = 1u64;
    for (seq, cmd) in cmds.into_iter().enumerate() {
        let cmd_bytes = stamp_apply_level(cmd.to_bytes(), 2);
        let (idx, term, n) = leader
            .propose_cmd_local(cmd, None)
            .unwrap()
            .expect("leader must accept proposal");
        leader
            .wait_for_commit(idx, term, n, Duration::from_secs(10))
            .unwrap();
        commit_term = term;
        log_entries.push(RaftLogEntry {
            index: (seq + 1) as u64,
            term,
            command: cmd_bytes,
        });
    }
    let final_idx = log_entries.len() as u64;
    let append_resp = follower
        .handle_append_entries(&AppendEntriesReq {
            term: commit_term,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: log_entries,
            leader_commit: final_idx,
        })
        .unwrap();
    assert!(append_resp.success, "follower AppendEntries must succeed");
    assert_eq!(follower.last_applied_index(), final_idx);

    for (label, target_db) in [("raft_leader", &leader_db), ("raft_follower", &follower_db)] {
        let check = |stage: &str| {
            let res = target_db
                .query("SELECT name, cc FROM spans ORDER BY name")
                .unwrap();
            let pairs: Vec<(String, i64)> = res
                .rows
                .iter()
                .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_i64().unwrap()))
                .collect();
            assert_eq!(
                pairs,
                vec![
                    ("raft-after-backfill".into(), 302),
                    ("raft-before-inflight".into(), 7),
                ],
                "label={label} stage={stage}"
            );
        };
        check("memtable");
        target_db.flush().unwrap();
        check("after_flush");
    }

    drop(leader);
    drop(follower);
}

#[test]
fn test_analyze_kv_cache_and_detect_agent_loops_enforce_where_predicates() {
    let dir = TempDirGuard::new("atql_where_scoping");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let t_p = TraceId::new_random();
    let t_q = TraceId::new_random();
    let base_ns: u64 = 1_750_000_400_000_000_000;

    let build_loop_trace = |tid: TraceId, project: &str| -> Vec<Span> {
        let root_id = SpanId::new_random();
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(project.into()));

        let mut spans = Vec::new();
        let mut root = mk_span(tid, 0, base_ns, SpanKind::Agent);
        root.span_id = root_id;
        root.name = "agent-root".into();
        root.attributes = attrs.clone();
        spans.push(root);

        let mut llm = mk_span(tid, 1, base_ns + 1_000, SpanKind::Llm);
        llm.parent_span_id = Some(root_id);
        llm.model = "claude-sonnet".into();
        llm.input_tokens = 2_000;
        llm.output_tokens = 200;
        llm.cost_usd = 0.02;
        llm.input_messages = vec![
            ChatMessage::new("system", "You are a helpful coding assistant."),
            ChatMessage::new("user", "Run tests and fix failures."),
        ];
        llm.attributes = attrs.clone();
        spans.push(llm);

        for i in 0..6u32 {
            let mut tool = mk_span(tid, 2 + i, base_ns + 2_000 + u64::from(i) * 1_000, SpanKind::Tool);
            tool.parent_span_id = Some(root_id);
            tool.tool_name = "bash".into();
            tool.tool_args = r#"{"cmd":"pytest -x"}"#.into();
            tool.status = SpanStatus::Error;
            tool.attributes = attrs.clone();
            spans.push(tool);
        }
        spans
    };

    db.ingest_spans(build_loop_trace(t_p, "p")).unwrap();
    db.ingest_spans(build_loop_trace(t_q, "q")).unwrap();

    let loop_traces = |sql: &str| -> (i64, Vec<String>) {
        let res = db.query(sql).unwrap_or_else(|e| panic!("SQL `{sql}` failed: {e}"));
        let extra = res.extra_json.as_ref().expect("extra_json present");
        let scanned = extra
            .get("traces_scanned")
            .and_then(JsonValue::as_i64)
            .unwrap();
        let mut tids: Vec<String> = res
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(JsonValue::as_str).map(str::to_string))
            .collect();
        tids.sort();
        tids.dedup();
        (scanned, tids)
    };

    let kv_counts = |sql: &str| -> (i64, i64) {
        let res = db.query(sql).unwrap_or_else(|e| panic!("SQL `{sql}` failed: {e}"));
        let extra = res.extra_json.as_ref().expect("extra_json present");
        let traces = extra
            .get("traces_analyzed")
            .and_then(JsonValue::as_i64)
            .unwrap();
        let spans = extra
            .get("spans_analyzed")
            .and_then(JsonValue::as_i64)
            .unwrap();
        (traces, spans)
    };

    let tp_hex = t_p.to_hex();
    let tq_hex = t_q.to_hex();

    // Controls: single project_id literals
    assert_eq!(
        loop_traces("DETECT AGENT_LOOPS WHERE project_id = 'p'"),
        (1, vec![tp_hex.clone()])
    );
    assert_eq!(
        loop_traces("DETECT AGENT_LOOPS WHERE project_id = 'q'"),
        (1, vec![tq_hex.clone()])
    );

    // Non-trivial WHERE predicates must scope identically to SELECT ... WHERE
    assert_eq!(loop_traces("DETECT AGENT_LOOPS WHERE 1 = 0"), (0, vec![]));
    assert_eq!(
        loop_traces(&format!("DETECT AGENT_LOOPS WHERE trace_id = '{tq_hex}'")),
        (1, vec![tq_hex.clone()])
    );
    assert_eq!(
        loop_traces("DETECT AGENT_LOOPS WHERE project_id IN ('q')"),
        (1, vec![tq_hex.clone()])
    );
    assert_eq!(
        loop_traces("DETECT AGENT_LOOPS WHERE project_id != 'p'"),
        (1, vec![tq_hex.clone()])
    );
    assert_eq!(
        loop_traces("DETECT AGENT_LOOPS WHERE project_id = 'p' OR project_id = 'zzz'"),
        (1, vec![tp_hex.clone()])
    );
    assert_eq!(
        loop_traces(&format!(
            "DETECT AGENT_LOOPS WHERE project_id = 'p' AND trace_id = '{tq_hex}'"
        )),
        (0, vec![])
    );

    // Same predicates on ANALYZE KV_CACHE
    assert_eq!(kv_counts("ANALYZE KV_CACHE WHERE 1 = 0"), (0, 0));
    assert_eq!(kv_counts("ANALYZE KV_CACHE WHERE project_id = 'p'"), (1, 8));
    assert_eq!(
        kv_counts(&format!("ANALYZE KV_CACHE WHERE trace_id = '{tq_hex}'")),
        (1, 8)
    );
    assert_eq!(
        kv_counts("ANALYZE KV_CACHE WHERE project_id IN ('q')"),
        (1, 8)
    );
    assert_eq!(
        kv_counts("ANALYZE KV_CACHE WHERE project_id != 'p'"),
        (1, 8)
    );
    assert_eq!(
        kv_counts("ANALYZE KV_CACHE WHERE project_id = 'p' OR project_id = 'zzz'"),
        (1, 8)
    );
    assert_eq!(
        kv_counts(&format!(
            "ANALYZE KV_CACHE WHERE project_id = 'p' AND trace_id = '{tq_hex}'"
        )),
        (0, 0)
    );

    // Unsupported subquery predicates must fail explicitly rather than silently widening scope.
    assert!(
        db.query("DETECT AGENT_LOOPS WHERE EXISTS (SELECT 1 FROM spans)")
            .is_err()
    );
    assert!(
        db.query("ANALYZE KV_CACHE WHERE EXISTS (SELECT 1 FROM spans)")
            .is_err()
    );
}

#[test]
fn test_atql_project_id_pushdown_soundness_and_flush_pruning() {
    let dir = TempDirGuard::new("atql_proj_pushdown");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    let base_ns: u64 = 1_750_000_450_000_000_000;
    let t_dot = TraceId::new_random();
    let t_num = TraceId::new_random();
    let t_bool = TraceId::new_random();
    let t_traj = TraceId::new_random();

    // Trace `t_dot`: top-level project_id='p', nested tool_args.project_id='q', flat
    // attributes["gcp.project_id"]='q', and mixed-case attributes["Project_ID"]='q'.
    let dot_root_id = SpanId::new_random();
    let mut dot_spans = Vec::new();
    let mut dot_root = mk_span(t_dot, 0, base_ns, SpanKind::Agent);
    dot_root.span_id = dot_root_id;
    dot_root
        .attributes
        .insert("project_id".into(), JsonValue::String("p".into()));
    dot_root
        .attributes
        .insert("gcp.project_id".into(), JsonValue::String("q".into()));
    dot_root
        .attributes
        .insert("Project_ID".into(), JsonValue::String("q".into()));
    dot_spans.push(dot_root);
    for i in 0..6u32 {
        let mut tool = mk_span(
            t_dot,
            1 + i,
            base_ns + 1_000 + u64::from(i) * 1_000,
            SpanKind::Tool,
        );
        tool.parent_span_id = Some(dot_root_id);
        tool.tool_name = "bash".into();
        tool.tool_args = r#"{"cmd":"pytest -x","project_id":"q"}"#.into();
        tool.status = SpanStatus::Error;
        tool.attributes
            .insert("project_id".into(), JsonValue::String("p".into()));
        tool.attributes
            .insert("gcp.project_id".into(), JsonValue::String("q".into()));
        tool.attributes
            .insert("Project_ID".into(), JsonValue::String("q".into()));
        dot_spans.push(tool);
    }

    // Numeric and boolean project_id attribute spans (must not be dropped by string-only pushdown).
    let mut num_sp = mk_span(t_num, 0, base_ns + 10_000, SpanKind::Llm);
    num_sp
        .attributes
        .insert("project_id".into(), JsonValue::Int(42));
    let mut bool_sp = mk_span(t_bool, 0, base_ns + 20_000, SpanKind::Llm);
    bool_sp
        .attributes
        .insert("project_id".into(), JsonValue::Bool(true));

    // Cross-project trace for TRAJECTORY pushdown skip: root has project_id='traj_p', child has 'traj_other'.
    let mut tr0 = mk_span(t_traj, 0, base_ns + 30_000, SpanKind::Agent);
    tr0.attributes
        .insert("project_id".into(), JsonValue::String("traj_p".into()));
    let mut tr1 = mk_span(t_traj, 1, base_ns + 31_000, SpanKind::Tool);
    tr1.tool_name = "bash".into();
    tr1.attributes
        .insert("project_id".into(), JsonValue::String("traj_other".into()));

    db.ingest_spans(dot_spans).unwrap();
    db.ingest_spans(vec![num_sp, bool_sp, tr0, tr1]).unwrap();

    let kv_spans = |sql: &str| -> i64 {
        let res = db.query(sql).unwrap_or_else(|e| panic!("{sql} failed: {e}"));
        res.extra_json
            .as_ref()
            .unwrap()
            .get("spans_analyzed")
            .and_then(JsonValue::as_i64)
            .unwrap()
    };
    let loop_traces_scanned = |sql: &str| -> i64 {
        let res = db.query(sql).unwrap_or_else(|e| panic!("{sql} failed: {e}"));
        res.extra_json
            .as_ref()
            .unwrap()
            .get("traces_scanned")
            .and_then(JsonValue::as_i64)
            .unwrap()
    };

    let assert_soundness = |stage: &str| {
        assert_eq!(
            loop_traces_scanned("DETECT AGENT_LOOPS WHERE tool_args.project_id = 'q'"),
            1,
            "{stage}: dot-qualified tool_args.project_id must not push down as top-level project_id"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE attributes.gcp.project_id = 'q'"),
            7,
            "{stage}: dot-qualified attributes.gcp.project_id must not push down as top-level project_id"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE attributes.Project_ID = 'q'"),
            7,
            "{stage}: mixed-case attributes.Project_ID must not push down as lowercase project_id"
        );
        assert_eq!(
            loop_traces_scanned("DETECT AGENT_LOOPS WHERE attributes.Project_ID = 'q'"),
            1,
            "{stage}: mixed-case attributes.Project_ID must not drop matching loops"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE project_id = '42'"),
            1,
            "{stage}: numeric literal project_id = '42' must not drop integer project_id"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE project_id = 'true'"),
            1,
            "{stage}: boolean literal project_id = 'true' must not drop boolean project_id"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE project_id = 'traj_p' AND TRAJECTORY 'AGENT >> TOOL(bash)'"),
            1,
            "{stage}: TRAJECTORY predicate must skip project_id scan pushdown so sibling spans match"
        );
        for q in [
            "ANALYZE KV_CACHE WHERE project_id = 'p'",
            "ANALYZE KV_CACHE WHERE spans.project_id = 'p'",
            "ANALYZE KV_CACHE WHERE attributes.project_id = 'p'",
            "ANALYZE KV_CACHE WHERE spans.attributes.project_id = 'p'",
        ] {
            assert_eq!(kv_spans(q), 7, "{stage}: {q}");
        }
        assert_eq!(
            loop_traces_scanned("DETECT AGENT_LOOPS WHERE spans.project_id = 'p'"),
            1,
            "{stage}: table-qualified spans.project_id must work in DETECT AGENT_LOOPS"
        );
        assert_eq!(
            kv_spans("ANALYZE KV_CACHE WHERE spans.project_id = 'p' AND spans.tool_name = 'bash'"),
            6,
            "{stage}: table-qualified spans.<col> predicates must evaluate cleanly"
        );
    };

    assert_soundness("memtable");
    db.flush().unwrap();
    assert_soundness("flushed");

    // Ingest 6,000 unrelated filler spans in project_id='filler' and flush: exceeds the 2 MiB
    // query memory budget if all spans were retained before WHERE filtering, proving project_id
    // pushdown keeps the bounded scan within budget for bare, table-qualified, and attributes forms.
    let mut filler_attrs = BTreeMap::new();
    filler_attrs.insert("project_id".into(), JsonValue::String("filler".into()));
    for chunk in 0..6u64 {
        let mut batch = Vec::with_capacity(1000);
        for i in 0..1000u64 {
            let g = chunk * 1000 + i + 1;
            let mut sp = mk_span(
                TraceId(((g + 50_000) as u128).to_be_bytes()),
                0,
                base_ns + 100_000 + g * 1_000,
                SpanKind::Llm,
            );
            sp.span_id = SpanId(g.to_be_bytes());
            sp.attributes = filler_attrs.clone();
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
    }
    db.flush().unwrap();

    for q in [
        "ANALYZE KV_CACHE WHERE project_id = 'p'",
        "ANALYZE KV_CACHE WHERE spans.project_id = 'p'",
        "ANALYZE KV_CACHE WHERE attributes.project_id = 'p'",
        "ANALYZE KV_CACHE WHERE spans.attributes.project_id = 'p'",
    ] {
        assert_eq!(
            kv_spans(q),
            7,
            "post-filler project_id pushdown must stay within 2 MiB budget for `{q}`"
        );
    }
    assert_eq!(
        loop_traces_scanned("DETECT AGENT_LOOPS WHERE project_id = 'p'"),
        1,
        "DETECT AGENT_LOOPS WHERE project_id = 'p' must stay within 2 MiB budget"
    );
    assert_eq!(
        loop_traces_scanned("DETECT AGENT_LOOPS WHERE spans.project_id = 'p'"),
        1,
        "DETECT AGENT_LOOPS WHERE spans.project_id = 'p' must stay within 2 MiB budget"
    );
}

#[test]
fn test_trajectory_with_numeric_and_custom_attr_rls_policies() {
    let dir = TempDirGuard::new("traj_rls_numeric_custom");
    let db = TrajectDb::open_path(&dir.0).unwrap();

    let t_num = TraceId::new_random();
    let t_other = TraceId::new_random();
    let t_custom = TraceId::new_random();
    let t0: u64 = 1_750_000_500_000_000_000;

    // Split root AGENT and child LLM across separate flushed segments!
    let mut n0 = mk_span(t_num, 0, t0, SpanKind::Agent);
    n0.attributes
        .insert("project_id".into(), JsonValue::String("42".into()));
    let mut o0 = mk_span(t_other, 0, t0 + 100, SpanKind::Agent);
    o0.attributes
        .insert("project_id".into(), JsonValue::String("99".into()));
    let mut c0 = mk_span(t_custom, 0, t0 + 200, SpanKind::Agent);
    c0.attributes
        .insert("tenant_id".into(), JsonValue::String("acme".into()));
    db.ingest_spans(vec![n0, o0, c0]).unwrap();
    db.flush().unwrap();

    let mut n1 = mk_span(t_num, 1, t0 + 5_000, SpanKind::Llm);
    n1.model = "m-rls".into();
    n1.attributes
        .insert("project_id".into(), JsonValue::String("42".into()));
    let mut o1 = mk_span(t_other, 1, t0 + 5_100, SpanKind::Llm);
    o1.model = "m-rls".into();
    o1.attributes
        .insert("project_id".into(), JsonValue::String("99".into()));
    let mut c1 = mk_span(t_custom, 1, t0 + 5_200, SpanKind::Llm);
    c1.model = "m-rls".into();
    c1.attributes
        .insert("tenant_id".into(), JsonValue::String("acme".into()));
    db.ingest_spans(vec![n1, o1, c1]).unwrap();
    db.flush().unwrap();

    db.query("CREATE ROLE num_proj_reader").unwrap();
    db.query("GRANT SELECT ON spans TO num_proj_reader").unwrap();
    db.query("GRANT SELECT ON traces TO num_proj_reader")
        .unwrap();
    db.query("CREATE POLICY p_num ON spans FOR num_proj_reader USING (project_id = '42')")
        .unwrap();

    db.query("CREATE ROLE custom_tenant_reader").unwrap();
    db.query("GRANT SELECT ON spans TO custom_tenant_reader")
        .unwrap();
    db.query("GRANT SELECT ON traces TO custom_tenant_reader")
        .unwrap();
    db.query("CREATE POLICY p_cust ON spans FOR custom_tenant_reader USING (tenant_id = 'acme')")
        .unwrap();

    for (role, expected_tid) in [
        ("num_proj_reader", t_num.to_hex()),
        ("custom_tenant_reader", t_custom.to_hex()),
    ] {
        let r_spans = db
            .query_as_role(
                "SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'AGENT >> LLM' AND model = 'm-rls'",
                Some(role),
            )
            .unwrap();
        let got_spans: Vec<String> = r_spans
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got_spans, vec![expected_tid.clone()], "spans role={role}");

        let r_traces = db
            .query_as_role(
                "SELECT trace_id FROM traces WHERE TRAJECTORY 'AGENT >> LLM'",
                Some(role),
            )
            .unwrap();
        let got_traces: Vec<String> = r_traces
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got_traces, vec![expected_tid], "traces role={role}");
    }
}

#[test]
fn test_analyze_and_detect_payload_where_respects_memory_budget() {
    let dir = TempDirGuard::new("atql_hydrate_budget");
    let big_payload = format!("needle-marker {}", "x".repeat(48 * 1024));
    let t_hit = TraceId::new_random();
    let t_miss = TraceId::new_random();
    let t0: u64 = 1_750_000_600_000_000_000;

    {
        let db = TrajectDb::open_path(&dir.0).unwrap();
        let mut s_hit = mk_span(t_hit, 0, t0, SpanKind::Llm);
        s_hit.output_text = big_payload.clone();
        s_hit.input_messages = vec![ChatMessage::new("user", "hello world")];
        let mut s_miss = mk_span(t_miss, 0, t0 + 1_000, SpanKind::Llm);
        s_miss.output_text = "y".repeat(48 * 1024);
        s_miss.input_messages = vec![ChatMessage::new("user", "other prompt")];
        db.ingest_spans(vec![s_hit, s_miss]).unwrap();
        db.flush().unwrap();

        // Normal memory budget: payload-hydrating WHERE selects only the matching trace.
        let res = db
            .query("ANALYZE KV_CACHE WHERE output_text ILIKE '%needle-marker%'")
            .unwrap();
        assert_eq!(
            res.extra_json
                .as_ref()
                .and_then(|j| j.get("traces_analyzed"))
                .and_then(JsonValue::as_i64),
            Some(1)
        );
    }

    // Tight memory budget (< hydrated payload size): must fail with memory limit error rather
    // than hydrating unbounded payloads outside `qctx`.
    let mut tight_cfg = DbConfig::new(&dir.0);
    tight_cfg.max_query_memory_bytes = 8 * 1024;
    let tight_db = TrajectDb::open(tight_cfg).unwrap();
    let err = tight_db
        .query("ANALYZE KV_CACHE WHERE output_text ILIKE '%needle-marker%'")
        .unwrap_err();
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("memory") || msg.contains("budget") || msg.contains("limit"),
        "expected memory budget error, got: {err}"
    );
}

#[test]
fn test_replicated_apply_level_1_vs_level_2_gates() {
    let dir = TempDirGuard::new("apply_level_1_vs_2");

    // 1. Level-1 replicated CLEAR COLUMN and span apply keep level-1 semantics:
    //    cleared_at_epoch remains 0, cleared_before_ns is set, and spans carry no write epoch.
    let db_l1 = Arc::new(TrajectDb::open(DbConfig::new(dir.0.join("db_l1"))).unwrap());
    let mut l1_cfg = ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        dir.0.join("raft_l1"),
        db_l1.clone(),
    );
    l1_cfg.apply_level_max_override = Some(1);
    let g_l1 = ShardRaftGroup::open(l1_cfg).unwrap();
    assert!(g_l1.trigger_election().unwrap().is_none());

    let propose_l1 = |cmd: MultiRaftCmd| {
        let (idx, term, n) = g_l1
            .propose_cmd_local(cmd, None)
            .unwrap()
            .expect("leader must accept proposal");
        g_l1.wait_for_commit(idx, term, n, Duration::from_secs(10))
            .unwrap();
    };
    propose_l1(MultiRaftCmd::execute_ddl(
        0,
        "ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7".into(),
        None,
    ));
    propose_l1(MultiRaftCmd::execute_ddl(
        0,
        "ALTER TABLE spans CLEAR COLUMN cc".into(),
        None,
    ));
    let exts_l1 = db_l1.builtin_table_extensions("spans");
    assert_eq!(exts_l1.len(), 1);
    assert_eq!(
        exts_l1[0].cleared_at_epoch, 0,
        "level-1 replicated CLEAR COLUMN must keep cleared_at_epoch=0"
    );
    assert!(
        exts_l1[0].cleared_before_ns.unwrap_or(0) > 0,
        "level-1 replicated CLEAR COLUMN must still record cleared_before_ns"
    );
    let mut sp_l1 = mk_span(TraceId::new_random(), 0, now_unix_nanos(), SpanKind::Agent);
    sp_l1.attributes.insert("cc".into(), JsonValue::Int(55));
    let tid_l1 = sp_l1.trace_id;
    propose_l1(MultiRaftCmd::from_spans(0, &[sp_l1]));
    let stored_l1 = db_l1.get_trace_spans_hydrated(&tid_l1).unwrap();
    assert_eq!(
        stored_l1[0].write_epoch(),
        0,
        "level-1 replicated span apply must not stamp __trajectdb_write_epoch"
    );

    // 2. Level-1 vs Level-2 replicated DML with TRAJECTORY '{==0}' subquery:
    //    level 1 keeps legacy {==1} clamp; level 2 evaluates exact {==0}.
    let seed_traces = |db: &TrajectDb| -> (TraceId, TraceId) {
        let tz = TraceId::new_random(); // AGENT, LLM (0 TOOL spans)
        let to = TraceId::new_random(); // AGENT, TOOL(bash) (1 TOOL span)
        let t0: u64 = 1_750_000_700_000_000_000;
        let mut tool = mk_span(to, 1, t0 + 1_000, SpanKind::Tool);
        tool.tool_name = "bash".into();
        db.ingest_spans(vec![
            mk_span(tz, 0, t0, SpanKind::Agent),
            mk_span(tz, 1, t0 + 1_000, SpanKind::Llm),
            mk_span(to, 0, t0, SpanKind::Agent),
            tool,
        ])
        .unwrap();
        db.flush().unwrap();
        (tz, to)
    };

    let (tz1, to1) = seed_traces(&db_l1);
    propose_l1(MultiRaftCmd::execute_ddl(
        0,
        "DELETE FROM spans WHERE trace_id IN (SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{==0}')".into(),
        None,
    ));
    // At level 1, TOOL{==0} clamped to TOOL{==1}, so `to1` was deleted and `tz1` remained.
    assert_eq!(
        query_count(
            &db_l1,
            &format!("SELECT count() FROM spans WHERE trace_id = '{}'", tz1.to_hex())
        ),
        2,
        "level-1 replicated DML keeps legacy clamp on TOOL{{==0}}"
    );
    assert_eq!(
        query_count(
            &db_l1,
            &format!("SELECT count() FROM spans WHERE trace_id = '{}'", to1.to_hex())
        ),
        0,
        "level-1 replicated DML deletes 1-tool trace under legacy clamp"
    );

    let db_l2 = Arc::new(TrajectDb::open(DbConfig::new(dir.0.join("db_l2"))).unwrap());
    let l2_raft_dir = dir.0.join("raft_l2");
    let l2_shard_dir = l2_raft_dir.join("multi_raft").join("shard_0");
    std::fs::create_dir_all(&l2_shard_dir).unwrap();
    std::fs::write(
        l2_shard_dir.join(APPLY_LEVEL_STATE_FILE),
        encode_apply_level_state(2),
    )
    .unwrap();
    let g_l2 = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        1,
        "127.0.0.1:0",
        HashMap::new(),
        &l2_raft_dir,
        db_l2.clone(),
    ))
    .unwrap();
    assert!(g_l2.trigger_election().unwrap().is_none());
    let (tz2, to2) = seed_traces(&db_l2);
    let (idx, term, n) = g_l2
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "DELETE FROM spans WHERE trace_id IN (SELECT DISTINCT trace_id FROM spans WHERE TRAJECTORY 'TOOL{==0}')".into(),
                None,
            ),
            None,
        )
        .unwrap()
        .expect("level-2 leader must accept proposal");
    g_l2.wait_for_commit(idx, term, n, Duration::from_secs(10))
        .unwrap();
    // At level 2, TOOL{==0} matches exact 0-tool trace `tz2`, deleting `tz2` and keeping `to2`.
    assert_eq!(
        query_count(
            &db_l2,
            &format!("SELECT count() FROM spans WHERE trace_id = '{}'", tz2.to_hex())
        ),
        0,
        "level-2 replicated DML deletes 0-tool trace under exact TOOL{{==0}}"
    );
    assert_eq!(
        query_count(
            &db_l2,
            &format!("SELECT count() FROM spans WHERE trace_id = '{}'", to2.to_hex())
        ),
        2,
        "level-2 replicated DML preserves 1-tool trace under exact TOOL{{==0}}"
    );

    drop(g_l1);
    drop(g_l2);
}

#[test]
fn test_replicated_level1_vs_level2_join_extension_and_write_epoch_attr() {
    let dir = TempDirGuard::new("apply_level_join_and_ch_http_epoch");

    let run_scenario = |level: u32| -> (i64, u64, i64) {
        let sub = dir.0.join(format!("l{level}"));
        let db = Arc::new(TrajectDb::open(DbConfig::new(sub.join("db"))).unwrap());
        let rdir = sub.join("raft");
        if level >= 2 {
            let shard_dir = rdir.join("multi_raft").join("shard_0");
            std::fs::create_dir_all(&shard_dir).unwrap();
            std::fs::write(
                shard_dir.join(APPLY_LEVEL_STATE_FILE),
                encode_apply_level_state(level),
            )
            .unwrap();
        }
        let mut cfg = ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            &rdir,
            db.clone(),
        );
        if level == 1 {
            cfg.apply_level_max_override = Some(1);
        }
        let group = ShardRaftGroup::open(cfg).unwrap();
        assert!(group.trigger_election().unwrap().is_none());

        let propose = |cmd: MultiRaftCmd| {
            let (idx, term, n) = group
                .propose_cmd_local(cmd, None)
                .unwrap()
                .expect("leader must accept proposal");
            group
                .wait_for_commit(idx, term, n, Duration::from_secs(10))
                .unwrap();
        };

        let admin_p = ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "local_open".into(),
        };

        // 1. Setup parent + child spans where child carries extension column `cc = 101`,
        //    then CLEAR COLUMN cc, then run a replicated spans self-join DELETE ... WHERE v IN (SELECT ...)
        //    that exercises `compact_span_row_for_join_cols` on the left alias (`a.parent_span_id`).
        propose(MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE join_out (v Int64)".into(),
            None,
        ));
        propose(MultiRaftCmd::execute_ddl(
            0,
            "INSERT INTO join_out VALUES (101), (7)".into(),
            None,
        ));
        propose(MultiRaftCmd::execute_ddl(
            0,
            "ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7".into(),
            None,
        ));

        let tid = TraceId::new_random();
        let parent_sid = SpanId::new_random();
        let child_sid = SpanId::new_random();
        let t0 = now_unix_nanos().saturating_sub(10_000_000_000);
        let mut parent = mk_span(tid, 0, t0, SpanKind::Agent);
        parent.span_id = parent_sid;
        parent.end_ns = t0 + 1_000;
        let mut child = mk_span(tid, 1, t0 + 2_000, SpanKind::Llm);
        child.span_id = child_sid;
        child.parent_span_id = Some(parent_sid);
        child.end_ns = t0 + 3_000;
        child.attributes.insert("cc".into(), JsonValue::Int(101));
        propose(MultiRaftCmd::from_spans(0, &[parent, child]));
        db.flush().unwrap();

        propose(MultiRaftCmd::execute_ddl(
            0,
            "ALTER TABLE spans CLEAR COLUMN cc".into(),
            None,
        ));

        propose(MultiRaftCmd::execute_ddl(
            0,
            "DELETE FROM join_out WHERE v IN (SELECT a.cc FROM spans a INNER JOIN spans b ON a.parent_span_id = b.span_id WHERE a.kind = 'LLM')".into(),
            None,
        ));
        assert_eq!(
            query_count(&db, "SELECT count() FROM join_out"),
            1,
            "replicated spans self-join DELETE must delete exactly one of the two rows"
        );
        let remaining_join_val = query_count(&db, "SELECT v FROM join_out LIMIT 1");

        // 2. ClickHouse HTTP JSONEachRow inserts carrying `__trajectdb_write_epoch = 999`
        //    for both `spans` and a custom table inside Multi-Raft apply.
        propose(MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE ep_custom (id String, __trajectdb_write_epoch Int64 DEFAULT 0)".into(),
            None,
        ));
        let ch_tid = TraceId::new_random();
        let ch_span_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"ch-epoch-span","start_ns":{},"end_ns":{},"attributes":{{"__trajectdb_write_epoch":999,"k":"v"}}}}"#,
            ch_tid.to_hex(),
            SpanId::new_random().to_hex(),
            t0 + 5_000,
            t0 + 6_000
        );
        propose(MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow".into(),
            body_b64: base64_encode(ch_span_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p.clone()),
        });

        let ch_custom_body = r#"{"id":"r1","__trajectdb_write_epoch":999}"#;
        propose(MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20ep_custom%20FORMAT%20JSONEachRow".into(),
            body_b64: base64_encode(ch_custom_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p),
        });

        let stored_ch = db.get_trace_spans_hydrated(&ch_tid).unwrap();
        assert_eq!(stored_ch.len(), 1);
        let span_epoch_attr = stored_ch[0].write_epoch();
        let custom_epoch_col =
            query_count(&db, "SELECT __trajectdb_write_epoch FROM ep_custom WHERE id = 'r1'");

        drop(group);
        (remaining_join_val, span_epoch_attr, custom_epoch_col)
    };

    let (l1_remaining, l1_span_epoch, l1_custom_epoch) = run_scenario(1);
    assert_eq!(
        l1_remaining, 7,
        "level-1 compact span-join must preserve raw attribute value 101 (deleting 101, leaving 7)"
    );
    assert_eq!(
        l1_span_epoch, 999,
        "level-1 ClickHouse HTTP span insert must not strip or overwrite __trajectdb_write_epoch"
    );
    assert_eq!(
        l1_custom_epoch, 999,
        "level-1 ClickHouse HTTP custom-table insert must not strip __trajectdb_write_epoch"
    );

    let (l2_remaining, l2_span_epoch, l2_custom_epoch) = run_scenario(2);
    assert_eq!(
        l2_remaining, 101,
        "level-2 compact span-join must mask cleared extension column to DEFAULT 7 (deleting 7, leaving 101)"
    );
    assert_eq!(
        l2_span_epoch, 1,
        "level-2 ClickHouse HTTP span insert must strip client value and stamp server write epoch"
    );
    assert_eq!(
        l2_custom_epoch, 999,
        "custom-table column named __trajectdb_write_epoch must remain writable and unstripped at level 2"
    );
    assert!(
        !trajectdb::model::ids::is_internal_raw_id_attr(ATTR_WRITE_EPOCH),
        "is_internal_raw_id_attr must not classify __trajectdb_write_epoch so custom tables and native TCP inserts stay compatible"
    );
}

#[test]
fn test_level1_parallel_workers_and_internal_json_preserve_write_epoch_attr() {
    // Part A: `to_internal_json` / `from_internal_json` round-trip outside any apply scope
    // must preserve any stored `__trajectdb_write_epoch` value verbatim (non-numeric, 0,
    // negative, and positive), while public `to_json` / `from_json` hide and strip it.
    let rt_tid = TraceId::new_random();
    let rt_t0 = now_unix_nanos().saturating_sub(5_000_000_000);
    for expected in [
        JsonValue::String("x".into()),
        JsonValue::Int(0),
        JsonValue::Int(-5),
        JsonValue::Int(42),
    ] {
        let mut sp = mk_span(rt_tid, 0, rt_t0, SpanKind::Agent);
        sp.attributes
            .insert(ATTR_WRITE_EPOCH.into(), expected.clone());

        let public_json = sp.to_json();
        assert!(
            public_json
                .get("attributes")
                .and_then(|a| a.get(ATTR_WRITE_EPOCH))
                .is_none(),
            "public to_json must hide __trajectdb_write_epoch for {expected:?}"
        );

        let internal_json = sp.to_internal_json();
        assert_eq!(
            internal_json
                .get("attributes")
                .and_then(|a| a.get(ATTR_WRITE_EPOCH)),
            Some(&expected),
            "to_internal_json must preserve __trajectdb_write_epoch verbatim for {expected:?}"
        );

        let rt = Span::from_internal_json(&internal_json).unwrap();
        assert_eq!(
            rt.attributes.get(ATTR_WRITE_EPOCH),
            Some(&expected),
            "from_internal_json must preserve __trajectdb_write_epoch verbatim for {expected:?}"
        );

        let public_parsed = Span::from_json(&internal_json).unwrap();
        assert!(
            !public_parsed.attributes.contains_key(ATTR_WRITE_EPOCH),
            "public from_json must strip __trajectdb_write_epoch for {expected:?}"
        );
    }

    // Part B: 260 spans (>=128 spans for ingest prep, >=256 spans for nested .tidx FST workers,
    // AND >=128 KiB NDJSON for routes.rs parallel parser) with PII redaction enabled and
    // background flush outside any apply scope, plus a 160-row custom table carrying a user
    // column named `__trajectdb_write_epoch`.
    let dir = TempDirGuard::new("apply_level_parallel_workers_write_epoch");
    let run_parallel = |level: u32| -> (Option<JsonValue>, Vec<Option<JsonValue>>, i64, i64, i64) {
        let sub = dir.0.join(format!("l{level}"));
        let mut db_cfg = DbConfig::new(sub.join("db"));
        db_cfg.enable_pii_redaction = true;
        let db = Arc::new(TrajectDb::open(db_cfg).unwrap());
        let rdir = sub.join("raft");
        if level >= 2 {
            let shard_dir = rdir.join("multi_raft").join("shard_0");
            std::fs::create_dir_all(&shard_dir).unwrap();
            std::fs::write(
                shard_dir.join(APPLY_LEVEL_STATE_FILE),
                encode_apply_level_state(level),
            )
            .unwrap();
        }
        let mut cfg = ShardRaftConfig::new(0, 1, "127.0.0.1:0", HashMap::new(), &rdir, db.clone());
        if level == 1 {
            cfg.apply_level_max_override = Some(1);
        }
        let group = ShardRaftGroup::open(cfg).unwrap();
        assert!(group.trigger_election().unwrap().is_none());

        let propose = |cmd: MultiRaftCmd| {
            let (idx, term, n) = group
                .propose_cmd_local(cmd, None)
                .unwrap()
                .expect("leader must accept proposal");
            group
                .wait_for_commit(idx, term, n, Duration::from_secs(10))
                .unwrap();
        };

        let admin_p = ReplicatedPrincipal {
            actor: "admin".into(),
            resolved_role: None,
            is_admin: true,
            is_superuser: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: true,
            auth_method: "local_open".into(),
        };

        let t0 = now_unix_nanos().saturating_sub(10_000_000_000);
        let pad = "p".repeat(900);

        // 1-span single-thread baseline batch
        let single_tid = TraceId::new_random();
        let single_body = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"single-span","start_ns":{},"end_ns":{},"attributes":{{"__trajectdb_write_epoch":"alice@example.com","pad":"{}"}}}}"#,
            single_tid.to_hex(),
            SpanId::new_random().to_hex(),
            t0,
            t0 + 1_000,
            pad
        );
        propose(MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow".into(),
            body_b64: base64_encode(single_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p.clone()),
        });

        // 260-span parallel batch (>=128 spans, >=256 spans for nested .tidx workers, >128 KiB NDJSON)
        let batch_tid = TraceId::new_random();
        let mut span_lines = String::with_capacity(260 * 1100);
        for i in 0..260u64 {
            span_lines.push_str(&format!(
                r#"{{"trace_id":"{}","span_id":"{}","name":"par-span-{}","start_ns":{},"end_ns":{},"attributes":{{"__trajectdb_write_epoch":"alice@example.com","pad":"{}"}}}}"#,
                batch_tid.to_hex(),
                SpanId::new_random().to_hex(),
                i,
                t0 + (i + 1) * 1_000,
                t0 + (i + 1) * 1_000 + 500,
                pad
            ));
            span_lines.push('\n');
        }
        assert!(
            span_lines.len() >= 128 * 1024,
            "span NDJSON payload must trigger routes.rs parallel parser"
        );
        propose(MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow".into(),
            body_b64: base64_encode(span_lines.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p.clone()),
        });

        // Flush outside any apply scope so `.tidx` is built off the apply thread by nested workers.
        db.flush().unwrap();

        // Verify post-flush FST/SEARCH_TEXT visibility inside replicated DML at the shard's level.
        propose(MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE flushed_hits (id String)".into(),
            None,
        ));
        propose(MultiRaftCmd::execute_ddl(
            0,
            "INSERT INTO flushed_hits VALUES ('par-span-0'), ('par-span-259')".into(),
            None,
        ));
        propose(MultiRaftCmd::execute_ddl(
            0,
            "DELETE FROM flushed_hits WHERE id IN (SELECT name FROM spans WHERE SEARCH_TEXT('REDACTED_EMAIL'))".into(),
            None,
        ));
        let remaining_flushed_hits = query_count(&db, "SELECT count() FROM flushed_hits");

        // 160-row custom-table parallel batch (>128 KiB NDJSON) with user column `__trajectdb_write_epoch`
        propose(MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE ep_custom_par (id String, pad String, __trajectdb_write_epoch Int64 DEFAULT 0)".into(),
            None,
        ));
        let mut custom_lines = String::with_capacity(160 * 1000);
        for i in 0..160u64 {
            custom_lines.push_str(&format!(
                r#"{{"id":"r{}","pad":"{}","__trajectdb_write_epoch":999}}"#,
                i, pad
            ));
            custom_lines.push('\n');
        }
        assert!(
            custom_lines.len() >= 128 * 1024,
            "custom-table NDJSON payload must trigger routes.rs parallel parser"
        );
        propose(MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20ep_custom_par%20FORMAT%20JSONEachRow".into(),
            body_b64: base64_encode(custom_lines.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: Some(admin_p),
        });

        let single_spans = db.get_trace_spans_hydrated(&single_tid).unwrap();
        assert_eq!(single_spans.len(), 1);
        let single_attr = single_spans[0].attributes.get(ATTR_WRITE_EPOCH).cloned();

        let batch_spans = db.get_trace_spans_hydrated(&batch_tid).unwrap();
        assert_eq!(batch_spans.len(), 260);
        let batch_attrs: Vec<Option<JsonValue>> = batch_spans
            .iter()
            .map(|sp| sp.attributes.get(ATTR_WRITE_EPOCH).cloned())
            .collect();

        let custom_999 = query_count(
            &db,
            "SELECT count() FROM ep_custom_par WHERE __trajectdb_write_epoch = 999",
        );
        let custom_0 = query_count(
            &db,
            "SELECT count() FROM ep_custom_par WHERE __trajectdb_write_epoch = 0",
        );

        drop(group);
        (
            single_attr,
            batch_attrs,
            remaining_flushed_hits,
            custom_999,
            custom_0,
        )
    };

    let (l1_single, l1_batch, l1_flushed_rem, l1_c999, l1_c0) = run_parallel(1);
    let expected_redacted = Some(JsonValue::String("[REDACTED_EMAIL]".into()));
    assert_eq!(
        l1_single, expected_redacted,
        "level-1 single-span ingest with PII redaction must keep and redact __trajectdb_write_epoch"
    );
    assert!(
        l1_batch.iter().all(|v| v == &expected_redacted),
        "level-1 260-span parallel ingest must keep and redact __trajectdb_write_epoch identically to 1-span ingest"
    );
    assert_eq!(
        l1_flushed_rem, 0,
        "level-1 post-flush .tidx FST built off the apply thread must index __trajectdb_write_epoch so SEARCH_TEXT matches flushed spans"
    );
    assert_eq!(
        l1_c999, 160,
        "level-1 parallel custom-table JSONEachRow must keep __trajectdb_write_epoch = 999 on all 160 rows"
    );
    assert_eq!(l1_c0, 0);

    let (l2_single, l2_batch, l2_flushed_rem, l2_c999, l2_c0) = run_parallel(2);
    assert_eq!(
        l2_single, None,
        "level-2 single-span ingest must strip client-supplied __trajectdb_write_epoch"
    );
    assert!(
        l2_batch.iter().all(|v| v.is_none()),
        "level-2 260-span parallel ingest must strip client-supplied __trajectdb_write_epoch on all 260 spans"
    );
    assert_eq!(
        l2_flushed_rem, 2,
        "level-2 post-flush SEARCH_TEXT must not match stripped client __trajectdb_write_epoch"
    );
    assert_eq!(
        l2_c999, 160,
        "level-2 parallel custom-table JSONEachRow must preserve user column __trajectdb_write_epoch = 999 on all 160 rows"
    );
    assert_eq!(l2_c0, 0);
}

#[test]
fn test_spans_clear_column_restart_secondary_index_and_branch_writes() {
    let dir = TempDirGuard::new("clear_col_restart_bm25_and_branch");
    let db_path = dir.0.join("db");

    // 1. Open single-node DB, ADD COLUMN cc DEFAULT 7, CLEAR COLUMN cc (epoch = 1),
    //    ingest a span `'alpha'` whose visible fields contain no '1' token at all,
    //    and write a span `'branch_span'` with cc = 42 to non-main branch `'dev_b'`.
    let tid = TraceId::from_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let alpha_sid = SpanId::from_hex("bbbbbbbbbbbbbbbb").unwrap();
    let branch_sid = SpanId::from_hex("cccccccccccccccc").unwrap();
    let t0 = now_unix_nanos().saturating_sub(5_000_000_000);
    {
        let db = TrajectDb::open(DbConfig::new(&db_path)).unwrap();
        db.query("ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7")
            .unwrap();
        db.query("ALTER TABLE spans CLEAR COLUMN cc").unwrap();

        let mut alpha = Span {
            trace_id: tid,
            span_id: alpha_sid,
            name: "alpha".into(),
            kind: SpanKind::Agent,
            start_ns: t0,
            end_ns: t0 + 2_000,
            step_index: 0,
            output_text: "hello world".into(),
            ..Default::default()
        };
        alpha
            .attributes
            .insert("tag".into(), JsonValue::String("beta".into()));
        db.ingest_spans(vec![alpha]).unwrap();
        db.flush().unwrap();

        // Live ingest must not index stamped `__trajectdb_write_epoch = 1`.
        assert_eq!(
            db.search_fulltext("1", 10).unwrap().len(),
            0,
            "live search_fulltext('1') must not match stamped __trajectdb_write_epoch"
        );
        assert_eq!(
            query_count(
                &db,
                "SELECT count() FROM spans WHERE name = 'alpha' AND MATCHES '1'"
            ),
            0,
            "live MATCHES '1' must not match stamped __trajectdb_write_epoch"
        );

        // Non-main branch write after CLEAR COLUMN must stamp current epoch and stay visible.
        db.create_branch("dev_b", Some("main"), "default", "clear epoch branch test")
            .unwrap();
        let mut br_sp = Span {
            trace_id: tid,
            span_id: branch_sid,
            name: "branch_span".into(),
            kind: SpanKind::Agent,
            start_ns: t0 + 4_000,
            end_ns: t0 + 6_000,
            ..Default::default()
        };
        br_sp.attributes.insert("cc".into(), JsonValue::Int(42));
        db.write_spans_to_branch("dev_b", "default", vec![br_sp])
            .unwrap();

        assert_eq!(
            query_count(
                &db,
                "SELECT cc FROM spans BRANCH 'dev_b' WHERE name = 'branch_span'"
            ),
            42,
            "non-main branch span written after CLEAR COLUMN must keep cc = 42 before restart"
        );
    }

    // 2. Reopen/restart DB: secondary index rebuild (`index_span_with_handle`) must STILL skip
    //    stamped `__trajectdb_write_epoch = 1`, and branch catalog reload must preserve the
    //    stamped epoch on `'branch_span'`.
    {
        let db = TrajectDb::open(DbConfig::new(&db_path)).unwrap();
        assert_eq!(
            db.search_fulltext("1", 10).unwrap().len(),
            0,
            "post-restart search_fulltext('1') must not match stamped __trajectdb_write_epoch"
        );
        assert_eq!(
            query_count(
                &db,
                "SELECT count() FROM spans WHERE name = 'alpha' AND MATCHES '1'"
            ),
            0,
            "post-restart MATCHES '1' must not match stamped __trajectdb_write_epoch"
        );
        assert_eq!(
            query_count(
                &db,
                "SELECT cc FROM spans BRANCH 'dev_b' WHERE name = 'branch_span'"
            ),
            42,
            "non-main branch span written after CLEAR COLUMN must keep cc = 42 after restart"
        );
    }
}

#[test]
fn http_shard_rebalance_export_import_handles_level1_target_and_skewed_clear_epochs() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let base_guard = TempDirGuard::new("http_rebalance_clear_epochs");
    let base = &base_guard.0;
    let src_dir = base.join("src");
    let l1_dir = base.join("l1_dst");
    let high_dir = base.join("high_dst");

    let tid = TraceId::from_hex("00000000000000000000000000009911").unwrap();
    let sid_masked = SpanId::from_hex("0000000000009911").unwrap();
    let sid_visible = SpanId::from_hex("0000000000009912").unwrap();
    let t0 = 1_760_000_000_000_000_000u64;

    let db_src = TrajectDb::open(DbConfig::new(&src_dir)).unwrap();
    db_src
        .query("ALTER TABLE spans ADD COLUMN c Int64 DEFAULT -1")
        .unwrap();
    db_src
        .query("ALTER TABLE spans ADD COLUMN d Int64 DEFAULT -2")
        .unwrap();
    // Epoch 1: clear d, then insert span 1 (c=10, d=20) stamped epoch 1.
    db_src.query("ALTER TABLE spans CLEAR COLUMN d").unwrap();
    let mut sp_masked = Span {
        trace_id: tid,
        span_id: sid_masked,
        name: "http_rb_masked".into(),
        kind: SpanKind::Agent,
        start_ns: t0,
        end_ns: t0 + 1_000,
        output_text: "beacon".into(),
        ..Default::default()
    };
    sp_masked.attributes.insert("c".into(), JsonValue::Int(10));
    sp_masked.attributes.insert("d".into(), JsonValue::Int(20));
    db_src.ingest_spans(vec![sp_masked]).unwrap();
    // Epoch 2: clear c (masks sp_masked.c), then insert span 2 (c=77, d=88) stamped epoch 2.
    db_src.query("ALTER TABLE spans CLEAR COLUMN c").unwrap();
    let mut sp_visible = Span {
        trace_id: tid,
        span_id: sid_visible,
        name: "http_rb_visible".into(),
        kind: SpanKind::Agent,
        start_ns: t0 + 2_000,
        end_ns: t0 + 3_000,
        output_text: "beacon one two three four".into(),
        ..Default::default()
    };
    sp_visible.attributes.insert("c".into(), JsonValue::Int(77));
    sp_visible.attributes.insert("d".into(), JsonValue::Int(88));
    db_src.ingest_spans(vec![sp_visible]).unwrap();
    assert_eq!(db_src.search_fulltext("beacon", 10).unwrap().len(), 2);

    // Export via real HTTP route `/api/v1/internal/shard/export`.
    let export_req = HttpRequest {
        method: "GET".into(),
        path: "/api/v1/internal/shard/export".into(),
        query: "offset=0&limit=100&export_id=http-rb-1".into(),
        headers: std::collections::HashMap::new(),
        body: Vec::new(),
    };
    let export_resp = handle_request(&db_src, &export_req);
    assert_eq!(export_resp.status, 200);
    let export_json =
        trajectdb::codec::json::parse(&String::from_utf8(export_resp.body).unwrap()).unwrap();
    let exported_spans = export_json
        .get("spans")
        .and_then(|v| v.as_array())
        .expect("export spans array")
        .to_vec();
    assert_eq!(exported_spans.len(), 2);
    let import_payload = JsonValue::Array(exported_spans)
        .to_canonical_string()
        .into_bytes();

    // Target 1: fresh split shard at apply level 1 (epoch 0).
    let l1_bm25 = {
        let db_l1 = TrajectDb::open(DbConfig::new(&l1_dir)).unwrap();
        db_l1
            .query("ALTER TABLE spans ADD COLUMN c Int64 DEFAULT -1")
            .unwrap();
        db_l1
            .query("ALTER TABLE spans ADD COLUMN d Int64 DEFAULT -2")
            .unwrap();
        let import_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: import_payload.clone(),
        };
        let import_resp = {
            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
            handle_request(&db_l1, &import_req)
        };
        assert_eq!(import_resp.status, 201);
        assert_eq!(db_l1.search_fulltext("1", 10).unwrap().len(), 0);
        assert_eq!(db_l1.search_fulltext("2", 10).unwrap().len(), 0);
        assert_eq!(
            db_l1.search_fulltext("10", 10).unwrap().len(),
            0,
            "cleared attribute value c=10 must be stripped during rebalance export"
        );
        assert_eq!(
            db_l1
                .query("SELECT name, c, d FROM spans ORDER BY name")
                .unwrap()
                .rows,
            vec![
                vec![
                    JsonValue::String("http_rb_masked".into()),
                    JsonValue::Int(-1),
                    JsonValue::Int(20),
                ],
                vec![
                    JsonValue::String("http_rb_visible".into()),
                    JsonValue::Int(77),
                    JsonValue::Int(88),
                ],
            ]
        );
        let hits = db_l1.search_fulltext("beacon", 10).unwrap();
        assert_eq!(hits.len(), 2);
        hits
    };
    // Reopen level-1 target: post-restart fulltext/BM25 matches live 100% and has 0 stamp hits!
    {
        let db_l1_reopen = TrajectDb::open(DbConfig::new(&l1_dir)).unwrap();
        assert_eq!(db_l1_reopen.search_fulltext("1", 10).unwrap().len(), 0);
        assert_eq!(db_l1_reopen.search_fulltext("2", 10).unwrap().len(), 0);
        assert_eq!(db_l1_reopen.search_fulltext("10", 10).unwrap().len(), 0);
        let reopen_bm25 = db_l1_reopen.search_fulltext("beacon", 10).unwrap();
        assert_eq!(l1_bm25.len(), reopen_bm25.len());
        for (lh, rh) in l1_bm25.iter().zip(reopen_bm25.iter()) {
            assert_eq!(lh.doc_ref.span_id, rh.doc_ref.span_id);
            assert!((lh.score - rh.score).abs() < 1e-12);
        }
    }

    // Target 2: level-2 shard with a HIGHER clear epoch (c.cleared_at_epoch = 3).
    {
        let db_high = TrajectDb::open(DbConfig::new(&high_dir)).unwrap();
        db_high
            .query("ALTER TABLE spans ADD COLUMN c Int64 DEFAULT -1")
            .unwrap();
        db_high
            .query("ALTER TABLE spans ADD COLUMN d Int64 DEFAULT -2")
            .unwrap();
        db_high.query("ALTER TABLE spans CLEAR COLUMN d").unwrap();
        db_high.query("ALTER TABLE spans CLEAR COLUMN c").unwrap();
        db_high.query("ALTER TABLE spans CLEAR COLUMN c").unwrap();
        assert_eq!(db_high.span_clear_epoch(), 3);

        let import_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: import_payload.clone(),
        };
        let import_resp = handle_request(&db_high, &import_req);
        assert_eq!(import_resp.status, 201);
        assert_eq!(
            db_high
                .query("SELECT name, c, d FROM spans ORDER BY name")
                .unwrap()
                .rows,
            vec![
                vec![
                    JsonValue::String("http_rb_masked".into()),
                    JsonValue::Int(-1),
                    JsonValue::Int(20),
                ],
                vec![
                    JsonValue::String("http_rb_visible".into()),
                    JsonValue::Int(77),
                    JsonValue::Int(88),
                ],
            ]
        );
        assert_eq!(db_high.search_fulltext("3", 10).unwrap().len(), 0);
        // Future CLEAR on target masks imported visible span too.
        db_high.query("ALTER TABLE spans CLEAR COLUMN c").unwrap();
        assert_eq!(
            query_count(&db_high, "SELECT c FROM spans WHERE name = 'http_rb_visible'"),
            -1
        );

        // Mixed-level HTTP rebalance guard:
        // (1) Export from db_src advertises `spans_clear_modes` (`c: l2_epoch, d: l2_epoch`).
        let src_modes = trajectdb::engine::parse_spans_clear_modes_json(&export_json)
            .expect("new-binary export must advertise spans_clear_modes object");
        assert_eq!(
            src_modes.get("c"),
            Some(&trajectdb::engine::SpansClearMode::Level2Epoch)
        );
        // Target cleared at level 1 (`c: l1_ts`) refuses L2 source import with 409 Conflict directly
        // and at level 2, while level-1 replicated apply skips the check so legacy leaders stay in sync.
        let mixed_l1_dir = base.join("mixed_l1_target");
        let db_mixed_l1 = TrajectDb::open(DbConfig::new(&mixed_l1_dir)).unwrap();
        db_mixed_l1
            .query("ALTER TABLE spans ADD COLUMN c Int64 DEFAULT -1")
            .unwrap();
        {
            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
            db_mixed_l1
                .query("ALTER TABLE spans CLEAR COLUMN c")
                .unwrap();
        }
        let l2_to_l1_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: format!(
                "spans_clear_modes={}",
                trajectdb::engine::format_spans_clear_modes_param(&src_modes)
            ),
            headers: std::collections::HashMap::new(),
            body: import_payload.clone(),
        };
        assert_eq!(
            handle_request(&db_mixed_l1, &l2_to_l1_req).status,
            409,
            "L2->L1 mismatched CLEAR COLUMN modes must be refused with 409 Conflict directly"
        );
        {
            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            assert_eq!(
                handle_request(&db_mixed_l1, &l2_to_l1_req).status,
                409,
                "L2->L1 mismatched CLEAR COLUMN modes must be refused with 409 Conflict at level 2"
            );
        }
        {
            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
            assert_eq!(
                handle_request(&db_mixed_l1, &l2_to_l1_req).status,
                201,
                "level-1 replicated apply must skip spans_clear_modes 409 to avoid diverging from legacy leaders"
            );
        }
        // (2) L1 source (`c: l1_ts`) -> L2 target (`db_high`, `c: l2_epoch`) refused with 409 Conflict.
        let l1_modes = db_mixed_l1.spans_clear_modes().unwrap();
        let l1_to_l2_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: format!(
                "spans_clear_modes={}",
                trajectdb::engine::format_spans_clear_modes_param(&l1_modes)
            ),
            headers: std::collections::HashMap::new(),
            body: import_payload.clone(),
        };
        assert_eq!(
            handle_request(&db_high, &l1_to_l2_req).status,
            409,
            "L1->L2 mismatched CLEAR COLUMN modes must be refused with 409 Conflict directly"
        );
        {
            let _lvl = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            assert_eq!(
                handle_request(&db_high, &l1_to_l2_req).status,
                409,
                "L1->L2 mismatched CLEAR COLUMN modes must be refused with 409 Conflict at level 2"
            );
        }
        // (3) Legacy source omitting `spans_clear_modes` (`__legacy_unknown__`) -> L2 target refused 409.
        let legacy_to_l2_req = HttpRequest {
            method: "POST".into(),
            path: "/api/v1/internal/shard/import".into(),
            query: format!(
                "spans_clear_modes={}",
                trajectdb::engine::SPANS_CLEAR_MODES_LEGACY_UNKNOWN
            ),
            headers: std::collections::HashMap::new(),
            body: import_payload,
        };
        assert_eq!(
            handle_request(&db_high, &legacy_to_l2_req).status,
            409,
            "legacy source omitting spans_clear_modes into L2 target must fail closed with 409"
        );
    }

    drop(db_src);
}


#[test]
fn replicated_delete_by_trace_project() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::Barrier;
    use trajectdb::cluster::apply_level::{
        encode_apply_level_state, ApplyLevelScope, APPLY_LEVEL_STATE_FILE,
        LEVEL_ENTITY_PROMOTED_COLUMNS,
    };
    use trajectdb::cluster::multi_raft::{MultiRaftCmd, ShardRaftConfig, ShardRaftGroup};

    let t0 = now_unix_nanos().saturating_sub(10_000_000_000);

    for (level, expected_remaining) in [(1u32, 3i64), (2u32, 3i64), (LEVEL_ENTITY_PROMOTED_COLUMNS, 2i64)] {
        let dir = TempDirGuard::new(&format!("repl_del_trace_proj_l{level}"));
        let db_dir = dir.0.join("db");
        let rdir = dir.0.join("raft");
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).unwrap());
        let shard_dir = rdir.join("multi_raft").join("shard_0");
        std::fs::create_dir_all(&shard_dir).unwrap();
        std::fs::write(
            shard_dir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(level),
        )
        .unwrap();

        let mut cfg = ShardRaftConfig::new(
            0,
            1,
            "127.0.0.1:0",
            HashMap::new(),
            &rdir,
            db.clone(),
        );
        cfg.apply_level_max_override = Some(level);
        cfg.preserve_downgrade = false;
        let group = ShardRaftGroup::open(cfg).unwrap();
        assert!(group.trigger_election().unwrap().is_none());

        let propose = |cmd: MultiRaftCmd| {
            let (idx, term, n) = group
                .propose_cmd_local(cmd, None)
                .unwrap()
                .expect("leader must accept proposal");
            group
                .wait_for_commit(idx, term, n, Duration::from_secs(10))
                .unwrap();
        };

        let seed_pair = |proj: Option<&str>, offset: u64| -> (TraceId, Vec<Span>) {
            let tid = TraceId::new_random();
            let root_sid = SpanId::new_random();
            let child_sid = SpanId::new_random();
            let mut root = mk_span(tid, 0, t0 + offset, SpanKind::Agent);
            root.span_id = root_sid;
            root.end_ns = t0 + offset + 1_000;
            let mut child = mk_span(tid, 1, t0 + offset + 2_000, SpanKind::Llm);
            child.span_id = child_sid;
            child.parent_span_id = Some(root_sid);
            child.end_ns = t0 + offset + 3_000;
            if let Some(p) = proj {
                root.attributes.insert("project_id".into(), JsonValue::String(p.into()));
                child.attributes.insert("project_id".into(), JsonValue::String(p.into()));
            }
            (tid, vec![root, child])
        };

        let (tid_p, sp_p) = seed_pair(Some("p"), 0);
        let (tid_q, sp_q) = seed_pair(Some("q"), 10_000);
        let (tid_none, sp_none) = seed_pair(None, 20_000);
        let mut all_spans = Vec::new();
        all_spans.extend(sp_p);
        all_spans.extend(sp_q);
        all_spans.extend(sp_none);
        propose(MultiRaftCmd::from_spans(0, &all_spans));
        db.flush().unwrap();

        propose(MultiRaftCmd::execute_ddl(
            0,
            "CREATE TABLE del_targets (tid String) ENGINE = MergeTree ORDER BY tid".into(),
            None,
        ));
        propose(MultiRaftCmd::execute_ddl(
            0,
            format!(
                "INSERT INTO del_targets VALUES ('{}'), ('{}'), ('{}')",
                tid_p.to_hex(),
                tid_q.to_hex(),
                tid_none.to_hex()
            ),
            None,
        ));

        propose(MultiRaftCmd::execute_ddl(
            0,
            "DELETE FROM del_targets WHERE tid IN (SELECT trace_id FROM traces WHERE project_id = 'p' AND max_depth >= 1)".into(),
            None,
        ));

        assert_eq!(
            query_count(&db, "SELECT count() FROM del_targets"),
            expected_remaining,
            "apply level {level}: DELETE by traces project_id + max_depth must leave {expected_remaining} rows"
        );
        if level >= LEVEL_ENTITY_PROMOTED_COLUMNS {
            assert_eq!(
                query_count(
                    &db,
                    &format!("SELECT count() FROM del_targets WHERE tid = '{}'", tid_p.to_hex())
                ),
                0,
                "apply level {level} must delete trace p"
            );
        }

        // Pool-worker gate parity: executing the exact same trace query on a ScopedWorkerPool
        // helper thread under ApplyLevelScope(level) must match level 1/2 (0 rows) vs level 3 (1 row).
        let caller_tid = std::thread::current().id();
        let worker_checked = AtomicBool::new(false);
        {
            let _scope = ApplyLevelScope::enter(level);
            let barrier = Barrier::new(2);
            trajectdb::query::morsel::run_scoped_limited(2, 2, |_| {
                barrier.wait();
                let cnt = query_count(
                    &db,
                    "SELECT count() FROM traces WHERE project_id = 'p' AND max_depth >= 1",
                );
                let expected_cnt = if level < LEVEL_ENTITY_PROMOTED_COLUMNS { 0 } else { 1 };
                assert_eq!(
                    cnt, expected_cnt,
                    "pool worker at apply level {level} must see {expected_cnt} matching traces"
                );
                if std::thread::current().id() != caller_tid {
                    worker_checked.store(true, AtomicOrdering::SeqCst);
                }
            });
        }
        assert!(
            worker_checked.load(AtomicOrdering::SeqCst),
            "pool-worker gate check must execute on a ScopedWorkerPool helper thread"
        );
    }

    // Standalone single-node migration outside Multi-Raft uses level-3 semantics.
    let dir = TempDirGuard::new("standalone_mig_trace_proj");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let tid_p = TraceId::new_random();
    let root_sid = SpanId::new_random();
    let child_sid = SpanId::new_random();
    let mut root = mk_span(tid_p, 0, t0, SpanKind::Agent);
    root.span_id = root_sid;
    root.attributes.insert("project_id".into(), JsonValue::String("p".into()));
    let mut child = mk_span(tid_p, 1, t0 + 1_000, SpanKind::Llm);
    child.span_id = child_sid;
    child.parent_span_id = Some(root_sid);
    child.attributes.insert("project_id".into(), JsonValue::String("p".into()));
    db.ingest_spans(vec![root, child]).unwrap();
    db.query("CREATE TABLE mig_targets (tid String) ENGINE = MergeTree ORDER BY tid").unwrap();
    db.query(&format!("INSERT INTO mig_targets VALUES ('{}')", tid_p.to_hex())).unwrap();
    let mig_dir = dir.0.join("migs");
    std::fs::create_dir_all(&mig_dir).unwrap();
    std::fs::write(
        mig_dir.join("001_delete_by_trace_project.sql"),
        "DELETE FROM mig_targets WHERE tid IN (SELECT trace_id FROM traces WHERE project_id = 'p' AND max_depth >= 1);",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None).unwrap();
    assert_eq!(
        query_count(&db, "SELECT count() FROM mig_targets"),
        0,
        "standalone migration outside Multi-Raft must use level-3 entity promoted column semantics"
    );
}
