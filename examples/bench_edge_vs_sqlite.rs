//! Head-to-Head Benchmark: TrajectDB Edge (`.tedge` + `.tedge.wal`) vs Real SQLite (WAL mode).
//!
//! Runs the exact same local-AI + robotics workload on both engines:
//! - 50-turn growing multi-turn LLM conversation (with shared system prompt)
//! - 200 RAG documents (with overlapping/shifted sections)
//! - 1,000 vector embeddings (128-dim) + searchable text
//! - 5,000 robotics sensor frames (16 smooth IMU/joint channels)
//!
//! Measures:
//! 1. Binary / WASM size
//! 2. On-disk database size (universal 6-modality dedup vs SQLite)
//! 3. Per-turn WAL commit latency (microseconds/turn)
//! 4. Incremental Merkle delta sync bytes vs full NDJSON
//! 5. Vector & hybrid (BM25 + Vector RRF) search latency
//! 6. SQL `GROUP BY` aggregation latency
//!
//! Run with:
//!   cargo run --release --example bench_edge_vs_sqlite

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};

const CHAT_TURNS: usize = 50;
const RAG_DOCS: usize = 200;
const NUM_VECTORS: usize = 1_000;
const VEC_DIM: usize = 128;
const SENSOR_FRAMES: usize = 5_000;
const SENSOR_CHANNELS: usize = 16;

fn next_rand_u64(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn gen_vec(state: &mut u64, dim: usize) -> Vec<f32> {
    let mut v = Vec::with_capacity(dim);
    for _ in 0..dim {
        let r = next_rand_u64(state);
        v.push((((r >> 40) as f32) / ((1u32 << 24) as f32)) * 2.0 - 1.0);
    }
    v
}

fn file_size_opt(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().map(|m| m.len())
}

fn run_sqlite_benchmark(work_dir: &Path) -> Option<BTreeMap<String, JsonValue>> {
    let sqlite_db = work_dir.join("bench_sqlite.db");
    let py_script = r#"
import json, math, os, sqlite3, struct, sys, time

db_path = sys.argv[1]
if os.path.exists(db_path):
    os.remove(db_path)

conn = sqlite3.connect(db_path, isolation_level=None)
cur = conn.cursor()
cur.execute("PRAGMA journal_mode=WAL;")
cur.execute("PRAGMA synchronous=NORMAL;")

cur.execute("""
CREATE TABLE spans (
    span_id TEXT PRIMARY KEY,
    trace_id TEXT,
    name TEXT,
    kind TEXT,
    model TEXT,
    status TEXT,
    latency_ms REAL,
    input_tokens INTEGER,
    output_tokens INTEGER,
    messages_json TEXT,
    tool_result TEXT
);
""")
cur.execute("CREATE TABLE rag_docs (doc_id TEXT PRIMARY KEY, content TEXT);")
cur.execute("CREATE TABLE vectors (id TEXT PRIMARY KEY, namespace TEXT, text TEXT, embedding BLOB);")
cur.execute("CREATE TABLE sensors (episode_id TEXT, ts INTEGER, modality TEXT, vals BLOB);")

# 1. 50-turn growing conversation (one WAL transaction per turn)
sys_prompt = "You are an autonomous edge coding and robotics assistant running offline on local hardware. " * 14
convo = [{"role": "system", "content": sys_prompt}]
turn_us = []
for t in range(1, 51):
    convo.append({"role": "user", "content": f"Turn {t}: inspect actuator telemetry window #{t} and verify thermal limits."})
    convo.append({"role": "assistant", "content": f"Turn {t}: all 6 actuators nominal; torque reserve 84%; battery 91%."})
    payload = json.dumps(convo)
    t0 = time.perf_counter_ns()
    cur.execute("BEGIN")
    cur.execute(
        "INSERT INTO spans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (f"sp_chat_{t}", "tr-chat-1", "llm.chat", "llm", "phi-4-mini", "ok", 24.5, t * 96, 32, payload, None),
    )
    cur.execute("COMMIT")
    turn_us.append((time.perf_counter_ns() - t0) / 1000.0)

# 2. 200 RAG docs with shared base + shifted header + tool span refs
base_lines = "".join(f"section-{i:04}: calibration_matrix_coeff=0.{i:04} thermal_guard_ok=true\n" for i in range(96))
cur.execute("BEGIN")
for d in range(200):
    doc = f"DOC_HEADER_{d:04}_SHIFT_OFFSET_BYTES\n" + base_lines + f"tail_note_{d}\n"
    cur.execute("INSERT INTO rag_docs VALUES (?, ?)", (f"doc_{d}", doc))
    if d < 20:
        cur.execute(
            "INSERT INTO spans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (f"sp_tool_{d}", "tr-rag", "read_doc", "tool", None, "ok", 3.2, 0, 0, None, doc),
        )
cur.execute("COMMIT")

# 3. 1,000 embeddings (128-dim float32 BLOB)
rng = 0x9E3779B97F4A7C15
mask = (1 << 64) - 1
query_vec = None
cur.execute("BEGIN")
for i in range(1000):
    vals = []
    for _ in range(128):
        rng = (rng * 6364136223846793005 + 1442695040888963407) & mask
        vals.append(((rng >> 40) / float(1 << 24)) * 2.0 - 1.0)
    if i == 0:
        query_vec = vals
    blob = struct.pack("<128f", *vals)
    txt = f"battery thermal safety calibration manual item {i}" if i % 10 == 0 else f"edge local knowledge entry {i}"
    cur.execute("INSERT INTO vectors VALUES (?, ?, ?, ?)", (f"v_{i}", "kb", txt, blob))
cur.execute("COMMIT")

# 4. 5,000 robotics sensor frames (16 channels float32)
cur.execute("BEGIN")
for step in range(5000):
    s = [9.81] * 16
    s[0] = 1.0 + step * 0.001
    s[1] = -0.25 + (step % 50) * 0.0005
    cur.execute("INSERT INTO sensors VALUES (?, ?, ?, ?)", ("ep-drone-1", step + 1, "imu16", struct.pack("<16f", *s)))
cur.execute("COMMIT")

# Measure SQLite brute-force cosine search in Python over BLOBs (SQLite has no native vector index)
q_norm = math.sqrt(sum(x * x for x in query_vec))
t_vec0 = time.perf_counter_ns()
rows = cur.execute("SELECT id, embedding FROM vectors WHERE namespace = 'kb'").fetchall()
scored = []
for vid, blob in rows:
    v = struct.unpack("<128f", blob)
    dot = sum(a * b for a, b in zip(v, query_vec))
    vn = math.sqrt(sum(a * a for a in v))
    scored.append((dot / (vn * q_norm) if vn > 0 else 0.0, vid))
scored.sort(reverse=True)
vec_top1 = scored[0][1]
vec_search_us = (time.perf_counter_ns() - t_vec0) / 1000.0

# Measure SQL GROUP BY aggregation
t_sql0 = time.perf_counter_ns()
grp = cur.execute("SELECT kind, COUNT(*), AVG(latency_ms) FROM spans GROUP BY kind").fetchall()
sql_group_us = (time.perf_counter_ns() - t_sql0) / 1000.0

# Checkpoint WAL & measure final on-disk size
cur.execute("PRAGMA wal_checkpoint(TRUNCATE);")
conn.close()
db_bytes = os.path.getsize(db_path)
wal_bytes = os.path.getsize(db_path + "-wal") if os.path.exists(db_path + "-wal") else 0

turn_us_sorted = sorted(turn_us)
out = {
    "sqlite_version": sqlite3.sqlite_version,
    "db_bytes": db_bytes + wal_bytes,
    "wal_turn_avg_us": sum(turn_us) / len(turn_us),
    "wal_turn_p95_us": turn_us_sorted[int(len(turn_us_sorted) * 0.95)],
    "vec_search_us": vec_search_us,
    "vec_top1": vec_top1,
    "sql_group_us": sql_group_us,
    "sql_groups": len(grp),
}
print(json.dumps(out))
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&sqlite_db)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    match json::parse(stdout.trim()).ok()? {
        JsonValue::Object(m) => Some(m),
        _ => None,
    }
}

fn main() {
    let run_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let work_dir: PathBuf =
        std::env::temp_dir().join(format!("trajectdb_edge_vs_sqlite_{}_{}", std::process::id(), run_id));
    fs::create_dir_all(&work_dir).expect("create temp bench dir");

    let edge_path = work_dir.join("bench_edge.tedge");
    let mut db = TrajectEdgeDb::open_persistent(&edge_path).expect("open persistent edge db");
    // Match SQLite PRAGMA synchronous=NORMAL (fast OS-buffered WAL append, atomic fsync on checkpoint)
    db.set_wal_sync(false);
    // Keep auto-checkpoint off during the raw ingest measurement, then explicitly checkpoint at the end
    db.set_wal_checkpoint_threshold(0);

    // 1. 50-turn growing multi-turn conversation (measure per-turn `.tedge.wal` commit latency!)
    let sys_prompt =
        "You are an autonomous edge coding and robotics assistant running offline on local hardware. "
            .repeat(14);
    let mut convo = vec![("system".to_string(), sys_prompt)];
    let mut edge_turn_us = Vec::with_capacity(CHAT_TURNS);
    let mut remote_known_at_49: HashSet<String> = HashSet::new();

    for t in 1..=CHAT_TURNS {
        convo.push((
            "user".to_string(),
            format!("Turn {t}: inspect actuator telemetry window #{t} and verify thermal limits."),
        ));
        convo.push((
            "assistant".to_string(),
            format!("Turn {t}: all 6 actuators nominal; torque reserve 84%; battery 91%."),
        ));
        let t0 = Instant::now();
        let _ = db.ingest_messages(
            "tr-chat-1",
            &convo,
            EdgeSpanMeta {
                span_id: Some(format!("sp_chat_{t}")),
                model: Some("phi-4-mini".into()),
                latency_ms: 24.5,
                input_tokens: (t * 96) as u64,
                output_tokens: 32,
                ..Default::default()
            },
        );
        edge_turn_us.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
        if t == CHAT_TURNS - 1 {
            remote_known_at_49 = db.sync_manifest().chunk_hashes.into_iter().collect();
        }
    }

    // Measure incremental Merkle delta sync (turn 50 only!) vs full NDJSON
    let delta_turn_50 = db.build_sync_delta(&remote_known_at_49, CHAT_TURNS - 1);
    let delta_bytes = delta_turn_50.to_json().to_canonical_string().len();
    let full_ndjson_bytes = db.export_spans_ndjson().len();
    let sync_savings_pct = (1.0 - (delta_bytes as f64 / full_ndjson_bytes.max(1) as f64)) * 100.0;

    // 2. 200 RAG docs with overlapping/shifted sections + 20 tool span references
    let mut base_lines = String::new();
    for i in 0..96 {
        base_lines.push_str(&format!(
            "section-{i:04}: calibration_matrix_coeff=0.{i:04} thermal_guard_ok=true\n"
        ));
    }
    for d in 0..RAG_DOCS {
        let doc = format!("DOC_HEADER_{d:04}_SHIFT_OFFSET_BYTES\n{base_lines}tail_note_{d}\n");
        db.put_blob(doc.as_bytes());
        if d < 20 {
            db.ingest_span(EdgeSpan {
                span_id: format!("sp_tool_{d}"),
                trace_id: "tr-rag".into(),
                name: "read_doc".into(),
                kind: "tool".into(),
                tool_name: Some("fs_read".into()),
                tool_result: Some(doc),
                latency_ms: 3.2,
                ..Default::default()
            })
            .expect("ingest tool span");
        }
    }

    // 3. 1,000 embeddings (128-dim)
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut query_vec = Vec::new();
    for i in 0..NUM_VECTORS {
        let v = gen_vec(&mut rng, VEC_DIM);
        if i == 0 {
            query_vec = v.clone();
        }
        let text = if i % 10 == 0 {
            format!("battery thermal safety calibration manual item {i}")
        } else {
            format!("edge local knowledge entry {i}")
        };
        db.upsert_vector(&format!("v_{i}"), "kb", &v, Some(&text), BTreeMap::new())
            .expect("upsert vector");
    }

    // 4. 5,000 robotics sensor frames (16 smooth channels)
    for step in 0..SENSOR_FRAMES as u64 {
        let mut s = vec![9.81f32; SENSOR_CHANNELS];
        s[0] = 1.0 + (step as f32) * 0.001;
        s[1] = -0.25 + ((step % 50) as f32) * 0.0005;
        db.ingest_sensor_frame("ep-drone-1", step + 1, "imu16", s);
    }

    // Measure vector search, hybrid RRF search, and SQL GROUP BY
    let t_vec = Instant::now();
    let vhits = db.search_vectors(&query_vec, Some("kb"), 10);
    let edge_vec_us = t_vec.elapsed().as_secs_f64() * 1_000_000.0;

    let t_hyb = Instant::now();
    let hhits = db.hybrid_search("battery thermal safety", Some(&query_vec), Some("kb"), 10);
    let edge_hyb_us = t_hyb.elapsed().as_secs_f64() * 1_000_000.0;

    let t_sql = Instant::now();
    let qr = db
        .query_sql("SELECT kind, COUNT(*), AVG(latency_ms) FROM spans GROUP BY kind")
        .expect("edge sql group by");
    let edge_sql_us = t_sql.elapsed().as_secs_f64() * 1_000_000.0;

    // Checkpoint `.tedge.wal` -> compacted `.tedge` and measure final on-disk size
    let wal_before_ck = file_size_opt(&TrajectEdgeDb::wal_path_for(&edge_path)).unwrap_or(0);
    let ck = db.checkpoint().expect("edge checkpoint");
    let edge_disk_bytes = file_size_opt(&edge_path).unwrap_or(0)
        + file_size_opt(&TrajectEdgeDb::wal_path_for(&edge_path)).unwrap_or(0);
    let dedup = db.dedup_stats();

    edge_turn_us.sort_by(f64::total_cmp);
    let edge_turn_avg_us = edge_turn_us.iter().sum::<f64>() / edge_turn_us.len() as f64;
    let edge_turn_p95_us = edge_turn_us[(edge_turn_us.len() * 95) / 100];

    let sqlite_res = run_sqlite_benchmark(&work_dir);

    // Binary sizes (if pre-built)
    let edge_cli_bytes = file_size_opt(Path::new("target/edge/trajectdb-edge"));
    let edge_wasm_bytes = file_size_opt(Path::new("target/wasm32-unknown-unknown/edge/trajectdb.wasm"));
    let sqlite_bin_bytes = file_size_opt(Path::new("/usr/bin/sqlite3"));

    println!("================================================================================");
    println!(" TrajectDB Edge (.tedge + .tedge.wal) vs SQLite (WAL) — Head-to-Head Benchmark");
    println!(" Workload: {CHAT_TURNS}-turn chat | {RAG_DOCS} RAG docs | {NUM_VECTORS}x{VEC_DIM}d vectors | {SENSOR_FRAMES}x{SENSOR_CHANNELS}ch sensors");
    println!("================================================================================");
    if let Some(ref sq) = sqlite_res {
        let sq_ver = sq.get("sqlite_version").and_then(JsonValue::as_str).unwrap_or("unknown");
        let sq_disk = sq.get("db_bytes").and_then(JsonValue::as_u64).unwrap_or(0);
        let sq_turn_avg = sq.get("wal_turn_avg_us").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let sq_turn_p95 = sq.get("wal_turn_p95_us").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let sq_vec_us = sq.get("vec_search_us").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let sq_sql_us = sq.get("sql_group_us").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let size_ratio = sq_disk as f64 / edge_disk_bytes.max(1) as f64;

        println!("{:<34} | {:>18} | {:>20}", "Metric", "TrajectDB Edge", format!("SQLite {sq_ver}"));
        println!("{:-<34}-+-{:-<18}-+-{:-<20}", "", "", "");
        println!(
            "{:<34} | {:>15.1} KiB | {:>14.1} KiB ({:.1}x)",
            "On-disk DB size (compacted)",
            edge_disk_bytes as f64 / 1024.0,
            sq_disk as f64 / 1024.0,
            size_ratio
        );
        println!(
            "{:<34} | {:>15.1} us | {:>17.1} us",
            "Per-turn WAL commit (avg)", edge_turn_avg_us, sq_turn_avg
        );
        println!(
            "{:<34} | {:>15.1} us | {:>17.1} us",
            "Per-turn WAL commit (p95)", edge_turn_p95_us, sq_turn_p95
        );
        println!(
            "{:<34} | {:>13} B | {:>14} B (NDJSON)",
            "Incremental sync (turn 50)", delta_bytes, full_ndjson_bytes
        );
        println!(
            "{:<34} | {:>16.1}% | {:>20}",
            "Merkle delta bandwidth savings", sync_savings_pct, "N/A (full row sync)"
        );
        println!(
            "{:<34} | {:>15.1} us | {:>17.1} us",
            "Vector top-10 search (1000x128d)", edge_vec_us, sq_vec_us
        );
        println!(
            "{:<34} | {:>15.1} us | {:>20}",
            "Hybrid BM25+Vector RRF search", edge_hyb_us, "N/A (no native RRF)"
        );
        println!(
            "{:<34} | {:>15.1} us | {:>17.1} us",
            "SQL GROUP BY (spans)", edge_sql_us, sq_sql_us
        );
    } else {
        println!("(python3 sqlite3 not available; printing TrajectDB Edge metrics only)");
        println!("  On-disk DB size:        {:.1} KiB", edge_disk_bytes as f64 / 1024.0);
        println!("  Per-turn WAL avg/p95:   {edge_turn_avg_us:.1} us / {edge_turn_p95_us:.1} us");
        println!("  Merkle delta vs NDJSON: {delta_bytes} B vs {full_ndjson_bytes} B ({sync_savings_pct:.1}% savings)");
        println!("  Vector top-10 search:   {edge_vec_us:.1} us");
        println!("  Hybrid RRF search:      {edge_hyb_us:.1} us");
        println!("  SQL GROUP BY:           {edge_sql_us:.1} us");
    }

    println!("--------------------------------------------------------------------------------");
    println!(
        "Universal 6-modality dedup ratio: {:.2}x (logical {:.1} KiB -> stored {:.1} KiB)",
        dedup.dedup_ratio,
        dedup.logical_bytes_total as f64 / 1024.0,
        dedup.stored_bytes_total as f64 / 1024.0
    );
    println!(
        "Checkpoint compacted WAL {:.1} KiB -> .tedge {:.1} KiB ({} frames cleared)",
        wal_before_ck as f64 / 1024.0,
        ck.snapshot_bytes as f64 / 1024.0,
        ck.wal_frames_cleared
    );
    println!(
        "Verification: vec_top1={} | hybrid_hits={} | sql_groups={}",
        vhits.first().map_or("", |h| h.id.as_str()),
        hhits.len(),
        qr.rows.len()
    );
    if let Some(b) = edge_cli_bytes {
        println!("Binary size: trajectdb-edge = {:.1} KiB", b as f64 / 1024.0);
    }
    if let Some(b) = edge_wasm_bytes {
        println!("Binary size: trajectdb.wasm (raw) = {:.1} KiB", b as f64 / 1024.0);
    }
    if let Some(b) = sqlite_bin_bytes {
        println!("Binary size: /usr/bin/sqlite3 = {:.1} KiB", b as f64 / 1024.0);
    }

    let _ = fs::remove_dir_all(&work_dir);
}
