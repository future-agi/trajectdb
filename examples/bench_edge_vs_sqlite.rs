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
use trajectdb::crypto::xchacha20;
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

    // ── 5. Prolly-Tree O(d log N) Sync Benchmark (10,000 shared records + 10 new turns) ──
    run_prolly_sync_benchmark();

    // ── 6. On-Device FWHT 4-Bit RaBitQ Recall & Speed Benchmark ──
    run_rabitq4_benchmark();

    // ── 7. Edge Plaintext vs. XChaCha20-Poly1305 Encrypted Benchmark ──
    run_edge_encryption_benchmark(&work_dir);

    let _ = fs::remove_dir_all(&work_dir);
}

fn run_prolly_sync_benchmark() {
    const SHARED_SESSIONS: usize = 100;
    const TURNS_PER_SESSION: usize = 100; // 10,000 shared turns (spans + chunks + Merkle nodes)
    const NEW_TURNS: usize = 10;

    let mut cloud = TrajectEdgeDb::new();
    let shared_sys =
        "You are an autonomous edge coding and robotics assistant running offline on local hardware. "
            .repeat(14);
    let mut last_convo: Vec<(String, String)> = Vec::new();
    for s in 0..SHARED_SESSIONS {
        let trace_id = format!("tr-prolly-{s:03}");
        let mut convo = vec![("system".to_string(), shared_sys.clone())];
        for t in 1..=TURNS_PER_SESSION {
            let role = if t % 2 == 1 { "user" } else { "assistant" };
            convo.push((
                role.to_string(),
                format!("Session {s:03} turn {t:03}: telemetry audit record ok."),
            ));
            let _ = cloud.ingest_messages(
                &trace_id,
                &convo,
                EdgeSpanMeta {
                    span_id: Some(format!("sp_{s:03}_{t:03}")),
                    model: Some("phi-4-mini".into()),
                    timestamp_ms: 1_710_000_000_000 + (s * TURNS_PER_SESSION + t) as u64,
                    latency_ms: 21.0,
                    input_tokens: (t * 48) as u64,
                    output_tokens: 24,
                    ..Default::default()
                },
            );
        }
        if s + 1 == SHARED_SESSIONS {
            last_convo = convo;
        }
    }

    // Edge starts synced with all 10,000 shared turns, then records 10 new offline turns
    let mut edge = cloud.clone();
    for extra in 1..=NEW_TURNS {
        let t = TURNS_PER_SESSION + extra;
        let role = if t % 2 == 1 { "user" } else { "assistant" };
        last_convo.push((
            role.to_string(),
            format!("Offline edge turn +{extra:02}: only O(d log N) Prolly diff crosses wire."),
        ));
        let _ = edge.ingest_messages(
            "tr-prolly-099",
            &last_convo,
            EdgeSpanMeta {
                span_id: Some(format!("sp_099_{t:03}")),
                model: Some("phi-4-mini".into()),
                timestamp_ms: 1_710_000_500_000 + extra as u64,
                latency_ms: 19.5,
                input_tokens: (t * 48) as u64,
                output_tokens: 24,
                ..Default::default()
            },
        );
    }

    let t_prolly = Instant::now();
    let edge_tree = edge.prolly_sync_tree();
    let cloud_tree = cloud.prolly_sync_tree();
    let diff = TrajectEdgeDb::prolly_reconcile_diff(&edge_tree, &cloud_tree);
    let prolly_ms = t_prolly.elapsed().as_secs_f64() * 1_000.0;

    let summary_bytes = edge_tree.summary().wire_bytes();
    let prolly_handshake_bytes = diff.handshake_bytes_exchanged;
    let manifest_bytes = edge.sync_manifest().to_json().to_canonical_string().len();
    let ndjson_bytes = edge.export_spans_ndjson().len();

    let delta = edge.build_sync_delta_for_keys(&diff.missing_on_remote);
    let delta_bytes = delta.to_json().to_canonical_string().len();
    let apply = cloud.apply_sync_delta(&delta).expect("apply prolly delta");
    assert_eq!(apply.spans_inserted, NEW_TURNS);
    let post_diff = TrajectEdgeDb::prolly_reconcile_diff(
        &edge.prolly_sync_tree(),
        &cloud.prolly_sync_tree(),
    );
    assert_eq!(post_diff.rounds, 1);
    assert!(post_diff.missing_on_remote.is_empty() && post_diff.missing_on_local.is_empty());

    let vs_manifest_pct =
        (1.0 - (prolly_handshake_bytes as f64 / manifest_bytes.max(1) as f64)) * 100.0;
    let vs_ndjson_pct =
        (1.0 - (prolly_handshake_bytes as f64 / ndjson_bytes.max(1) as f64)) * 100.0;
    assert!(
        vs_manifest_pct > 95.0,
        "Expected Prolly handshake > 95% smaller than EdgeSyncManifest, got {vs_manifest_pct:.2}%"
    );
    assert!(
        vs_ndjson_pct > 99.9,
        "Expected Prolly handshake > 99.9% smaller than NDJSON, got {vs_ndjson_pct:.3}%"
    );

    println!("================================================================================");
    println!(
        " Prolly-Tree O(d log N) Sync Benchmark (10,000 shared turns / {} keys + {} new turns)",
        edge_tree.total_items(),
        NEW_TURNS
    );
    println!("================================================================================");
    println!(
        "  Prolly root summary (height {}):   {:>10} B (< 1 KiB)",
        edge_tree.height(),
        summary_bytes
    );
    println!(
        "  Prolly handshake ({} rounds):      {:>10} B ({:.1} KiB) in {:.1} ms",
        diff.rounds,
        prolly_handshake_bytes,
        prolly_handshake_bytes as f64 / 1024.0,
        prolly_ms
    );
    println!(
        "  Full EdgeSyncManifest v1 (O(N)):   {:>10} B ({:.1} KiB) -> Prolly saves {:.2}%!",
        manifest_bytes,
        manifest_bytes as f64 / 1024.0,
        vs_manifest_pct
    );
    println!(
        "  Full NDJSON export:                {:>10} B ({:.1} MiB) -> Prolly saves {:.3}%!",
        ndjson_bytes,
        ndjson_bytes as f64 / (1024.0 * 1024.0),
        vs_ndjson_pct
    );
    println!(
        "  Verified Prolly delta payload:     {:>10} B ({} missing keys -> {} spans applied; post-sync rounds={})",
        delta_bytes,
        diff.missing_on_remote.len(),
        apply.spans_inserted,
        post_diff.rounds
    );
}

fn run_rabitq4_benchmark() {
    const N: usize = 2_000;
    const D: usize = 128;
    const CLUSTERS: usize = 20;
    const QUERIES: usize = 30;

    let mut rng = 0x517C_C1B7_2722_0A95u64;
    let centers: Vec<Vec<f32>> = (0..CLUSTERS).map(|_| gen_vec(&mut rng, D)).collect();
    let mut db = TrajectEdgeDb::new();
    let mut raw: Vec<(String, Vec<f32>, f32)> = Vec::with_capacity(N);
    for i in 0..N {
        let c = &centers[i % CLUSTERS];
        let noise = gen_vec(&mut rng, D);
        let v: Vec<f32> = (0..D).map(|j| c[j] + 0.35 * noise[j]).collect();
        let vn = v.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>().sqrt() as f32;
        let id = format!("rq_{i:04}");
        db.upsert_vector(&id, "rq", &v, None, BTreeMap::new())
            .expect("upsert rabitq4 bench vec");
        raw.push((id, v, vn));
    }

    let queries: Vec<(Vec<f32>, f32)> = (0..QUERIES)
        .map(|qi| {
            let c = &centers[qi % CLUSTERS];
            let noise = gen_vec(&mut rng, D);
            let q: Vec<f32> = (0..D).map(|j| c[j] + 0.35 * noise[j]).collect();
            let qn = q.iter().map(|&x| (x as f64) * (x as f64)).sum::<f64>().sqrt() as f32;
            (q, qn)
        })
        .collect();

    // Measure exact brute-force f32 cosine
    let t_exact = Instant::now();
    let mut ground_truth: Vec<HashSet<String>> = Vec::with_capacity(QUERIES);
    for (q, qn) in &queries {
        let mut scored: Vec<(f64, &str)> = raw
            .iter()
            .map(|(id, v, vn)| {
                let mut dot = 0.0f64;
                for (&a, &b) in v.iter().zip(q.iter()) {
                    dot += (a as f64) * (b as f64);
                }
                (dot / ((*vn as f64) * (*qn as f64)), id.as_str())
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));
        ground_truth.push(scored[..10].iter().map(|(_, id)| (*id).to_string()).collect());
    }
    let exact_us = (t_exact.elapsed().as_secs_f64() * 1_000_000.0) / QUERIES as f64;

    // Measure FWHT 4-bit RaBitQ search
    let t_r4 = Instant::now();
    let mut recall_sum = 0.0f64;
    for ((q, _), truth) in queries.iter().zip(&ground_truth) {
        let hits = db.search_vectors_rabitq4(q, Some("rq"), 10);
        let overlap = hits.iter().filter(|h| truth.contains(&h.id)).count();
        recall_sum += overlap as f64 / 10.0;
    }
    let rabitq4_us = (t_r4.elapsed().as_secs_f64() * 1_000_000.0) / QUERIES as f64;
    let recall_at_10 = recall_sum / QUERIES as f64;
    assert!(
        recall_at_10 >= 0.97,
        "Expected FWHT 4-bit RaBitQ Recall@10 >= 0.97, got {recall_at_10:.4}"
    );

    let f32_bytes = N * D * 4;
    let r4_bytes = db.rabitq4_code_bytes();

    println!("================================================================================");
    println!(" On-Device FWHT 4-Bit RaBitQ Vector Benchmark ({N} x {D}d, {QUERIES} queries)");
    println!("================================================================================");
    println!(
        "  4-bit RaBitQ code memory:          {:>10} B ({:.1} KiB) vs f32 {} B ({:.1}x smaller)",
        r4_bytes,
        r4_bytes as f64 / 1024.0,
        f32_bytes,
        f32_bytes as f64 / r4_bytes.max(1) as f64
    );
    println!(
        "  Recall@10 vs exact f32 brute-force:{:>9.2}% (target >= 97.00%)",
        recall_at_10 * 100.0
    );
    println!(
        "  Avg query latency (top-10):        {:>8.1} us (RaBitQ4) vs {:>8.1} us (exact f32) [{:.2}x]",
        rabitq4_us,
        exact_us,
        exact_us / rabitq4_us.max(0.1)
    );
}

fn run_edge_encryption_benchmark(work_dir: &Path) {
    const SNAP_SESSIONS: usize = 100;
    const SNAP_TURNS_PER_SESSION: usize = 100; // 10,000 turns
    const SNAP_ITERS: usize = 5;
    const WAL_TURNS: usize = 2_000;
    const RAW_BUF_BYTES: usize = 1024 * 1024; // 1 MiB
    const RAW_ITERS: usize = 20;

    let key = [0x5Au8; 32];
    let nonce = [0xA5u8; 24];
    let aad = b"trajectdb-edge-bench-aad-v1";

    // 1. Raw XChaCha20-Poly1305 encrypt/decrypt throughput (1 MiB x 20)
    let raw_plain: Vec<u8> = (0..RAW_BUF_BYTES).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
    let t_raw_enc = Instant::now();
    let mut last_ct = Vec::new();
    for _ in 0..RAW_ITERS {
        last_ct = std::hint::black_box(xchacha20::xchacha20_poly1305_encrypt(
            &key,
            &nonce,
            aad,
            std::hint::black_box(&raw_plain),
        ));
    }
    let raw_enc_secs = t_raw_enc.elapsed().as_secs_f64();
    let raw_enc_mbs = (RAW_BUF_BYTES * RAW_ITERS) as f64 / (1024.0 * 1024.0) / raw_enc_secs.max(1e-9);

    let t_raw_dec = Instant::now();
    for _ in 0..RAW_ITERS {
        let pt = xchacha20::xchacha20_poly1305_decrypt(
            &key,
            &nonce,
            aad,
            std::hint::black_box(&last_ct),
        )
        .expect("raw decrypt");
        std::hint::black_box(pt);
    }
    let raw_dec_secs = t_raw_dec.elapsed().as_secs_f64();
    let raw_dec_mbs = (RAW_BUF_BYTES * RAW_ITERS) as f64 / (1024.0 * 1024.0) / raw_dec_secs.max(1e-9);

    // 2. Build 10,000-turn TrajectEdgeDb for Plaintext vs. TEDE Snapshot Save/Load benchmark
    let mut plain_db = TrajectEdgeDb::new();
    let sys_prompt =
        "You are an edge robotics & coding agent running offline with encrypted local memory. "
            .repeat(8);
    let canary = "BENCH_CANARY_CONFIDENTIAL_PAYLOAD_99441";
    for s in 0..SNAP_SESSIONS {
        let trace_id = format!("tr-enc-bench-{s:03}");
        let mut convo = vec![("system".to_string(), sys_prompt.clone())];
        for t in 1..=SNAP_TURNS_PER_SESSION {
            let role = if t % 2 == 1 { "user" } else { "assistant" };
            let content = if s == 0 && t == 1 {
                format!("Session {s:03} turn {t:03}: {canary}")
            } else {
                format!("Session {s:03} turn {t:03}: encrypted telemetry & tool step completed ok.")
            };
            convo.push((role.to_string(), content));
            let _ = plain_db.ingest_messages(
                &trace_id,
                &convo,
                EdgeSpanMeta {
                    span_id: Some(format!("esp_{s:03}_{t:03}")),
                    model: Some("phi-4-mini".into()),
                    timestamp_ms: 1_710_100_000_000 + (s * SNAP_TURNS_PER_SESSION + t) as u64,
                    latency_ms: 18.0,
                    input_tokens: (t * 40) as u64,
                    output_tokens: 20,
                    ..Default::default()
                },
            );
        }
    }

    let mut enc_db = plain_db.clone();
    enc_db.set_encryption_key(key);

    // Plaintext snapshot save
    let t_psave = Instant::now();
    let mut plain_snap = Vec::new();
    for _ in 0..SNAP_ITERS {
        plain_snap = std::hint::black_box(plain_db.to_bytes().expect("plain snapshot save"));
    }
    let plain_save_ms = (t_psave.elapsed().as_secs_f64() * 1_000.0) / SNAP_ITERS as f64;
    let plain_save_mbs = (plain_snap.len() as f64 / (1024.0 * 1024.0)) / (plain_save_ms / 1_000.0);

    // Encrypted TEDE snapshot save
    let t_esave = Instant::now();
    let mut enc_snap = Vec::new();
    for _ in 0..SNAP_ITERS {
        enc_snap = std::hint::black_box(enc_db.to_bytes().expect("encrypted snapshot save"));
    }
    let enc_save_ms = (t_esave.elapsed().as_secs_f64() * 1_000.0) / SNAP_ITERS as f64;
    let enc_save_mbs = (enc_snap.len() as f64 / (1024.0 * 1024.0)) / (enc_save_ms / 1_000.0);

    assert_eq!(&enc_snap[0..4], b"TEDE");
    assert!(
        !enc_snap.windows(canary.len()).any(|w| w == canary.as_bytes()),
        "encrypted snapshot must contain zero plaintext canary bytes"
    );

    // Plaintext snapshot load
    let t_pload = Instant::now();
    let mut loaded_plain_spans = 0usize;
    for _ in 0..SNAP_ITERS {
        let db = TrajectEdgeDb::from_bytes(std::hint::black_box(&plain_snap)).expect("plain load");
        loaded_plain_spans = db.stats().spans;
    }
    let plain_load_ms = (t_pload.elapsed().as_secs_f64() * 1_000.0) / SNAP_ITERS as f64;
    let plain_load_mbs = (plain_snap.len() as f64 / (1024.0 * 1024.0)) / (plain_load_ms / 1_000.0);

    // Encrypted TEDE snapshot load
    let t_eload = Instant::now();
    let mut loaded_enc_spans = 0usize;
    for _ in 0..SNAP_ITERS {
        let db = TrajectEdgeDb::from_snapshot_bytes_with_key(
            std::hint::black_box(&enc_snap),
            Some(key),
        )
        .expect("encrypted load");
        loaded_enc_spans = db.stats().spans;
    }
    let enc_load_ms = (t_eload.elapsed().as_secs_f64() * 1_000.0) / SNAP_ITERS as f64;
    let enc_load_mbs = (enc_snap.len() as f64 / (1024.0 * 1024.0)) / (enc_load_ms / 1_000.0);
    assert_eq!(loaded_plain_spans, SNAP_SESSIONS * SNAP_TURNS_PER_SESSION);
    assert_eq!(loaded_enc_spans, SNAP_SESSIONS * SNAP_TURNS_PER_SESSION);

    // 3. WAL append throughput: Plaintext TDWF vs. Encrypted TEWE v1 (2,000 turns on disk)
    let plain_wal_db_path = work_dir.join("bench_plain_wal.tedge");
    let enc_wal_db_path = work_dir.join("bench_enc_wal.tedge");
    let enc_wal_path = TrajectEdgeDb::wal_path_for(&enc_wal_db_path);

    let mut plain_wal_db =
        TrajectEdgeDb::open_persistent(&plain_wal_db_path).expect("open plain wal bench");
    plain_wal_db.set_wal_sync(false);
    plain_wal_db.set_wal_checkpoint_threshold(0);

    let t_pwal = Instant::now();
    for i in 0..WAL_TURNS {
        plain_wal_db
            .ingest_span(EdgeSpan {
                span_id: format!("wsp_p_{i:05}"),
                trace_id: "tr-wal-bench".into(),
                name: "llm.turn".into(),
                kind: "llm".into(),
                output_text: Some(format!("Plaintext WAL turn {i}: {canary}")),
                timestamp_ms: 1_710_200_000_000 + i as u64,
                latency_ms: 12.0,
                ..Default::default()
            })
            .expect("plain wal ingest");
    }
    let plain_wal_secs = t_pwal.elapsed().as_secs_f64();
    let plain_wal_us = (plain_wal_secs * 1_000_000.0) / WAL_TURNS as f64;
    let plain_wal_tps = WAL_TURNS as f64 / plain_wal_secs.max(1e-9);

    let mut enc_wal_db = TrajectEdgeDb::open_with_wal_encrypted(&enc_wal_db_path, &enc_wal_path, key)
        .expect("open encrypted wal bench");
    enc_wal_db.set_wal_sync(false);
    enc_wal_db.set_wal_checkpoint_threshold(0);

    let t_ewal = Instant::now();
    for i in 0..WAL_TURNS {
        enc_wal_db
            .ingest_span(EdgeSpan {
                span_id: format!("wsp_e_{i:05}"),
                trace_id: "tr-wal-bench".into(),
                name: "llm.turn".into(),
                kind: "llm".into(),
                output_text: Some(format!("Encrypted WAL turn {i}: {canary}")),
                timestamp_ms: 1_710_200_000_000 + i as u64,
                latency_ms: 12.0,
                ..Default::default()
            })
            .expect("encrypted wal ingest");
    }
    let enc_wal_secs = t_ewal.elapsed().as_secs_f64();
    let enc_wal_us = (enc_wal_secs * 1_000_000.0) / WAL_TURNS as f64;
    let enc_wal_tps = WAL_TURNS as f64 / enc_wal_secs.max(1e-9);

    let enc_wal_disk = fs::read(&enc_wal_path).expect("read encrypted wal");
    assert!(
        !enc_wal_disk.windows(canary.len()).any(|w| w == canary.as_bytes()),
        "encrypted .tedge.wal must contain zero plaintext canary bytes"
    );

    println!("================================================================================");
    println!(
        " Edge Encryption Benchmark: Plaintext (TEDG/TDWF) vs. XChaCha20-Poly1305 (TEDE/TEWE)"
    );
    println!(
        " Snapshot workload: {} turns | WAL workload: {} frames | Raw AEAD: {}x1 MiB",
        SNAP_SESSIONS * SNAP_TURNS_PER_SESSION,
        WAL_TURNS,
        RAW_ITERS
    );
    println!("================================================================================");
    println!(
        "{:<34} | {:>18} | {:>22}",
        "Metric", "Plaintext (TEDG)", "XChaCha20-Poly1305"
    );
    println!("{:-<34}-+-{:-<18}-+-{:-<22}", "", "", "");
    println!(
        "{:<34} | {:>14} B | {:>11} B (+{} B)",
        "10k-turn snapshot size",
        plain_snap.len(),
        enc_snap.len(),
        enc_snap.len().saturating_sub(plain_snap.len())
    );
    println!(
        "{:<34} | {:>7.2} ms ({:>5.1} MB/s) | {:>7.2} ms ({:>5.1} MB/s)",
        "10k-turn snapshot save",
        plain_save_ms,
        plain_save_mbs,
        enc_save_ms,
        enc_save_mbs
    );
    println!(
        "{:<34} | {:>7.2} ms ({:>5.1} MB/s) | {:>7.2} ms ({:>5.1} MB/s)",
        "10k-turn snapshot load",
        plain_load_ms,
        plain_load_mbs,
        enc_load_ms,
        enc_load_mbs
    );
    println!(
        "{:<34} | {:>7.1} us ({:>6.0}/s) | {:>7.1} us ({:>6.0}/s)",
        "WAL append (2k frames, disk)",
        plain_wal_us,
        plain_wal_tps,
        enc_wal_us,
        enc_wal_tps
    );
    println!("--------------------------------------------------------------------------------");
    println!(
        "  Raw pure-Rust XChaCha20-Poly1305:  encrypt = {:>6.1} MB/s | decrypt = {:>6.1} MB/s",
        raw_enc_mbs, raw_dec_mbs
    );
    println!(
        "  Forensic disk verification:        0 plaintext canaries in .tedge (TEDE) & .tedge.wal (TEWE)"
    );
}
