//! Ultra-compact standalone CLI for `TrajectEdgeDb` (`trajectdb-edge`).
//! Compiles with ZERO external crates (`--no-default-features --features edge --profile edge`)
//! for Raspberry Pi, Jetson, robotics, laptops, and containers.

#![deny(clippy::undocumented_unsafe_blocks)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;
use std::process;
use std::time::Instant;

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::xchacha20;
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, MAX_EDGE_SNAPSHOT_BYTES, TrajectEdgeDb};
use trajectdb::edge_abi::edge_stats_to_json;
use trajectdb::edge_compaction::EdgeCompactionRecord;

fn print_usage() {
    eprintln!(
        "trajectdb-edge {} — ultra-compact local-AI database CLI (zero external dependencies)\n\
         \n\
         USAGE:\n\
           trajectdb-edge [KEY_OPT] open [--wal] <file.tedge>\n\
           trajectdb-edge [KEY_OPT] query <file.tedge> \"<SQL>\"\n\
           trajectdb-edge [KEY_OPT] ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->\n\
           trajectdb-edge [KEY_OPT] export-ndjson|export <file.tedge> [output.ndjson]\n\
           trajectdb-edge [KEY_OPT] checkpoint <file.tedge>\n\
           trajectdb-edge [KEY_OPT] sync-manifest <file.tedge>\n\
           trajectdb-edge [KEY_OPT] prolly-summary <file.tedge>\n\
           trajectdb-edge [KEY_OPT] stats|info <file.tedge>\n\
           trajectdb-edge compaction-demo\n\
           trajectdb-edge [KEY_OPT] flight-recorder-demo\n\
           trajectdb-edge benchmark [turns] [vectors] [dim]\n\
           trajectdb-edge --version\n\
         \n\
         KEY OPTIONS (prefer file or stdin over argv to avoid process-list exposure):\n\
           --encryption-key-file <path>   Read 64-char hex 256-bit key from file (recommended)\n\
           --encryption-key-stdin         Read 64-char hex 256-bit key from stdin (recommended)\n\
           --encryption-key-hex <64-hex>  Pass 64-char hex key directly (legacy; visible in argv)\n\
         \n\
         ENVIRONMENT:\n\
           TRAJECTDB_EDGE_KEY_HEX         64-char hex 256-bit XChaCha20-Poly1305 encryption key",
        env!("CARGO_PKG_VERSION")
    );
}

fn parse_key_hex_from_bytes_zeroizing(buf: &mut [u8], source: &str) -> Result<[u8; 32], String> {
    let trimmed = buf
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|start| {
            let end = buf
                .iter()
                .rposition(|b| !b.is_ascii_whitespace())
                .map_or(start, |p| p + 1);
            &buf[start..end]
        })
        .unwrap_or(&[]);
    let res = xchacha20::parse_key_hex_32(trimmed)
        .map_err(|e| format!("invalid encryption key from {source}: {e}"));
    xchacha20::zeroize_bytes(buf);
    res
}

fn read_key_hex_file(path: &str) -> Result<[u8; 32], String> {
    const MAX_KEY_FILE_BYTES: u64 = 256;
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open encryption key file '{path}': {e}"))?;
    let mut buf = Vec::with_capacity(80);
    let read_res = file
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read encryption key file '{path}': {e}"));
    if let Err(e) = read_res {
        xchacha20::zeroize_bytes(&mut buf);
        return Err(e);
    }
    if buf.len() > MAX_KEY_FILE_BYTES as usize {
        xchacha20::zeroize_bytes(&mut buf);
        return Err(format!(
            "encryption key file '{path}' exceeds {MAX_KEY_FILE_BYTES}-byte limit"
        ));
    }
    parse_key_hex_from_bytes_zeroizing(&mut buf, &format!("file '{path}'"))
}

fn read_key_hex_stdin() -> Result<[u8; 32], String> {
    const MAX_KEY_STDIN_BYTES: u64 = 256;
    let mut buf = Vec::with_capacity(80);
    let read_res = io::stdin()
        .take(MAX_KEY_STDIN_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read encryption key from stdin: {e}"));
    if let Err(e) = read_res {
        xchacha20::zeroize_bytes(&mut buf);
        return Err(e);
    }
    if buf.len() > MAX_KEY_STDIN_BYTES as usize {
        xchacha20::zeroize_bytes(&mut buf);
        return Err(format!(
            "encryption key from stdin exceeds {MAX_KEY_STDIN_BYTES}-byte limit"
        ));
    }
    parse_key_hex_from_bytes_zeroizing(&mut buf, "stdin")
}

struct ExtractedCliArgs {
    enc_key: Option<[u8; 32]>,
    args: Vec<String>,
    used_stdin_key: bool,
}

fn extract_encryption_key(raw_args: &mut [String]) -> Result<ExtractedCliArgs, String> {
    let mut cleaned = Vec::with_capacity(raw_args.len());
    let mut key_file_path: Option<String> = None;
    let mut use_stdin_key = false;
    let mut parsed_cli_hex: Option<[u8; 32]> = None;
    let mut key_source_count = 0usize;
    let mut parse_err: Option<String> = None;

    let mut i = 0usize;
    while i < raw_args.len() {
        if raw_args[i] == "--encryption-key-file" {
            if let Some(val) = raw_args.get(i + 1) {
                key_file_path = Some(val.clone());
                key_source_count += 1;
                i += 2;
            } else {
                parse_err.get_or_insert_with(|| "missing path after --encryption-key-file".into());
                i += 1;
            }
        } else if let Some(val) = raw_args[i].strip_prefix("--encryption-key-file=") {
            if val.is_empty() {
                parse_err.get_or_insert_with(|| "empty path in --encryption-key-file=".into());
            } else {
                key_file_path = Some(val.to_string());
                key_source_count += 1;
            }
            i += 1;
        } else if raw_args[i] == "--encryption-key-stdin" {
            use_stdin_key = true;
            key_source_count += 1;
            i += 1;
        } else if raw_args[i] == "--encryption-key-hex" {
            if i + 1 < raw_args.len() {
                let res = xchacha20::parse_key_hex_32(raw_args[i + 1].as_bytes())
                    .map_err(|e| format!("invalid encryption key: {e}"));
                // SAFETY: overwriting UTF-8 argument bytes with 0x00 keeps valid UTF-8 before drop.
                unsafe { xchacha20::zeroize_bytes(raw_args[i + 1].as_bytes_mut()) };
                match res {
                    Ok(k) => {
                        if let Some(ref mut old) = parsed_cli_hex {
                            xchacha20::zeroize_bytes(old);
                        }
                        parsed_cli_hex = Some(k);
                    }
                    Err(e) => {
                        parse_err.get_or_insert(e);
                    }
                }
                key_source_count += 1;
                i += 2;
            } else {
                parse_err.get_or_insert_with(|| "missing value after --encryption-key-hex".into());
                i += 1;
            }
        } else if raw_args[i].starts_with("--encryption-key-hex=") {
            let prefix_len = "--encryption-key-hex=".len();
            let res = xchacha20::parse_key_hex_32(&raw_args[i].as_bytes()[prefix_len..])
                .map_err(|e| format!("invalid encryption key: {e}"));
            // SAFETY: overwriting UTF-8 argument bytes with 0x00 keeps valid UTF-8 before drop.
            unsafe { xchacha20::zeroize_bytes(raw_args[i].as_bytes_mut()) };
            match res {
                Ok(k) => {
                    if let Some(ref mut old) = parsed_cli_hex {
                        xchacha20::zeroize_bytes(old);
                    }
                    parsed_cli_hex = Some(k);
                }
                Err(e) => {
                    parse_err.get_or_insert(e);
                }
            }
            key_source_count += 1;
            i += 1;
        } else {
            cleaned.push(raw_args[i].clone());
            i += 1;
        }
    }

    if let Some(e) = parse_err {
        if let Some(ref mut k) = parsed_cli_hex {
            xchacha20::zeroize_bytes(k);
        }
        return Err(e);
    }
    if key_source_count > 1 {
        if let Some(ref mut k) = parsed_cli_hex {
            xchacha20::zeroize_bytes(k);
        }
        return Err(
            "specify at most one of --encryption-key-file, --encryption-key-stdin, or --encryption-key-hex"
                .into(),
        );
    }

    let parsed = if let Some(path) = key_file_path {
        Some(read_key_hex_file(&path)?)
    } else if use_stdin_key {
        Some(read_key_hex_stdin()?)
    } else if let Some(k) = parsed_cli_hex {
        Some(k)
    } else {
        match env::var("TRAJECTDB_EDGE_KEY_HEX") {
            Ok(mut v) => {
                let res = {
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        Ok(None)
                    } else {
                        xchacha20::parse_key_hex_32(trimmed.as_bytes())
                            .map(Some)
                            .map_err(|e| format!("invalid TRAJECTDB_EDGE_KEY_HEX: {e}"))
                    }
                };
                // SAFETY: replacing UTF-8 bytes with zeros preserves UTF-8 validity before drop.
                unsafe { xchacha20::zeroize_bytes(v.as_bytes_mut()) };
                res?
            }
            Err(_) => None,
        }
    };

    Ok(ExtractedCliArgs {
        enc_key: parsed,
        args: cleaned,
        used_stdin_key: use_stdin_key,
    })
}

fn load_or_create(
    path: &str,
    use_wal: bool,
    enc_key: Option<&[u8; 32]>,
) -> Result<TrajectEdgeDb, String> {
    if let Some(key) = enc_key {
        if use_wal || TrajectEdgeDb::wal_path_for(path).exists() {
            TrajectEdgeDb::open_persistent_encrypted(path, *key)
                .map_err(|e| format!("failed to open encrypted persistent '{path}': {e}"))
        } else if Path::new(path).exists() {
            TrajectEdgeDb::open_encrypted(path, *key)
                .map_err(|e| format!("failed to open encrypted '{path}': {e}"))
        } else {
            let mut db = TrajectEdgeDb::new();
            db.set_encryption_key(*key)
                .map_err(|e| format!("failed to set encryption key for '{path}': {e}"))?;
            db.save_file(path)
                .map_err(|e| format!("failed to create encrypted '{path}': {e}"))?;
            Ok(db)
        }
    } else if use_wal || TrajectEdgeDb::wal_path_for(path).exists() {
        TrajectEdgeDb::open_persistent(path)
            .map_err(|e| format!("failed to open persistent '{path}': {e}"))
    } else if Path::new(path).exists() {
        TrajectEdgeDb::open_file(path).map_err(|e| format!("failed to open '{path}': {e}"))
    } else {
        let db = TrajectEdgeDb::new();
        db.save_file(path)
            .map_err(|e| format!("failed to create '{path}': {e}"))?;
        Ok(db)
    }
}

fn open_existing(path: &str, enc_key: Option<&[u8; 32]>) -> Result<TrajectEdgeDb, String> {
    if let Some(key) = enc_key {
        if TrajectEdgeDb::wal_path_for(path).exists() {
            TrajectEdgeDb::open_persistent_encrypted(path, *key)
                .map_err(|e| format!("failed to open encrypted persistent '{path}': {e}"))
        } else {
            TrajectEdgeDb::open_encrypted(path, *key)
                .map_err(|e| format!("failed to open encrypted '{path}': {e}"))
        }
    } else if TrajectEdgeDb::wal_path_for(path).exists() {
        TrajectEdgeDb::open_persistent(path)
            .map_err(|e| format!("failed to open persistent '{path}': {e}"))
    } else {
        TrajectEdgeDb::open_file(path).map_err(|e| format!("failed to open '{path}': {e}"))
    }
}

type NdjsonInput = BufReader<Box<dyn Read>>;

fn open_ndjson_input(path: &str) -> Result<NdjsonInput, String> {
    let input: Box<dyn Read> = if path == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(fs::File::open(path).map_err(|e| format!("failed to read '{path}': {e}"))?)
    };
    // Larger than the buffer of stdin, so that no input waits there unseen.
    Ok(BufReader::with_capacity(1 << 20, input))
}

/// Read one line without its line end into `buf`. Returns `None` at the end of the input.
fn read_ndjson_line<'a>(
    reader: &mut impl BufRead,
    buf: &'a mut Vec<u8>,
    line_no: usize,
    limit: usize,
) -> Result<Option<&'a str>, String> {
    buf.clear();
    let read = reader
        .take(limit as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|e| format!("read error at line {line_no}: {e}"))?;
    if read == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.len() > limit {
        return Err(format!("line {line_no} exceeds {limit} bytes"));
    }
    std::str::from_utf8(buf)
        .map(Some)
        .map_err(|e| format!("line {line_no} is not valid UTF-8: {e}"))
}

/// Read the whole input of an import without `--wal`.
fn read_ndjson_input(
    reader: &mut impl BufRead,
    line_limit: usize,
    total_limit: usize,
) -> Result<String, String> {
    let mut content = String::new();
    let mut buf = Vec::new();
    let mut line_no = 1;
    while let Some(line) = read_ndjson_line(reader, &mut buf, line_no, line_limit)? {
        // Include each appended newline in the aggregate input cap.
        if content
            .len()
            .saturating_add(line.len())
            .saturating_add(1)
            > total_limit
        {
            return Err(format!(
                "input exceeds {total_limit} bytes; use --wal to ingest a larger input"
            ));
        }
        content.push_str(line);
        content.push('\n');
        line_no += 1;
    }
    Ok(content)
}

/// Store each input line as it arrives. Whenever the next line has not arrived yet, and at least
/// every 1,000 lines, the WAL is synced. `stored` counts the spans, also when an error is returned.
fn stream_ndjson_to_wal(
    db: &mut TrajectEdgeDb,
    reader: &mut NdjsonInput,
    stored: &mut usize,
) -> Result<(), String> {
    let mut buf = Vec::new();
    let mut line_no = 1;
    while let Some(line) = read_ndjson_line(reader, &mut buf, line_no, MAX_EDGE_SNAPSHOT_BYTES)? {
        *stored += db
            .import_spans_ndjson(line)
            .map_err(|e| format!("line {line_no}: {e}"))?;
        if line_no % 1_000 == 0 || !reader.buffer().contains(&b'\n') {
            db.sync_wal().map_err(|e| format!("wal sync error: {e}"))?;
        }
        line_no += 1;
    }
    Ok(())
}

fn run_benchmark(turns: usize, num_vectors: usize, dim: usize) {
    let mut db = TrajectEdgeDb::new();

    // 1. Multi-turn Merkle-DAG conversation benchmark
    let t0 = Instant::now();
    let sys = "You are a local-AI autonomous coding & robotics assistant running offline on edge hardware. ".repeat(12);
    let mut convo = vec![("system".to_string(), sys)];
    let mut raw_json_bytes: usize = 0;
    for t in 1..=turns {
        convo.push((
            "user".to_string(),
            format!("Turn {t}: summarize sensor telemetry and diagnose actuator thermal drift."),
        ));
        convo.push((
            "assistant".to_string(),
            format!("Turn {t}: actuator temperatures nominal; torque reserve at 82%."),
        ));
        for (r, c) in &convo {
            raw_json_bytes += r.len() + c.len() + 24;
        }
        db.ingest_messages(
            "bench-trace-1",
            &convo,
            EdgeSpanMeta {
                model: Some("local-3b-q4".into()),
                latency_ms: 28.0,
                input_tokens: (t * 96) as u64,
                output_tokens: 32,
                cost_usd: 0.0,
                ..Default::default()
            },
        )
        .expect("benchmark ingest_messages");
    }
    let merkle_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // 2. Repeated tool output + FastCDC shifted doc benchmark
    let mut doc = String::new();
    for i in 0..256 {
        doc.push_str(&format!(
            "line-{i:04}: telemetry_frame_calibration_matrix_coeff=0.{i:04}\n"
        ));
    }
    let mut shifted_doc = String::from("PREFIX_SHIFT_HEADER_99B_");
    shifted_doc.push_str(&doc);
    db.put_blob(doc.as_bytes()).expect("benchmark put_blob");
    db.put_blob(shifted_doc.as_bytes()).expect("benchmark put_blob");
    for i in 0..20 {
        let _ = db.ingest_span(EdgeSpan {
            trace_id: "bench-tools".into(),
            name: "read_calib".into(),
            kind: "tool".into(),
            tool_name: Some("fs_read".into()),
            tool_result: Some(doc.clone()),
            latency_ms: 2.5,
            timestamp_ms: 1000 + i,
            ..Default::default()
        });
    }

    // 3. Compact SQ8 + 1-bit sign sketch vector index benchmark
    let t1 = Instant::now();
    let mut query_vec = vec![0.0f32; dim];
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..num_vectors {
        let mut v = Vec::with_capacity(dim);
        for _ in 0..dim {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let val = (((rng >> 40) as f32) / ((1u32 << 24) as f32)) * 2.0 - 1.0;
            v.push(val);
        }
        if i == 0 {
            query_vec.clone_from(&v);
        }
        let text = if i % 10 == 0 {
            format!("battery thermal safety calibration doc {i}")
        } else {
            format!("local edge knowledge item {i}")
        };
        let _ = db.upsert_vector(&format!("v{i}"), "kb", &v, Some(&text), BTreeMap::new());
    }
    let vec_insert_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let vhits = db.search_vectors(&query_vec, Some("kb"), 10);
    let vec_search_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let hhits = db.hybrid_search("battery thermal safety", Some(&query_vec), Some("kb"), 10);
    let hybrid_ms = t3.elapsed().as_secs_f64() * 1000.0;

    // 4. Smooth robotics sensor ring (200 frames x 16 channels)
    for step in 0..200u64 {
        let mut vals = vec![9.81f32; 16];
        vals[0] = 1.0 + (step as f32) * 0.002;
        db.ingest_sensor_frame("ep-bench", step + 1, "imu16", vals)
            .expect("benchmark ingest_sensor_frame");
    }

    // 5. SQL aggregation + snapshot roundtrip
    let t4 = Instant::now();
    let _sql = db
        .query_sql("SELECT kind, COUNT(*), AVG(latency_ms) FROM spans GROUP BY kind")
        .unwrap();
    let sql_ms = t4.elapsed().as_secs_f64() * 1000.0;

    let t5 = Instant::now();
    let snap = db.to_bytes().unwrap();
    let save_ms = t5.elapsed().as_secs_f64() * 1000.0;

    let t6 = Instant::now();
    let _restored = TrajectEdgeDb::from_bytes(&snap).unwrap();
    let load_ms = t6.elapsed().as_secs_f64() * 1000.0;

    let st = db.stats();
    let mut out = BTreeMap::new();
    out.insert("turns".into(), JsonValue::Int(turns as i64));
    out.insert("vectors".into(), JsonValue::Int(num_vectors as i64));
    out.insert("dim".into(), JsonValue::Int(dim as i64));
    out.insert("raw_convo_json_bytes".into(), JsonValue::Int(raw_json_bytes as i64));
    out.insert("snapshot_bytes".into(), JsonValue::Int(snap.len() as i64));
    out.insert(
        "merkle_dedup_ratio".into(),
        JsonValue::Float(st.kv_cache.compression_dedup_ratio),
    );
    out.insert(
        "universal_dedup_ratio".into(),
        JsonValue::Float(st.dedup.dedup_ratio),
    );
    out.insert("merkle_ingest_ms".into(), JsonValue::Float(merkle_ms));
    out.insert("vec_insert_ms".into(), JsonValue::Float(vec_insert_ms));
    out.insert("vec_search_ms".into(), JsonValue::Float(vec_search_ms));
    out.insert("vec_top1_id".into(), JsonValue::String(vhits.first().map_or(String::new(), |h| h.id.clone())));
    out.insert("hybrid_search_ms".into(), JsonValue::Float(hybrid_ms));
    out.insert("hybrid_hits".into(), JsonValue::Int(hhits.len() as i64));
    out.insert("sql_agg_ms".into(), JsonValue::Float(sql_ms));
    out.insert("snapshot_save_ms".into(), JsonValue::Float(save_ms));
    out.insert("snapshot_load_ms".into(), JsonValue::Float(load_ms));
    out.insert("stats".into(), edge_stats_to_json(&st));
    println!("{}", JsonValue::Object(out).to_pretty_string());
}

fn run_compaction_demo() -> Result<(), String> {
    let mut db = TrajectEdgeDb::new();
    let tid = "demo-compaction-trace";
    let ten = "default";
    let t0 = db
        .record_compaction_turn(
            tid,
            ten,
            None,
            "system",
            "You are a pure-Rust agent. NEVER modify Cargo.toml or Cargo.lock.",
            None,
        )
        .map_err(|e| e.to_string())?;
    let t1 = db
        .record_compaction_turn(
            tid,
            ten,
            Some(t0),
            "user",
            "Investigate E0597 in src/storage/wal.rs at timeout 500ms against https://api.trajectdb.dev/v1/ingest.",
            None,
        )
        .map_err(|e| e.to_string())?;
    let t2 = db
        .record_compaction_turn(
            tid,
            ten,
            Some(t1),
            "tool",
            "WalCommitError in wal_commit_frame at 0x8000_0000.",
            Some("fs_read"),
        )
        .map_err(|e| e.to_string())?;
    let s1 = db
        .record_compaction_turn(
            tid,
            ten,
            Some(t0),
            "system",
            "[Summary 1] Investigated src/storage/wal.rs and wal_commit_frame (500ms).",
            None,
        )
        .map_err(|e| e.to_string())?;
    let t3 = db
        .record_compaction_turn(
            tid,
            ten,
            Some(s1),
            "assistant",
            "Applied fix and verified all tests.",
            None,
        )
        .map_err(|e| e.to_string())?;
    db.record_compaction_edge(EdgeCompactionRecord::new(
        tid,
        ten,
        1,
        t2,
        vec![t1, t2],
        s1,
        Some(t3),
        1200,
        240,
        1_700_000_000,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .map_err(|e| e.to_string())?;

    let llm = json::parse(
        &db.rehydrate_compaction_json(tid, "exact_llm")
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let lossless = json::parse(
        &db.rehydrate_compaction_json(tid, "full_lossless")
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let analysis = json::parse(
        &db.analyze_compaction_json(tid)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let delta = db
        .export_compaction_sync_delta()
        .map_err(|e| e.to_string())?;
    let mut peer = TrajectEdgeDb::new();
    let merged = peer
        .apply_compaction_sync_delta(&delta)
        .map_err(|e| e.to_string())?;
    let roots_match = db.compaction_prolly_root_hash() == peer.compaction_prolly_root_hash();

    let mut out = BTreeMap::new();
    out.insert("demo".into(), JsonValue::String("compaction-demo".into()));
    out.insert(
        "prolly_root_hash".into(),
        JsonValue::String(hex_encode(&db.compaction_prolly_root_hash())),
    );
    out.insert("sync_delta_bytes".into(), JsonValue::Int(delta.len() as i64));
    out.insert("peer_merged_items".into(), JsonValue::Int(merged as i64));
    out.insert("peer_roots_match".into(), JsonValue::Bool(roots_match));
    out.insert("exact_llm".into(), llm);
    out.insert("full_lossless".into(), lossless);
    out.insert("analysis".into(), analysis);
    println!("{}", JsonValue::Object(out).to_pretty_string());
    Ok(())
}

fn run_flight_recorder_demo(enc_key: Option<&[u8; 32]>) -> Result<(), String> {
    let mut db = TrajectEdgeDb::new();
    let demo_key = enc_key.copied().unwrap_or([0x42u8; 32]);
    db.set_encryption_key(demo_key)
        .map_err(|e| e.to_string())?;
    db.configure_flight_recorder(256 * 1024, 15_000)
        .map_err(|e| e.to_string())?;

    let policy = r#"{"policy_id":"veh-shadow-demo","version":1,"fleet_id":"fleet-demo","vehicle_or_node_id":"vin-demo-01","rules":[{"rule_id":"p0_human_steer_override","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,"cooldown_ms":250,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.5}},{"rule_id":"p2_shadow_divergence","priority":2,"pre_trigger_ms":1500,"post_trigger_ms":500,"cooldown_ms":250,"max_clips_per_hour":60,"condition":{"type":"shadow_policy_divergence","min_l2":0.35,"consecutive_frames":3}}]}"#;
    let deployed = json::parse(
        &db.deploy_flight_trigger_policy_json(policy)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let frames = [
        r#"{"timestamp_ms":1000,"modality":"camera:0","payload_text":"cam0_pre_frame_0","metrics":{"ego_speed_mps":22.0}}"#,
        r#"{"timestamp_ms":1200,"modality":"shadow_policy_output","payload_text":"shadow_1","metrics":{"shadow_l2_divergence":0.41}}"#,
        r#"{"timestamp_ms":1300,"modality":"shadow_policy_output","payload_text":"shadow_2","metrics":{"shadow_l2_divergence":0.44}}"#,
        r#"{"timestamp_ms":1400,"modality":"shadow_policy_output","payload_text":"shadow_3","metrics":{"shadow_l2_divergence":0.48}}"#,
        r#"{"timestamp_ms":2100,"modality":"camera:0","payload_text":"cam0_post_shadow"}"#,
        r#"{"timestamp_ms":3000,"modality":"can_bus","payload_text":"human_override","metrics":{"steering_override":6.8}}"#,
        r#"{"timestamp_ms":3600,"modality":"camera:0","payload_text":"cam0_post_override"}"#,
    ];
    let mut fired = 0i64;
    for f in frames {
        let ev = json::parse(
            &db.flight_ingest_frame_json(f)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        fired += ev
            .get("triggered_count")
            .and_then(JsonValue::as_i64)
            .unwrap_or(0);
    }
    let flushed = db.flight_flush_clips().map_err(|e| e.to_string())?;
    let batch = json::parse(
        &db.flight_drain_upload_batch_json(1024 * 1024)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let mut acked = 0i64;
    if let Some(clips) = batch.get("clips").and_then(JsonValue::as_array) {
        for c in clips {
            if let Some(cid) = c.get("clip_id").and_then(JsonValue::as_str)
                && db.flight_ack_clip(cid).map_err(|e| e.to_string())?
            {
                acked += 1;
            }
        }
    }
    let stats = json::parse(&db.flight_recorder_stats_json()).map_err(|e| e.to_string())?;

    let mut out = BTreeMap::new();
    out.insert(
        "demo".into(),
        JsonValue::String("flight-recorder-demo".into()),
    );
    out.insert("policy".into(), deployed);
    out.insert("triggers_fired".into(), JsonValue::Int(fired));
    out.insert("flushed_clips".into(), JsonValue::Int(flushed as i64));
    out.insert("acked_clips".into(), JsonValue::Int(acked));
    out.insert("batch".into(), batch);
    out.insert("stats".into(), stats);
    println!("{}", JsonValue::Object(out).to_pretty_string());
    Ok(())
}

fn main() {
    let mut raw_args: Vec<String> = env::args().collect();
    let ExtractedCliArgs {
        mut enc_key,
        args,
        used_stdin_key,
    } = match extract_encryption_key(&mut raw_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            process::exit(1);
        }
    };
    drop(raw_args);
    if args.len() < 2 {
        if let Some(ref mut k) = enc_key {
            xchacha20::zeroize_bytes(k);
        }
        print_usage();
        process::exit(1);
    }

    let exit_code = run_cli(&args, enc_key.as_ref(), used_stdin_key);
    if let Some(ref mut k) = enc_key {
        xchacha20::zeroize_bytes(k);
    }
    if exit_code != 0 {
        process::exit(exit_code);
    }
}

fn run_cli(args: &[String], enc_key: Option<&[u8; 32]>, used_stdin_key: bool) -> i32 {
    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "-V" | "--version" | "version" => {
            println!("trajectdb-edge {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "open" => {
            if !(args.len() == 3 || args.len() == 4) {
                eprintln!("usage: trajectdb-edge open [--wal] <file.tedge>");
                return 1;
            }
            let (use_wal, path_arg) = match (args.get(2).map(String::as_str), args.get(3).map(String::as_str)) {
                (Some("--wal"), Some(p)) => (true, p),
                (Some(p), Some("--wal")) => (true, p),
                (Some(p), None) if p != "--wal" => (false, p),
                _ => {
                    eprintln!("usage: trajectdb-edge open [--wal] <file.tedge>");
                    return 1;
                }
            };
            match load_or_create(path_arg, use_wal, enc_key) {
                Ok(db) => {
                    let mut m = BTreeMap::new();
                    m.insert("encrypted".into(), JsonValue::Bool(db.is_encrypted()));
                    m.insert("stats".into(), edge_stats_to_json(&db.stats()));
                    m.insert("wal".into(), db.wal_stats().to_json());
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "stats" | "info" => {
            if args.len() != 3 {
                eprintln!("usage: trajectdb-edge stats|info <file.tedge>");
                return 1;
            }
            let file_bytes = fs::metadata(&args[2]).map(|m| m.len()).unwrap_or(0);
            let wal_bytes = fs::metadata(TrajectEdgeDb::wal_path_for(&args[2]))
                .map(|m| m.len())
                .unwrap_or(0);
            match open_existing(&args[2], enc_key) {
                Ok(db) => {
                    let mut m = BTreeMap::new();
                    m.insert("path".into(), JsonValue::String(args[2].clone()));
                    m.insert("encrypted".into(), JsonValue::Bool(db.is_encrypted()));
                    m.insert("file_bytes".into(), JsonValue::Int(file_bytes as i64));
                    m.insert("wal_bytes".into(), JsonValue::Int(wal_bytes as i64));
                    m.insert("wal".into(), db.wal_stats().to_json());
                    m.insert("stats".into(), edge_stats_to_json(&db.stats()));
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "checkpoint" => {
            if args.len() != 3 {
                eprintln!("usage: trajectdb-edge checkpoint <file.tedge>");
                return 1;
            }
            // A persistent open creates a missing database, so a mistyped path would look like
            // a successful checkpoint.
            let snapshot = Path::new(&args[2]);
            match snapshot.try_exists().and_then(|found| {
                Ok(found || TrajectEdgeDb::wal_path_for(snapshot).try_exists()?)
            }) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!(
                        "error opening '{}': no such database (neither the .tedge file nor its .wal exists)",
                        args[2]
                    );
                    return 1;
                }
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    return 1;
                }
            }
            let open_res = match enc_key {
                Some(k) => TrajectEdgeDb::open_persistent_encrypted(&args[2], *k),
                None => TrajectEdgeDb::open_persistent(&args[2]),
            };
            let mut db = match open_res {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    return 1;
                }
            };
            let recovered = db.wal_stats().recovered_frames;
            let truncated = db.wal_stats().truncated_tail_bytes;
            match db.checkpoint() {
                Ok(rep) => {
                    let mut m = match rep.to_json() {
                        JsonValue::Object(o) => o,
                        _ => BTreeMap::new(),
                    };
                    m.insert("encrypted".into(), JsonValue::Bool(db.is_encrypted()));
                    m.insert("recovered_frames".into(), JsonValue::Int(recovered as i64));
                    m.insert("truncated_tail_bytes".into(), JsonValue::Int(truncated as i64));
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("checkpoint error: {e}");
                    1
                }
            }
        }
        "sync-manifest" => {
            if args.len() != 3 {
                eprintln!("usage: trajectdb-edge sync-manifest <file.tedge>");
                return 1;
            }
            match open_existing(&args[2], enc_key) {
                Ok(db) => {
                    println!("{}", db.sync_manifest().to_json().to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "prolly-summary" => {
            if args.len() != 3 {
                eprintln!("usage: trajectdb-edge prolly-summary <file.tedge>");
                return 1;
            }
            match open_existing(&args[2], enc_key) {
                Ok(db) => {
                    println!("{}", db.prolly_sync_summary().to_json().to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "query" => {
            if args.len() != 4 {
                eprintln!("usage: trajectdb-edge query <file.tedge> \"<SQL>\"");
                return 1;
            }
            let db = match open_existing(&args[2], enc_key) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    return 1;
                }
            };
            match db.query_sql(&args[3]) {
                Ok(qr) => {
                    let mut m = BTreeMap::new();
                    m.insert(
                        "columns".into(),
                        JsonValue::Array(qr.columns.into_iter().map(JsonValue::String).collect()),
                    );
                    let cnt = qr.rows.len();
                    m.insert(
                        "rows".into(),
                        JsonValue::Array(qr.rows.into_iter().map(JsonValue::Array).collect()),
                    );
                    m.insert("row_count".into(), JsonValue::Int(cnt as i64));
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                    0
                }
                Err(e) => {
                    eprintln!("query error: {e}");
                    1
                }
            }
        }
        "ingest-ndjson" => {
            let mut use_wal = false;
            let mut positional = Vec::new();
            for a in &args[2..] {
                if a == "--wal" {
                    use_wal = true;
                } else if a.starts_with('-') && a != "-" {
                    eprintln!("error: unknown option {a}");
                    eprintln!("usage: trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->");
                    return 1;
                } else {
                    positional.push(a.as_str());
                }
            }
            if positional.len() < 2 {
                eprintln!("usage: trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->");
                return 1;
            }
            if positional.len() > 2 {
                eprintln!("error: ingest-ndjson takes one input file, unexpected argument {}", positional[2]);
                eprintln!("usage: trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->");
                return 1;
            }
            let db_path = positional[0];
            let input_path = positional[1];
            if db_path == "-" {
                eprintln!("error: database path cannot be '-'");
                eprintln!("usage: trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->");
                return 1;
            }
            if input_path == "-" && used_stdin_key {
                eprintln!(
                    "error: cannot read both encryption key (--encryption-key-stdin) and NDJSON ('-') from stdin; use --encryption-key-file"
                );
                return 1;
            }
            // Open the input first, so that a missing file does not create an empty database.
            let mut input = match open_ndjson_input(input_path) {
                Ok(input) => input,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            // Without --wal the database is opened only after the whole input was read.
            let content = if use_wal {
                String::new()
            } else {
                match read_ndjson_input(&mut input, MAX_EDGE_SNAPSHOT_BYTES, MAX_EDGE_SNAPSHOT_BYTES) {
                    Ok(content) => content,
                    Err(e) => {
                        eprintln!("ingest error: {e}");
                        return 1;
                    }
                }
            };
            let mut db = match load_or_create(db_path, use_wal, enc_key) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            let imported = if use_wal {
                let mut stored = 0;
                let streamed = stream_ndjson_to_wal(&mut db, &mut input, &mut stored);
                match (streamed, db.sync_wal()) {
                    (Ok(()), Ok(())) => Ok(stored),
                    (Err(e), Ok(())) => {
                        Err(format!("{e} ({stored} spans were stored before the error)"))
                    }
                    (streamed, Err(sync)) => {
                        let first = streamed.err().map(|e| format!("{e}; ")).unwrap_or_default();
                        Err(format!(
                            "{first}wal sync error: {sync} ({stored} spans were written, but may not survive a power loss)"
                        ))
                    }
                }
            } else {
                // An existing WAL file must not receive the lines before a bad one.
                db.enable_wal(false);
                db.import_spans_ndjson(&content).map_err(|e| e.to_string())
            };
            match imported {
                Ok(count) => {
                    if use_wal {
                        let mut m = BTreeMap::new();
                        m.insert("ingested".into(), JsonValue::Int(count as i64));
                        m.insert("encrypted".into(), JsonValue::Bool(db.is_encrypted()));
                        m.insert("wal".into(), db.wal_stats().to_json());
                        m.insert(
                            "dedup_ratio".into(),
                            JsonValue::Float(db.dedup_stats().dedup_ratio),
                        );
                        println!("{}", JsonValue::Object(m).to_canonical_string());
                        0
                    } else {
                        let saved = if db.wal_stats().persistent_file {
                            db.checkpoint().map(|report| report.snapshot_bytes)
                        } else {
                            db.save_file(db_path)
                        };
                        match saved {
                            Ok(written) => {
                                let mut m = BTreeMap::new();
                                m.insert("ingested".into(), JsonValue::Int(count as i64));
                                m.insert("encrypted".into(), JsonValue::Bool(db.is_encrypted()));
                                m.insert("snapshot_bytes".into(), JsonValue::Int(written as i64));
                                m.insert(
                                    "dedup_ratio".into(),
                                    JsonValue::Float(db.dedup_stats().dedup_ratio),
                                );
                                println!("{}", JsonValue::Object(m).to_canonical_string());
                                0
                            }
                            Err(e) => {
                                eprintln!("save error: {e}");
                                1
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("ingest error: {e}");
                    1
                }
            }
        }
        "export-ndjson" | "export" => {
            if !(args.len() == 3 || args.len() == 4) {
                eprintln!("usage: trajectdb-edge export-ndjson|export <file.tedge> [output.ndjson]");
                return 1;
            }
            let db = match open_existing(&args[2], enc_key) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    return 1;
                }
            };
            let ndjson = db.export_spans_ndjson();
            if args.len() >= 4 {
                if let Err(e) = fs::write(&args[3], &ndjson) {
                    eprintln!("failed to write '{}': {e}", args[3]);
                    return 1;
                }
            } else if !ndjson.is_empty() {
                println!("{ndjson}");
            }
            0
        }
        "compaction-demo" => match run_compaction_demo() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("compaction-demo error: {e}");
                1
            }
        },
        "flight-recorder-demo" => match run_flight_recorder_demo(enc_key) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("flight-recorder-demo error: {e}");
                1
            }
        },
        "benchmark" => {
            let turns = args
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let vectors = args
                .get(3)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1000);
            let dim = args
                .get(4)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(128);
            run_benchmark(turns, vectors, dim);
            0
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            print_usage();
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ndjson_line_reader_refuses_a_line_over_the_limit() {
        let input = format!("{{}}\n{}\n", "x".repeat(17));
        let mut reader = input.as_bytes();
        let mut line = Vec::new();
        assert_eq!(read_ndjson_line(&mut reader, &mut line, 1, 16).unwrap(), Some("{}"));
        let err = read_ndjson_line(&mut reader, &mut line, 2, 16).unwrap_err();
        assert!(err.contains("line 2") && err.contains("16 bytes"), "{err}");

        let full = "x".repeat(16);
        let mut reader = full.as_bytes();
        assert_eq!(
            read_ndjson_line(&mut reader, &mut line, 1, 16).unwrap(),
            Some(full.as_str())
        );
        assert_eq!(read_ndjson_line(&mut reader, &mut line, 2, 16).unwrap(), None);

        let short_lines = b"{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n";
        let err = read_ndjson_input(&mut &short_lines[..], 16, 20).unwrap_err();
        assert!(err.contains("20 bytes") && err.contains("--wal"), "{err}");
        assert_eq!(
            read_ndjson_input(&mut &short_lines[..], 16, 24).unwrap().as_bytes(),
            short_lines
        );

        // The separator bytes count toward the total cap as well as line data.
        let two_lines = b"123\n456\n";
        let err = read_ndjson_input(&mut &two_lines[..], 16, 7).unwrap_err();
        assert!(err.contains("7 bytes") && err.contains("--wal"), "{err}");
        assert_eq!(
            read_ndjson_input(&mut &two_lines[..], 16, 8).unwrap().as_bytes(),
            two_lines
        );

        let err = read_ndjson_line(&mut &b"\xff\n"[..], &mut line, 3, 16).unwrap_err();
        assert!(err.contains("line 3") && err.contains("UTF-8"), "{err}");
    }
}
