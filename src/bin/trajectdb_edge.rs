//! Ultra-compact standalone CLI for `TrajectEdgeDb` (`trajectdb-edge`).
//! Compiles with ZERO external crates (`--no-default-features --features edge --profile edge`)
//! for Raspberry Pi, Jetson, robotics, laptops, and containers.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::edge::{EdgeSpan, EdgeSpanMeta, TrajectEdgeDb};
use trajectdb::edge_abi::edge_stats_to_json;

fn print_usage() {
    eprintln!(
        "trajectdb-edge {} — ultra-compact local-AI database CLI (zero external dependencies)\n\
         \n\
         USAGE:\n\
           trajectdb-edge open [--wal] <file.tedge>\n\
           trajectdb-edge query <file.tedge> \"<SQL>\"\n\
           trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->\n\
           trajectdb-edge export-ndjson <file.tedge> [output.ndjson]\n\
           trajectdb-edge checkpoint <file.tedge>\n\
           trajectdb-edge sync-manifest <file.tedge>\n\
           trajectdb-edge stats <file.tedge>\n\
           trajectdb-edge benchmark [turns] [vectors] [dim]\n\
           trajectdb-edge --version",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_or_create(path: &str, use_wal: bool) -> Result<TrajectEdgeDb, String> {
    if use_wal || TrajectEdgeDb::wal_path_for(path).exists() {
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

fn open_existing(path: &str) -> Result<TrajectEdgeDb, String> {
    if TrajectEdgeDb::wal_path_for(path).exists() {
        TrajectEdgeDb::open_persistent(path)
            .map_err(|e| format!("failed to open persistent '{path}': {e}"))
    } else {
        TrajectEdgeDb::open_file(path).map_err(|e| format!("failed to open '{path}': {e}"))
    }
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
        );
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
    db.put_blob(doc.as_bytes());
    db.put_blob(shifted_doc.as_bytes());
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
        db.ingest_sensor_frame("ep-bench", step + 1, "imu16", vals);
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

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(1);
    }

    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
        }
        "-V" | "--version" | "version" => {
            println!("trajectdb-edge {}", env!("CARGO_PKG_VERSION"));
        }
        "open" => {
            let (use_wal, path_arg) = match (args.get(2).map(String::as_str), args.get(3).map(String::as_str)) {
                (Some("--wal"), Some(p)) => (true, p),
                (Some(p), Some("--wal")) => (true, p),
                (Some(p), None) if p != "--wal" => (false, p),
                _ => {
                    eprintln!("usage: trajectdb-edge open [--wal] <file.tedge>");
                    process::exit(1);
                }
            };
            match load_or_create(path_arg, use_wal) {
                Ok(db) => {
                    let mut m = BTreeMap::new();
                    m.insert("stats".into(), edge_stats_to_json(&db.stats()));
                    m.insert("wal".into(), db.wal_stats().to_json());
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(1);
                }
            }
        }
        "stats" => {
            if args.len() < 3 {
                eprintln!("usage: trajectdb-edge stats <file.tedge>");
                process::exit(1);
            }
            let file_bytes = fs::metadata(&args[2]).map(|m| m.len()).unwrap_or(0);
            let wal_bytes = fs::metadata(TrajectEdgeDb::wal_path_for(&args[2]))
                .map(|m| m.len())
                .unwrap_or(0);
            match open_existing(&args[2]) {
                Ok(db) => {
                    let mut m = BTreeMap::new();
                    m.insert("path".into(), JsonValue::String(args[2].clone()));
                    m.insert("file_bytes".into(), JsonValue::Int(file_bytes as i64));
                    m.insert("wal_bytes".into(), JsonValue::Int(wal_bytes as i64));
                    m.insert("wal".into(), db.wal_stats().to_json());
                    m.insert("stats".into(), edge_stats_to_json(&db.stats()));
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(1);
                }
            }
        }
        "checkpoint" => {
            if args.len() < 3 {
                eprintln!("usage: trajectdb-edge checkpoint <file.tedge>");
                process::exit(1);
            }
            let mut db = match TrajectEdgeDb::open_persistent(&args[2]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    process::exit(1);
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
                    m.insert("recovered_frames".into(), JsonValue::Int(recovered as i64));
                    m.insert("truncated_tail_bytes".into(), JsonValue::Int(truncated as i64));
                    println!("{}", JsonValue::Object(m).to_pretty_string());
                }
                Err(e) => {
                    eprintln!("checkpoint error: {e}");
                    process::exit(1);
                }
            }
        }
        "sync-manifest" => {
            if args.len() < 3 {
                eprintln!("usage: trajectdb-edge sync-manifest <file.tedge>");
                process::exit(1);
            }
            match open_existing(&args[2]) {
                Ok(db) => {
                    println!("{}", db.sync_manifest().to_json().to_pretty_string());
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(1);
                }
            }
        }
        "query" => {
            if args.len() < 4 {
                eprintln!("usage: trajectdb-edge query <file.tedge> \"<SQL>\"");
                process::exit(1);
            }
            let db = match open_existing(&args[2]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    process::exit(1);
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
                }
                Err(e) => {
                    eprintln!("query error: {e}");
                    process::exit(1);
                }
            }
        }
        "ingest-ndjson" => {
            let mut use_wal = false;
            let mut positional = Vec::new();
            for a in &args[2..] {
                if a == "--wal" {
                    use_wal = true;
                } else {
                    positional.push(a.as_str());
                }
            }
            if positional.len() < 2 {
                eprintln!("usage: trajectdb-edge ingest-ndjson [--wal] <file.tedge> <input.ndjson | ->");
                process::exit(1);
            }
            let db_path = positional[0];
            let input_path = positional[1];
            let mut db = match load_or_create(db_path, use_wal) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: {e}");
                    process::exit(1);
                }
            };
            let content = if input_path == "-" {
                let mut buf = String::new();
                if let Err(e) = io::stdin().read_to_string(&mut buf) {
                    eprintln!("stdin read error: {e}");
                    process::exit(1);
                }
                buf
            } else {
                match fs::read_to_string(input_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("failed to read '{input_path}': {e}");
                        process::exit(1);
                    }
                }
            };
            match db.import_spans_ndjson(&content) {
                Ok(count) => {
                    if use_wal {
                        if let Err(e) = db.sync_wal() {
                            eprintln!("wal sync error: {e}");
                            process::exit(1);
                        }
                        let mut m = BTreeMap::new();
                        m.insert("ingested".into(), JsonValue::Int(count as i64));
                        m.insert("wal".into(), db.wal_stats().to_json());
                        m.insert(
                            "dedup_ratio".into(),
                            JsonValue::Float(db.dedup_stats().dedup_ratio),
                        );
                        println!("{}", JsonValue::Object(m).to_canonical_string());
                    } else {
                        match db.save_file(db_path) {
                            Ok(written) => {
                                let mut m = BTreeMap::new();
                                m.insert("ingested".into(), JsonValue::Int(count as i64));
                                m.insert("snapshot_bytes".into(), JsonValue::Int(written as i64));
                                m.insert(
                                    "dedup_ratio".into(),
                                    JsonValue::Float(db.dedup_stats().dedup_ratio),
                                );
                                println!("{}", JsonValue::Object(m).to_canonical_string());
                            }
                            Err(e) => {
                                eprintln!("save error: {e}");
                                process::exit(1);
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("ingest error: {e}");
                    process::exit(1);
                }
            }
        }
        "export-ndjson" => {
            if args.len() < 3 {
                eprintln!("usage: trajectdb-edge export-ndjson <file.tedge> [output.ndjson]");
                process::exit(1);
            }
            let db = match open_existing(&args[2]) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error opening '{}': {e}", args[2]);
                    process::exit(1);
                }
            };
            let ndjson = db.export_spans_ndjson();
            if args.len() >= 4 {
                if let Err(e) = fs::write(&args[3], &ndjson) {
                    eprintln!("failed to write '{}': {e}", args[3]);
                    process::exit(1);
                }
            } else if !ndjson.is_empty() {
                println!("{ndjson}");
            }
        }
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
        }
        other => {
            eprintln!("unknown subcommand '{other}'");
            print_usage();
            process::exit(1);
        }
    }
}
