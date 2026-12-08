//! Reproducible Release Benchmark for TrajectDB v1.11.0 Track 6:
//! **Zero-ETL External Iceberg v2 & Parquet Lakehouse Federation** (500,000 rows × 20 columns).
//!
//! Benchmarks & Exact Parity Gates:
//! 1. **500,000-row × 20-column Hive-Partitioned Parquet Lake** (10 partitions × 50,000 rows,
//!    10 row groups × 5,000 rows per file = 100 row groups total):
//!    - Full unpruned 20-column scan (baseline `rows/s` & `bytes_read`)
//!    - Strict 2-column `ProjectionMask::roots` scan across all 500k rows
//!    - Partition-pruned + Row-Group Min/Max-pruned + 2-column projected scan (`dt` + `id` range)
//!      measuring pruning speedup vs full scan, `bytes_read` reduction, and exact row parity!
//! 2. **500,000-row × 20-column Apache Iceberg Format v2 Table** (50 row groups × 10,000 rows,
//!    explicit `PARQUET:field_id` schema, active Position Delete File `content=1` + active
//!    Equality Delete File `content=2`):
//!    - Full unpruned Iceberg v2 scan with Position + Equality Deletes applied
//!    - Row-group-pruned + 2-column projected Iceberg v2 scan (excluding equality-delete key col)
//!      measuring pruning speedup vs full Iceberg v2 scan and asserting 100% delete accuracy!
//!
//! Usage:
//!   cargo run --locked --release --example bench_v111_external_lake_federation

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use arrow_array::builder::{BooleanBuilder, Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::{ArrowWriter, PARQUET_FIELD_ID_META_KEY};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties, WriterVersion};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::external_lake::{
    ExternalAccessPolicy, ExternalIcebergScanner, ExternalParquetScanner, ExternalPredicate,
    ExternalScanOptions, ExternalTimeTravel,
};
use trajectdb::storage::iceberg::{
    export_iceberg_v2_local, write_iceberg_v2_equality_deletes_local,
    write_iceberg_v2_position_deletes_local, IcebergPositionDelete,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_bench_v111_{prefix}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn build_20col_schema(with_iceberg_field_ids: bool) -> Arc<Schema> {
    let mk = |fid: i32, name: &str, dt: DataType| -> Field {
        let field = Field::new(name, dt, false);
        if with_iceberg_field_ids {
            let mut m = HashMap::new();
            m.insert(PARQUET_FIELD_ID_META_KEY.to_string(), fid.to_string());
            field.with_metadata(m)
        } else {
            field
        }
    };
    let mut fields = vec![
        mk(1, "id", DataType::Int64),
        mk(2, "trace_id", DataType::Utf8),
        mk(3, "score", DataType::Float64),
        mk(4, "passed", DataType::Boolean),
        mk(5, "latency_ms", DataType::Int64),
        mk(6, "cost_usd", DataType::Float64),
        mk(7, "model", DataType::Utf8),
        mk(8, "region", DataType::Utf8),
    ];
    for extra in 9..=20i32 {
        let name = format!("metric_{extra:02}");
        if extra % 3 == 0 {
            fields.push(mk(extra, &name, DataType::Utf8));
        } else if extra % 2 == 0 {
            fields.push(mk(extra, &name, DataType::Float64));
        } else {
            fields.push(mk(extra, &name, DataType::Int64));
        }
    }
    Arc::new(Schema::new(fields))
}

fn write_20col_parquet_file(
    path: &Path,
    schema: &Arc<Schema>,
    start_id: i64,
    num_rgs: usize,
    rows_per_rg: usize,
) {
    let props = WriterProperties::builder()
        .set_writer_version(WriterVersion::PARQUET_2_0)
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(1).unwrap()))
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(rows_per_rg))
        .build();

    let file = fs::File::create(path).unwrap();
    let mut writer = ArrowWriter::try_new(file, Arc::clone(schema), Some(props)).unwrap();
    let models = ["claude-4-sonnet", "gpt-5.4", "gemini-2.5-pro", "llama-4"];
    let regions = ["us-east", "eu-west", "ap-south"];

    for rg in 0..num_rgs {
        let mut id_b = Int64Builder::with_capacity(rows_per_rg);
        let mut tr_b = StringBuilder::with_capacity(rows_per_rg, rows_per_rg * 16);
        let mut sc_b = Float64Builder::with_capacity(rows_per_rg);
        let mut ok_b = BooleanBuilder::with_capacity(rows_per_rg);
        let mut lat_b = Int64Builder::with_capacity(rows_per_rg);
        let mut cost_b = Float64Builder::with_capacity(rows_per_rg);
        let mut mod_b = StringBuilder::with_capacity(rows_per_rg, rows_per_rg * 16);
        let mut reg_b = StringBuilder::with_capacity(rows_per_rg, rows_per_rg * 8);

        let mut i64_extras: Vec<Int64Builder> = (0..4)
            .map(|_| Int64Builder::with_capacity(rows_per_rg))
            .collect();
        let mut f64_extras: Vec<Float64Builder> = (0..4)
            .map(|_| Float64Builder::with_capacity(rows_per_rg))
            .collect();
        let mut str_extras: Vec<StringBuilder> = (0..4)
            .map(|_| StringBuilder::with_capacity(rows_per_rg, rows_per_rg * 40))
            .collect();

        for i in 0..rows_per_rg {
            let id = start_id + (rg * rows_per_rg + i) as i64;
            id_b.append_value(id);
            tr_b.append_value(format!("tr-{id:08}"));
            sc_b.append_value((id as f64) * 0.001);
            ok_b.append_value(id % 3 != 0);
            lat_b.append_value(50 + (id % 500));
            cost_b.append_value(0.0005 * ((id % 100) as f64));
            mod_b.append_value(models[(id as usize) % models.len()]);
            reg_b.append_value(regions[(id as usize) % regions.len()]);

            for (idx, b) in i64_extras.iter_mut().enumerate() {
                b.append_value(id.wrapping_mul((idx as i64) + 3));
            }
            for (idx, b) in f64_extras.iter_mut().enumerate() {
                b.append_value((id as f64) * 0.01 * ((idx + 1) as f64));
            }
            for (idx, b) in str_extras.iter_mut().enumerate() {
                b.append_value(format!("payload_col{idx}_row{id:08}_padding_abcdef0123456789"));
            }
        }

        let mut cols: Vec<ArrayRef> = vec![
            Arc::new(id_b.finish()),
            Arc::new(tr_b.finish()),
            Arc::new(sc_b.finish()),
            Arc::new(ok_b.finish()),
            Arc::new(lat_b.finish()),
            Arc::new(cost_b.finish()),
            Arc::new(mod_b.finish()),
            Arc::new(reg_b.finish()),
        ];
        // Push extra columns 9..=20 in exact schema order!
        let mut i_it = i64_extras.into_iter();
        let mut f_it = f64_extras.into_iter();
        let mut s_it = str_extras.into_iter();
        for extra in 9..=20i32 {
            if extra % 3 == 0 {
                cols.push(Arc::new(s_it.next().unwrap().finish()));
            } else if extra % 2 == 0 {
                cols.push(Arc::new(f_it.next().unwrap().finish()));
            } else {
                cols.push(Arc::new(i_it.next().unwrap().finish()));
            }
        }
        let batch = RecordBatch::try_new(Arc::clone(schema), cols).unwrap();
        writer.write(&batch).unwrap();
        writer.flush().unwrap();
    }
    writer.close().unwrap();
}

fn main() {
    const TOTAL_ROWS: usize = 500_000;
    const NUM_PARTITIONS: usize = 10;
    const ROWS_PER_PART: usize = TOTAL_ROWS / NUM_PARTITIONS; // 50,000
    const RGS_PER_PART: usize = 10;
    const ROWS_PER_RG: usize = ROWS_PER_PART / RGS_PER_PART; // 5,000

    let tmp = TempDirGuard::new("external_lake");
    let pq_lake = tmp.path().join("parquet_lake");
    let ice_lake = tmp.path().join("iceberg_lake");

    println!("=============================================================================");
    println!(" TrajectDB v1.11.0 Track 6 — Zero-ETL External Lakehouse Federation Benchmark");
    println!(" Dataset: {TOTAL_ROWS} rows x 20 columns (Zstd Parquet v2 + Apache Iceberg v2)");
    println!("=============================================================================\n");

    // -------------------------------------------------------------------------
    // Part 1: 500,000-row x 20-column Hive-Partitioned Parquet Lake
    // -------------------------------------------------------------------------
    let t_setup = Instant::now();
    let pq_schema = build_20col_schema(false);
    let mut total_pq_disk_bytes = 0u64;
    for p in 0..NUM_PARTITIONS {
        let dt = format!("2026-12-{:02}", p + 1);
        let dir = pq_lake.join(format!("dt={dt}"));
        fs::create_dir_all(&dir).unwrap();
        let fpath = dir.join("part-000.parquet");
        write_20col_parquet_file(
            &fpath,
            &pq_schema,
            (p * ROWS_PER_PART) as i64,
            RGS_PER_PART,
            ROWS_PER_RG,
        );
        total_pq_disk_bytes += fs::metadata(&fpath).unwrap().len();
    }
    println!(
        "[Setup] Generated {NUM_PARTITIONS}-partition Parquet lake ({TOTAL_ROWS} rows, 20 cols, {:.2} MiB on disk) in {:.2}s",
        total_pq_disk_bytes as f64 / (1024.0 * 1024.0),
        t_setup.elapsed().as_secs_f64()
    );

    let policy = ExternalAccessPolicy::with_local_root(tmp.path())
        .with_max_rows_per_scan(1_000_000)
        .with_max_cell_bytes(1024 * 1024 * 1024)
        .with_max_scan_bytes(1024 * 1024 * 1024);
    let pq_scanner = ExternalParquetScanner::new(policy.clone());
    let pq_uri = format!("file://{}", pq_lake.display());

    // 1A. Full Unpruned 20-column Scan
    let t0 = Instant::now();
    let pq_full = pq_scanner
        .scan(&pq_uri, &ExternalScanOptions::full())
        .unwrap();
    let pq_full_s = t0.elapsed().as_secs_f64();
    assert_eq!(pq_full.rows.len(), TOTAL_ROWS);
    let pq_full_rps = TOTAL_ROWS as f64 / pq_full_s;

    // 1B. 2-Column Projected Full Scan (500k rows, 2/20 columns)
    let t1 = Instant::now();
    let pq_proj = pq_scanner
        .scan(
            &pq_uri,
            &ExternalScanOptions::full().with_projection(["id", "score"]),
        )
        .unwrap();
    let pq_proj_s = t1.elapsed().as_secs_f64();
    assert_eq!(pq_proj.rows.len(), TOTAL_ROWS);
    let pq_proj_rps = TOTAL_ROWS as f64 / pq_proj_s;

    // 1C. Partition-Pruned + Row-Group-Pruned + 2-Column Projected Scan
    // Matches dt='2026-12-05' (partition 4: ids 200,000..250,000) AND id BETWEEN 220,000 AND 224,999 (RG 4 only -> 5,000 rows!)
    let pq_pruned_opts = ExternalScanOptions::full()
        .with_projection(["id", "score"])
        .with_predicate(ExternalPredicate::And(vec![
            ExternalPredicate::Eq("dt".into(), JsonValue::String("2026-12-05".into())),
            ExternalPredicate::Between(
                "id".into(),
                JsonValue::Int(220_000),
                JsonValue::Int(224_999),
            ),
        ]));
    let t2 = Instant::now();
    let pq_pruned = pq_scanner.scan(&pq_uri, &pq_pruned_opts).unwrap();
    let pq_pruned_s = t2.elapsed().as_secs_f64();
    assert_eq!(pq_pruned.rows.len(), ROWS_PER_RG);
    assert_eq!(pq_pruned.stats.files_pruned_by_partition, 9);
    assert_eq!(pq_pruned.stats.row_groups_pruned, 9);
    let pq_pruned_eff_rps = TOTAL_ROWS as f64 / pq_pruned_s;
    let pq_pruned_emit_rps = pq_pruned.rows.len() as f64 / pq_pruned_s;
    let pq_speedup = pq_full_s / pq_pruned_s;

    println!("\n--- 1. Partitioned Parquet Lake (500,000 rows x 20 columns) ---");
    println!(
        "  Full 20-col scan         : {:8.2} ms | {:12.0} rows/s | bytes_read={:.2} MiB | files={}/10 rgs_pruned={}",
        pq_full_s * 1e3,
        pq_full_rps,
        pq_full.stats.bytes_read as f64 / (1024.0 * 1024.0),
        pq_full.stats.files_scanned,
        pq_full.stats.row_groups_pruned
    );
    println!(
        "  2-col projected scan     : {:8.2} ms | {:12.0} rows/s | bytes_read={:.2} MiB | speedup={:.2}x",
        pq_proj_s * 1e3,
        pq_proj_rps,
        pq_proj.stats.bytes_read as f64 / (1024.0 * 1024.0),
        pq_full_s / pq_proj_s
    );
    println!(
        "  Pruned + 2-col proj scan : {:8.2} ms | {:12.0} eff rows/s ({:.0} emit rows/s) | bytes_read={:.3} MiB | part_pruned=9/10 rg_pruned=9/10 | speedup={:.1}x",
        pq_pruned_s * 1e3,
        pq_pruned_eff_rps,
        pq_pruned_emit_rps,
        pq_pruned.stats.bytes_read as f64 / (1024.0 * 1024.0),
        pq_speedup
    );

    // -------------------------------------------------------------------------
    // Part 2: 500,000-row x 20-column Apache Iceberg v2 Table + Position & Equality Deletes
    // -------------------------------------------------------------------------
    let t_ice_setup = Instant::now();
    let ice_schema = build_20col_schema(true);
    let ice_col_names: Vec<String> = ice_schema
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect();
    // Bootstrap Iceberg v2 metadata with 1 dummy row matching the exact 20-column schema types,
    // then overwrite the Parquet data file with the 500,000-row 50-RG Parquet file (10k rows/RG).
    let mut seed_row = vec![
        JsonValue::Int(0),
        JsonValue::String("tr-00000000".into()),
        JsonValue::Float(0.0),
        JsonValue::Bool(true),
        JsonValue::Int(50),
        JsonValue::Float(0.0),
        JsonValue::String("claude-4-sonnet".into()),
        JsonValue::String("us-east".into()),
    ];
    for extra in 9..=20i32 {
        if extra % 3 == 0 {
            seed_row.push(JsonValue::String("seed".into()));
        } else if extra % 2 == 0 {
            seed_row.push(JsonValue::Float(0.0));
        } else {
            seed_row.push(JsonValue::Int(0));
        }
    }
    let ice_rep =
        export_iceberg_v2_local(&ice_lake, "bench_evals", &ice_col_names, &[seed_row]).unwrap();
    write_20col_parquet_file(Path::new(&ice_rep.data_file_path), &ice_schema, 0, 50, 10_000);

    // Commit Position Delete File (content=1): 1,000 rows deleted (20 rows in each of the 50 RGs!)
    let mut pos_dels = Vec::with_capacity(1_000);
    for rg in 0..50i64 {
        for off in 0..20i64 {
            pos_dels.push(IcebergPositionDelete::new(
                &ice_rep.data_file_path,
                rg * 10_000 + off,
            ));
        }
    }
    write_iceberg_v2_position_deletes_local(&ice_lake, &pos_dels).unwrap();

    // Commit Equality Delete File (content=2): 1,000 trace_ids deleted (20 distinct keys per RG, disjoint from pos deletes!)
    let mut eq_rows = Vec::with_capacity(1_000);
    for rg in 0..50i64 {
        for off in 100..120i64 {
            let id = rg * 10_000 + off;
            eq_rows.push(vec![JsonValue::String(format!("tr-{id:08}"))]);
        }
    }
    write_iceberg_v2_equality_deletes_local(&ice_lake, &["trace_id".to_string()], &eq_rows)
        .unwrap();

    println!(
        "\n[Setup] Generated 500k-row Iceberg v2 table (50 RGs + 1,000 pos deletes + 1,000 eq deletes) in {:.2}s",
        t_ice_setup.elapsed().as_secs_f64()
    );

    let ice_scanner = ExternalIcebergScanner::new(policy);
    let ice_uri = format!("file://{}", ice_lake.display());

    // 2A. Full Unpruned Iceberg v2 Scan (all 498,000 surviving rows x 20 columns)
    let t3 = Instant::now();
    let ice_full = ice_scanner
        .scan(&ice_uri, &ExternalTimeTravel::Latest, &ExternalScanOptions::full())
        .unwrap();
    let ice_full_s = t3.elapsed().as_secs_f64();
    assert_eq!(ice_full.rows.len(), TOTAL_ROWS - 2_000);
    let ice_full_rps = TOTAL_ROWS as f64 / ice_full_s;

    // 2B. Projected + Row-Group-Pruned Iceberg v2 Scan (pruning 49/50 RGs, projecting ["id", "score"],
    //     excluding `trace_id` while still accurately applying 20 pos deletes + 20 eq deletes inside RG 25!)
    let ice_pruned_opts = ExternalScanOptions::full()
        .with_projection(["id", "score"])
        .with_predicate(ExternalPredicate::Between(
            "id".into(),
            JsonValue::Int(250_000),
            JsonValue::Int(259_999),
        ));
    let t4 = Instant::now();
    let ice_pruned = ice_scanner
        .scan(&ice_uri, &ExternalTimeTravel::Latest, &ice_pruned_opts)
        .unwrap();
    let ice_pruned_s = t4.elapsed().as_secs_f64();
    assert_eq!(
        ice_pruned.rows.len(),
        10_000 - 40,
        "RG 25 must apply exact 20 pos deletes + 20 eq deletes = 9,960 surviving rows"
    );
    assert_eq!(ice_pruned.stats.row_groups_pruned, 49);
    let ice_pruned_eff_rps = TOTAL_ROWS as f64 / ice_pruned_s;
    let ice_pruned_emit_rps = ice_pruned.rows.len() as f64 / ice_pruned_s;
    let ice_speedup = ice_full_s / ice_pruned_s;

    println!("\n--- 2. Apache Iceberg v2 Lake (500,000 rows x 20 cols + Pos & Eq Deletes) ---");
    println!(
        "  Full 20-col Iceberg scan : {:8.2} ms | {:12.0} rows/s | bytes_read={:.2} MiB | deleted={} | rgs_pruned={}",
        ice_full_s * 1e3,
        ice_full_rps,
        ice_full.stats.bytes_read as f64 / (1024.0 * 1024.0),
        ice_full.stats.rows_deleted,
        ice_full.stats.row_groups_pruned
    );
    println!(
        "  Pruned + 2-col proj scan : {:8.2} ms | {:12.0} eff rows/s ({:.0} emit rows/s) | bytes_read={:.3} MiB | deleted={} | rgs_pruned=49/50 | speedup={:.1}x",
        ice_pruned_s * 1e3,
        ice_pruned_eff_rps,
        ice_pruned_emit_rps,
        ice_pruned.stats.bytes_read as f64 / (1024.0 * 1024.0),
        ice_pruned.stats.rows_deleted,
        ice_speedup
    );
    println!("\n[PARITY] ALL 500k Parquet & Iceberg v2 pruning, projection, and delete assertions PASSED!");
}
