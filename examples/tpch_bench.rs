//! Native Official TPC-H 8-Table Parquet Bulk Loader & 22-Query Benchmark Runner for TrajectDB.
//!
//! Zero extra crates — built strictly on `std`, workspace `arrow-array`/`arrow-schema`/`parquet`,
//! and `trajectdb`.
//!
//! Capabilities:
//! 1. **Parallel Native Parquet -> Typed Columnar Bulk Loader (`ingest_columnar_segment_no_wal`)**:
//!    - Registers all 8 official TPC-H tables (`region`, `nation`, `supplier`, `customer`, `part`,
//!      `partsupp`, `orders`, `lineitem`) with exact `CustomTableSchema` definitions and optimal
//!      `.ctseg` `MergeTree ORDER BY` sort keys.
//!    - Converts DuckDB `dbgen` Parquet types losslessly into TrajectDB native columns:
//!      - `Decimal128` / `Decimal64` / `Decimal32` -> exact IEEE-754 `f64`
//!      - `Date32` / `Date64` -> canonical ISO `'YYYY-MM-DD'` `String` via O(1) civil-from-days
//!      - `Int8`..`UInt64` -> `Int64`
//!      - `Utf8` / `LargeUtf8` / `Utf8View` / `Binary` -> `String`
//!    - Schedules multi-shard and chunked monolithic Parquet tasks across `--workers` threads using
//!      longest-processing-time-first (LPT) scheduling into ~1M–4M row `.ctseg` segments (so SF10
//!      60M `lineitem` yields ~16 segments for full 16-core parallelism) and drops column vectors
//!      immediately after each segment for bounded peak RSS.
//! 2. **Official 22-Query TPC-H Benchmark Runner (`Q01`–`Q22`)**:
//!    - Embeds all 22 official TPC-H ANSI SQL queries, including multi-statement `Q15`
//!      (`CREATE VIEW revenue0 (supplier_no, total_revenue) AS ...; SELECT ...; DROP VIEW revenue0;`),
//!      splitting on `;` and timing the complete `Q15` sequence.
//!    - Strictly disables the SQL query cache (`enable_query_cache = false`, `query_cache_capacity = 0`)
//!      and verifies `query_cache_hits == 0` in both stdout and `--out-json`.
//!    - Clears TrajectDB's internal block cache before run 0 of each query (`--clear-cache-per-query`),
//!      supports Linux `--drop-os-caches` (`sync` + `echo 3 > /proc/sys/vm/drop_caches`), and runs
//!      `--tries` (default `3`) consecutive tries per query.
//!    - Persists exact query result rows (`rows` + `columns` + `sample_rows`) into `--out-json`
//!      after stopping the query timer so external parity checkers (`check_tpch_parity.py`) can
//!      verify 100% full-result accuracy against DuckDB 2.0.1.
//!    - Records a `per_try` array per query in `--out-json`: minor/major page-fault deltas and
//!      VmRSS (Linux only, `null` elsewhere), block cache counter deltas, and per-statement
//!      times for multi-statement queries. All of these are read outside the timed region.
//!    - Records `stmt_ms` per query (per run: each statement's wall and engine time, single
//!      statements included) and `engine_elapsed_ms` (per run: engine time of the returned
//!      result), next to the unchanged headline `runs_ms`.
//!    - A run with `GLIBC_TUNABLES` set is marked `diagnostic_only` and is not a reported result.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use arrow_array::{
    Array, BinaryArray, BinaryViewArray, Date32Array, Date64Array, Decimal32Array, Decimal64Array,
    Decimal128Array, FixedSizeBinaryArray, Float16Array, Float32Array, Float64Array, Int8Array,
    Int16Array, Int32Array, Int64Array, LargeBinaryArray, LargeStringArray, RecordBatch,
    StringArray, StringViewArray, UInt8Array, UInt16Array, UInt32Array, UInt64Array,
};
use arrow_schema::DataType;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::file::statistics::Statistics;

use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::JsonValue;
use trajectdb::error::{DbError, Result};
use trajectdb::storage::custom_tables::{
    BlockCacheStatsDetailed, BulkColumnInput, CustomColDef, CustomColType, CustomTableEngine,
    CustomTableSchema,
};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, QueryResult, TrajectDb};

const PARQUET_READ_BATCH_ROWS: usize = 65_536;
const LARGE_FILE_SPLIT_THRESHOLD_ROWS: usize = 4_500_000;
const TARGET_SEGMENT_ROWS: usize = 3_750_000;
const LARGE_DATASET_ROW_THRESHOLD: u64 = 10_000_000;
const DEFAULT_BLOCK_CACHE_LARGE_MB: usize = 16_384;
const DEFAULT_BLOCK_CACHE_SMALL_MB: usize = 512;
const DEFAULT_TIMEOUT_MS: u64 = 300_000;
const DEFAULT_MAX_QUERY_MEMORY_MB: usize = 16_384;

const TPCH_TABLE_NAMES: [&str; 8] = [
    "region",
    "nation",
    "supplier",
    "customer",
    "part",
    "partsupp",
    "orders",
    "lineitem",
];

// =============================================================================
// Official 22 TPC-H Queries (Q01..Q22)
// =============================================================================

/// All 22 official TPC-H queries (`Q01`..`Q22`) using the standard TPC-H validation substitution
/// parameters (matching DuckDB's official `tpch_queries()` verbatim on Q01-Q14 & Q16-Q22, and
/// official TPC-H multi-statement `CREATE VIEW revenue0 ...; SELECT ...; DROP VIEW revenue0;` on Q15).
const TPCH_QUERIES: [(usize, &str); 22] = [
    (
        1,
        r#"SELECT
    l_returnflag,
    l_linestatus,
    sum(l_quantity) AS sum_qty,
    sum(l_extendedprice) AS sum_base_price,
    sum(l_extendedprice * (1 - l_discount)) AS sum_disc_price,
    sum(l_extendedprice * (1 - l_discount) * (1 + l_tax)) AS sum_charge,
    avg(l_quantity) AS avg_qty,
    avg(l_extendedprice) AS avg_price,
    avg(l_discount) AS avg_disc,
    count(*) AS count_order
FROM
    lineitem
WHERE
    l_shipdate <= CAST('1998-09-02' AS date)
GROUP BY
    l_returnflag,
    l_linestatus
ORDER BY
    l_returnflag,
    l_linestatus;"#,
    ),
    (
        2,
        r#"SELECT
    s_acctbal,
    s_name,
    n_name,
    p_partkey,
    p_mfgr,
    s_address,
    s_phone,
    s_comment
FROM
    part,
    supplier,
    partsupp,
    nation,
    region
WHERE
    p_partkey = ps_partkey
    AND s_suppkey = ps_suppkey
    AND p_size = 15
    AND p_type LIKE '%BRASS'
    AND s_nationkey = n_nationkey
    AND n_regionkey = r_regionkey
    AND r_name = 'EUROPE'
    AND ps_supplycost = (
        SELECT
            min(ps_supplycost)
        FROM
            partsupp,
            supplier,
            nation,
            region
        WHERE
            p_partkey = ps_partkey
            AND s_suppkey = ps_suppkey
            AND s_nationkey = n_nationkey
            AND n_regionkey = r_regionkey
            AND r_name = 'EUROPE')
ORDER BY
    s_acctbal DESC,
    n_name,
    s_name,
    p_partkey
LIMIT 100;"#,
    ),
    (
        3,
        r#"SELECT
    l_orderkey,
    sum(l_extendedprice * (1 - l_discount)) AS revenue,
    o_orderdate,
    o_shippriority
FROM
    customer,
    orders,
    lineitem
WHERE
    c_mktsegment = 'BUILDING'
    AND c_custkey = o_custkey
    AND l_orderkey = o_orderkey
    AND o_orderdate < CAST('1995-03-15' AS date)
    AND l_shipdate > CAST('1995-03-15' AS date)
GROUP BY
    l_orderkey,
    o_orderdate,
    o_shippriority
ORDER BY
    revenue DESC,
    o_orderdate
LIMIT 10;"#,
    ),
    (
        4,
        r#"SELECT
    o_orderpriority,
    count(*) AS order_count
FROM
    orders
WHERE
    o_orderdate >= CAST('1993-07-01' AS date)
    AND o_orderdate < CAST('1993-10-01' AS date)
    AND EXISTS (
        SELECT
            *
        FROM
            lineitem
        WHERE
            l_orderkey = o_orderkey
            AND l_commitdate < l_receiptdate)
GROUP BY
    o_orderpriority
ORDER BY
    o_orderpriority;"#,
    ),
    (
        5,
        r#"SELECT
    n_name,
    sum(l_extendedprice * (1 - l_discount)) AS revenue
FROM
    customer,
    orders,
    lineitem,
    supplier,
    nation,
    region
WHERE
    c_custkey = o_custkey
    AND l_orderkey = o_orderkey
    AND l_suppkey = s_suppkey
    AND c_nationkey = s_nationkey
    AND s_nationkey = n_nationkey
    AND n_regionkey = r_regionkey
    AND r_name = 'ASIA'
    AND o_orderdate >= CAST('1994-01-01' AS date)
    AND o_orderdate < CAST('1995-01-01' AS date)
GROUP BY
    n_name
ORDER BY
    revenue DESC;"#,
    ),
    (
        6,
        r#"SELECT
    sum(l_extendedprice * l_discount) AS revenue
FROM
    lineitem
WHERE
    l_shipdate >= CAST('1994-01-01' AS date)
    AND l_shipdate < CAST('1995-01-01' AS date)
    AND l_discount BETWEEN 0.05
    AND 0.07
    AND l_quantity < 24;"#,
    ),
    (
        7,
        r#"SELECT
    supp_nation,
    cust_nation,
    l_year,
    sum(volume) AS revenue
FROM (
    SELECT
        n1.n_name AS supp_nation,
        n2.n_name AS cust_nation,
        extract(year FROM l_shipdate) AS l_year,
        l_extendedprice * (1 - l_discount) AS volume
    FROM
        supplier,
        lineitem,
        orders,
        customer,
        nation n1,
        nation n2
    WHERE
        s_suppkey = l_suppkey
        AND o_orderkey = l_orderkey
        AND c_custkey = o_custkey
        AND s_nationkey = n1.n_nationkey
        AND c_nationkey = n2.n_nationkey
        AND ((n1.n_name = 'FRANCE'
                AND n2.n_name = 'GERMANY')
            OR (n1.n_name = 'GERMANY'
                AND n2.n_name = 'FRANCE'))
        AND l_shipdate BETWEEN CAST('1995-01-01' AS date)
        AND CAST('1996-12-31' AS date)) AS shipping
GROUP BY
    supp_nation,
    cust_nation,
    l_year
ORDER BY
    supp_nation,
    cust_nation,
    l_year;"#,
    ),
    (
        8,
        r#"SELECT
    o_year,
    sum(
        CASE WHEN nation = 'BRAZIL' THEN
            volume
        ELSE
            0
        END) / sum(volume) AS mkt_share
FROM (
    SELECT
        extract(year FROM o_orderdate) AS o_year,
        l_extendedprice * (1 - l_discount) AS volume,
        n2.n_name AS nation
    FROM
        part,
        supplier,
        lineitem,
        orders,
        customer,
        nation n1,
        nation n2,
        region
    WHERE
        p_partkey = l_partkey
        AND s_suppkey = l_suppkey
        AND l_orderkey = o_orderkey
        AND o_custkey = c_custkey
        AND c_nationkey = n1.n_nationkey
        AND n1.n_regionkey = r_regionkey
        AND r_name = 'AMERICA'
        AND s_nationkey = n2.n_nationkey
        AND o_orderdate BETWEEN CAST('1995-01-01' AS date)
        AND CAST('1996-12-31' AS date)
        AND p_type = 'ECONOMY ANODIZED STEEL') AS all_nations
GROUP BY
    o_year
ORDER BY
    o_year;"#,
    ),
    (
        9,
        r#"SELECT
    nation,
    o_year,
    sum(amount) AS sum_profit
FROM (
    SELECT
        n_name AS nation,
        extract(year FROM o_orderdate) AS o_year,
        l_extendedprice * (1 - l_discount) - ps_supplycost * l_quantity AS amount
    FROM
        part,
        supplier,
        lineitem,
        partsupp,
        orders,
        nation
    WHERE
        s_suppkey = l_suppkey
        AND ps_suppkey = l_suppkey
        AND ps_partkey = l_partkey
        AND p_partkey = l_partkey
        AND o_orderkey = l_orderkey
        AND s_nationkey = n_nationkey
        AND p_name LIKE '%green%') AS profit
GROUP BY
    nation,
    o_year
ORDER BY
    nation,
    o_year DESC;"#,
    ),
    (
        10,
        r#"SELECT
    c_custkey,
    c_name,
    sum(l_extendedprice * (1 - l_discount)) AS revenue,
    c_acctbal,
    n_name,
    c_address,
    c_phone,
    c_comment
FROM
    customer,
    orders,
    lineitem,
    nation
WHERE
    c_custkey = o_custkey
    AND l_orderkey = o_orderkey
    AND o_orderdate >= CAST('1993-10-01' AS date)
    AND o_orderdate < CAST('1994-01-01' AS date)
    AND l_returnflag = 'R'
    AND c_nationkey = n_nationkey
GROUP BY
    c_custkey,
    c_name,
    c_acctbal,
    c_phone,
    n_name,
    c_address,
    c_comment
ORDER BY
    revenue DESC
LIMIT 20;"#,
    ),
    (
        11,
        r#"SELECT
    ps_partkey,
    sum(ps_supplycost * ps_availqty) AS value
FROM
    partsupp,
    supplier,
    nation
WHERE
    ps_suppkey = s_suppkey
    AND s_nationkey = n_nationkey
    AND n_name = 'GERMANY'
GROUP BY
    ps_partkey
HAVING
    sum(ps_supplycost * ps_availqty) > (
        SELECT
            sum(ps_supplycost * ps_availqty) * 0.0001000000
        FROM
            partsupp,
            supplier,
            nation
        WHERE
            ps_suppkey = s_suppkey
            AND s_nationkey = n_nationkey
            AND n_name = 'GERMANY')
ORDER BY
    value DESC;"#,
    ),
    (
        12,
        r#"SELECT
    l_shipmode,
    sum(
        CASE WHEN o_orderpriority = '1-URGENT'
            OR o_orderpriority = '2-HIGH' THEN
            1
        ELSE
            0
        END) AS high_line_count,
    sum(
        CASE WHEN o_orderpriority <> '1-URGENT'
            AND o_orderpriority <> '2-HIGH' THEN
            1
        ELSE
            0
        END) AS low_line_count
FROM
    orders,
    lineitem
WHERE
    o_orderkey = l_orderkey
    AND l_shipmode IN ('MAIL', 'SHIP')
    AND l_commitdate < l_receiptdate
    AND l_shipdate < l_commitdate
    AND l_receiptdate >= CAST('1994-01-01' AS date)
    AND l_receiptdate < CAST('1995-01-01' AS date)
GROUP BY
    l_shipmode
ORDER BY
    l_shipmode;"#,
    ),
    (
        13,
        r#"SELECT
    c_count,
    count(*) AS custdist
FROM (
    SELECT
        c_custkey,
        count(o_orderkey)
    FROM
        customer
    LEFT OUTER JOIN orders ON c_custkey = o_custkey
    AND o_comment NOT LIKE '%special%requests%'
GROUP BY
    c_custkey) AS c_orders (c_custkey,
        c_count)
GROUP BY
    c_count
ORDER BY
    custdist DESC,
    c_count DESC;"#,
    ),
    (
        14,
        r#"SELECT
    100.00 * sum(
        CASE WHEN p_type LIKE 'PROMO%' THEN
            l_extendedprice * (1 - l_discount)
        ELSE
            0
        END) / sum(l_extendedprice * (1 - l_discount)) AS promo_revenue
FROM
    lineitem,
    part
WHERE
    l_partkey = p_partkey
    AND l_shipdate >= date '1995-09-01'
    AND l_shipdate < CAST('1995-10-01' AS date);"#,
    ),
    (
        15,
        r#"CREATE VIEW revenue0 (supplier_no, total_revenue) AS
    SELECT
        l_suppkey,
        sum(l_extendedprice * (1 - l_discount))
    FROM
        lineitem
    WHERE
        l_shipdate >= CAST('1996-01-01' AS date)
        AND l_shipdate < CAST('1996-04-01' AS date)
    GROUP BY
        l_suppkey;
SELECT
    s_suppkey,
    s_name,
    s_address,
    s_phone,
    total_revenue
FROM
    supplier,
    revenue0
WHERE
    s_suppkey = supplier_no
    AND total_revenue = (
        SELECT
            max(total_revenue)
        FROM
            revenue0)
ORDER BY
    s_suppkey;
DROP VIEW revenue0;"#,
    ),
    (
        16,
        r#"SELECT
    p_brand,
    p_type,
    p_size,
    count(DISTINCT ps_suppkey) AS supplier_cnt
FROM
    partsupp,
    part
WHERE
    p_partkey = ps_partkey
    AND p_brand <> 'Brand#45'
    AND p_type NOT LIKE 'MEDIUM POLISHED%'
    AND p_size IN (49, 14, 23, 45, 19, 3, 36, 9)
    AND ps_suppkey NOT IN (
        SELECT
            s_suppkey
        FROM
            supplier
        WHERE
            s_comment LIKE '%Customer%Complaints%')
GROUP BY
    p_brand,
    p_type,
    p_size
ORDER BY
    supplier_cnt DESC,
    p_brand,
    p_type,
    p_size;"#,
    ),
    (
        17,
        r#"SELECT
    sum(l_extendedprice) / 7.0 AS avg_yearly
FROM
    lineitem,
    part
WHERE
    p_partkey = l_partkey
    AND p_brand = 'Brand#23'
    AND p_container = 'MED BOX'
    AND l_quantity < (
        SELECT
            0.2 * avg(l_quantity)
        FROM
            lineitem
        WHERE
            l_partkey = p_partkey);"#,
    ),
    (
        18,
        r#"SELECT
    c_name,
    c_custkey,
    o_orderkey,
    o_orderdate,
    o_totalprice,
    sum(l_quantity)
FROM
    customer,
    orders,
    lineitem
WHERE
    o_orderkey IN (
        SELECT
            l_orderkey
        FROM
            lineitem
        GROUP BY
            l_orderkey
        HAVING
            sum(l_quantity) > 300)
    AND c_custkey = o_custkey
    AND o_orderkey = l_orderkey
GROUP BY
    c_name,
    c_custkey,
    o_orderkey,
    o_orderdate,
    o_totalprice
ORDER BY
    o_totalprice DESC,
    o_orderdate
LIMIT 100;"#,
    ),
    (
        19,
        r#"SELECT
    sum(l_extendedprice * (1 - l_discount)) AS revenue
FROM
    lineitem,
    part
WHERE (p_partkey = l_partkey
    AND p_brand = 'Brand#12'
    AND p_container IN ('SM CASE', 'SM BOX', 'SM PACK', 'SM PKG')
    AND l_quantity >= 1
    AND l_quantity <= 1 + 10
    AND p_size BETWEEN 1 AND 5
    AND l_shipmode IN ('AIR', 'AIR REG')
    AND l_shipinstruct = 'DELIVER IN PERSON')
    OR (p_partkey = l_partkey
        AND p_brand = 'Brand#23'
        AND p_container IN ('MED BAG', 'MED BOX', 'MED PKG', 'MED PACK')
        AND l_quantity >= 10
        AND l_quantity <= 10 + 10
        AND p_size BETWEEN 1 AND 10
        AND l_shipmode IN ('AIR', 'AIR REG')
        AND l_shipinstruct = 'DELIVER IN PERSON')
    OR (p_partkey = l_partkey
        AND p_brand = 'Brand#34'
        AND p_container IN ('LG CASE', 'LG BOX', 'LG PACK', 'LG PKG')
        AND l_quantity >= 20
        AND l_quantity <= 20 + 10
        AND p_size BETWEEN 1 AND 15
        AND l_shipmode IN ('AIR', 'AIR REG')
        AND l_shipinstruct = 'DELIVER IN PERSON');"#,
    ),
    (
        20,
        r#"SELECT
    s_name,
    s_address
FROM
    supplier,
    nation
WHERE
    s_suppkey IN (
        SELECT
            ps_suppkey
        FROM
            partsupp
        WHERE
            ps_partkey IN (
                SELECT
                    p_partkey
                FROM
                    part
                WHERE
                    p_name LIKE 'forest%')
                AND ps_availqty > (
                    SELECT
                        0.5 * sum(l_quantity)
                    FROM
                        lineitem
                    WHERE
                        l_partkey = ps_partkey
                        AND l_suppkey = ps_suppkey
                        AND l_shipdate >= CAST('1994-01-01' AS date)
                        AND l_shipdate < CAST('1995-01-01' AS date)))
            AND s_nationkey = n_nationkey
            AND n_name = 'CANADA'
        ORDER BY
            s_name;"#,
    ),
    (
        21,
        r#"SELECT
    s_name,
    count(*) AS numwait
FROM
    supplier,
    lineitem l1,
    orders,
    nation
WHERE
    s_suppkey = l1.l_suppkey
    AND o_orderkey = l1.l_orderkey
    AND o_orderstatus = 'F'
    AND l1.l_receiptdate > l1.l_commitdate
    AND EXISTS (
        SELECT
            *
        FROM
            lineitem l2
        WHERE
            l2.l_orderkey = l1.l_orderkey
            AND l2.l_suppkey <> l1.l_suppkey)
    AND NOT EXISTS (
        SELECT
            *
        FROM
            lineitem l3
        WHERE
            l3.l_orderkey = l1.l_orderkey
            AND l3.l_suppkey <> l1.l_suppkey
            AND l3.l_receiptdate > l3.l_commitdate)
    AND s_nationkey = n_nationkey
    AND n_name = 'SAUDI ARABIA'
GROUP BY
    s_name
ORDER BY
    numwait DESC,
    s_name
LIMIT 100;"#,
    ),
    (
        22,
        r#"SELECT
    cntrycode,
    count(*) AS numcust,
    sum(c_acctbal) AS totacctbal
FROM (
    SELECT
        substring(c_phone FROM 1 FOR 2) AS cntrycode,
        c_acctbal
    FROM
        customer
    WHERE
        substring(c_phone FROM 1 FOR 2) IN ('13', '31', '23', '29', '30', '18', '17')
        AND c_acctbal > (
            SELECT
                avg(c_acctbal)
            FROM
                customer
            WHERE
                c_acctbal > 0.00
                AND substring(c_phone FROM 1 FOR 2) IN ('13', '31', '23', '29', '30', '18', '17'))
            AND NOT EXISTS (
                SELECT
                    *
                FROM
                    orders
                WHERE
                    o_custkey = c_custkey)) AS custsale
GROUP BY
    cntrycode
ORDER BY
    cntrycode;"#,
    ),
];

// =============================================================================
// CLI Configuration & Parsing
// =============================================================================

#[derive(Debug, Clone)]
struct CliConfig {
    parquet_dir: Option<PathBuf>,
    data_dir: PathBuf,
    workers: usize,
    compression: CompressionProfile,
    block_cache_mb: Option<usize>,
    skip_load: bool,
    load_only: bool,
    tries: usize,
    clear_cache_per_query: bool,
    drop_os_caches: bool,
    queries: Option<Vec<usize>>,
    out_json: Option<PathBuf>,
    timeout_ms: u64,
    max_query_memory_mb: usize,
    optimize_after_load: bool,
    save_rows: bool,
    co_partition_shards: Option<usize>,
    sf: Option<f64>,
}

fn default_workers() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4);
    (cpus / 2).clamp(1, 16)
}

fn compression_name(profile: CompressionProfile) -> &'static str {
    match profile {
        CompressionProfile::Fast => "fast",
        CompressionProfile::Balanced => "balanced",
        CompressionProfile::MaxRatio => "max_ratio",
    }
}

fn parse_compression(s: &str) -> Result<CompressionProfile> {
    match s.trim().to_ascii_lowercase().as_str() {
        "fast" => Ok(CompressionProfile::Fast),
        "balanced" => Ok(CompressionProfile::Balanced),
        "max_ratio" | "max-ratio" | "maxratio" => Ok(CompressionProfile::MaxRatio),
        other => Err(DbError::InvalidArgument(format!(
            "invalid --compression '{other}' (expected fast | balanced | max_ratio)"
        ))),
    }
}

fn parse_queries_arg(raw: &str) -> Result<Vec<usize>> {
    let mut selected = Vec::new();
    for token in raw.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        fn strip_q(s: &str) -> &str {
            let trimmed = s.trim();
            trimmed
                .strip_prefix('Q')
                .or_else(|| trimmed.strip_prefix('q'))
                .unwrap_or(trimmed)
        }
        if let Some((lo_s, hi_s)) = t.split_once('-') {
            let lo = strip_q(lo_s)
                .parse::<usize>()
                .map_err(|e| DbError::InvalidArgument(format!("invalid query range '{t}': {e}")))?;
            let hi = strip_q(hi_s)
                .parse::<usize>()
                .map_err(|e| DbError::InvalidArgument(format!("invalid query range '{t}': {e}")))?;
            if lo < 1 || lo > hi || hi > TPCH_QUERIES.len() {
                return Err(DbError::InvalidArgument(format!(
                    "query range '{t}' out of bounds (valid 1..={})",
                    TPCH_QUERIES.len()
                )));
            }
            for q in lo..=hi {
                selected.push(q);
            }
        } else {
            let q = strip_q(t)
                .parse::<usize>()
                .map_err(|e| DbError::InvalidArgument(format!("invalid query number '{t}': {e}")))?;
            if q < 1 || q > TPCH_QUERIES.len() {
                return Err(DbError::InvalidArgument(format!(
                    "query number {q} out of bounds (valid 1..={})",
                    TPCH_QUERIES.len()
                )));
            }
            selected.push(q);
        }
    }
    selected.sort_unstable();
    selected.dedup();
    if selected.is_empty() {
        return Err(DbError::InvalidArgument(
            "--queries must select at least one query (1..=22)".into(),
        ));
    }
    Ok(selected)
}

fn print_usage() {
    eprintln!(
        "Usage: tpch_bench --data-dir <dir> [--parquet-dir <dir>] [options]\n\n\
         Native TPC-H 8-Table Parquet Bulk Loader & 22-Query Benchmark Runner (Q01..Q22)\n\n\
         Required:\n\
           --data-dir <path>              TrajectDB storage directory\n\
           --parquet-dir <path>           Root directory with <table_name>/*.parquet; required unless --skip-load\n\n\
         Load options:\n\
           --workers <W>                  Parallel Parquet loader threads (default: num_cpus/2 clamped 1..=16)\n\
           --compression <profile>        fast | balanced | max_ratio (default: balanced)\n\
           --load-only                    Ingest all 8 TPC-H tables, print stats (+ write --out-json), then exit\n\
           --skip-load                    Reuse existing --data-dir without reloading\n\
           --optimize                     Run OPTIMIZE TABLE <table> FINAL after bulk ingest (default: off)\n\
           --co-partition-shards <N|auto> Horizontal range co-partitioning shards for orders/lineitem\n\
                                          (default: auto; 0=disabled; auto=1 for <1M lineitem, 16 for 1M..10M, 64 for >=10M)\n\
           --no-co-partition              Disable co-partitioning (equivalent to --co-partition-shards 0)\n\
           --sf <F64>                     Explicit TPC-H scale factor for Q11 FRACTION = 0.0001/SF (default: auto-derived from supplier rows)\n\n\
         Query benchmark options:\n\
           --tries <N>                    Consecutive runs per query (default: 3; run 0 = cold, runs 1..N = warm/hot)\n\
           --block-cache-mb <M>           Block cache budget in MiB (default: 16384 for >=10M rows, 512 otherwise; 0 disables)\n\
           --clear-cache-per-query        Clear TrajectDB block cache before run 0 of each query (default: on)\n\
           --drop-block-cache-before-cold Alias for --clear-cache-per-query\n\
           --cold-first-run-only          Clear block cache only once before the first query\n\
           --no-clear-cache-per-query     Alias for --cold-first-run-only\n\
           --drop-os-caches               Linux root only: sync + write 3 to /proc/sys/vm/drop_caches before run 0 of each query\n\
           --queries <list>               Comma-separated query numbers or ranges (e.g. 1,6,14 or 1-22)\n\
           --only-queries <list>          Alias for --queries\n\
           --timeout-ms <ms>              Per-query timeout in milliseconds (default: 300000; 0 = unlimited)\n\
           --max-query-memory-mb <M>      Per-query memory budget in MiB (default: 16384)\n\
           --out-json <path>              Write structured JSON telemetry + full results report (updated per query)\n\
           --no-rows                      Omit full `rows` array from --out-json (still includes `sample_rows`)\n\
           -h, --help                     Show this help message\n\n\
         Example (SF1 load + 22-query benchmark):\n\
           tpch_bench --parquet-dir ./parquet_sf1 --data-dir ./tdb_sf1 --tries 3 --out-json ./tdb_sf1.json\n\n\
         Example (SF10 Linux cold/hot with OS page-cache drop):\n\
           tpch_bench --parquet-dir ./parquet_sf10 --data-dir ./tdb_sf10 --workers 16 --load-only\n\
           sync && echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null\n\
           tpch_bench --data-dir ./tdb_sf10 --skip-load --tries 3 --drop-os-caches --out-json ./tdb_sf10.json"
    );
}

fn parse_cli(args: &[String]) -> Result<Option<CliConfig>> {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(None);
    }

    let mut parquet_dir: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut workers: usize = default_workers();
    let mut compression = CompressionProfile::Balanced;
    let mut block_cache_mb: Option<usize> = None;
    let mut skip_load = false;
    let mut load_only = false;
    let mut tries: usize = 3;
    let mut clear_cache_per_query = true;
    let mut drop_os_caches = false;
    let mut queries: Option<Vec<usize>> = None;
    let mut out_json: Option<PathBuf> = None;
    let mut timeout_ms: u64 = DEFAULT_TIMEOUT_MS;
    let mut max_query_memory_mb: usize = DEFAULT_MAX_QUERY_MEMORY_MB;
    let mut optimize_after_load = false;
    let mut save_rows = true;
    let mut co_partition_shards: Option<usize> = None;
    let mut sf: Option<f64> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<&str> {
            *idx += 1;
            args.get(*idx)
                .map(String::as_str)
                .ok_or_else(|| DbError::InvalidArgument(format!("{name} requires a value")))
        };

        match flag {
            "--parquet-dir" => {
                parquet_dir = Some(PathBuf::from(next_val(&mut i, "--parquet-dir")?));
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(next_val(&mut i, "--data-dir")?));
            }
            "--workers" => {
                let w = next_val(&mut i, "--workers")?
                    .parse::<usize>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --workers: {e}")))?;
                if w == 0 {
                    return Err(DbError::InvalidArgument("--workers must be >= 1".into()));
                }
                workers = w;
            }
            "--compression" => {
                compression = parse_compression(next_val(&mut i, "--compression")?)?;
            }
            "--block-cache-mb" => {
                let m = next_val(&mut i, "--block-cache-mb")?
                    .parse::<usize>()
                    .map_err(|e| {
                        DbError::InvalidArgument(format!("invalid --block-cache-mb: {e}"))
                    })?;
                block_cache_mb = Some(m);
            }
            "--skip-load" => skip_load = true,
            "--load-only" => load_only = true,
            "--optimize" => optimize_after_load = true,
            "--tries" => {
                let n = next_val(&mut i, "--tries")?
                    .parse::<usize>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --tries: {e}")))?;
                if n == 0 {
                    return Err(DbError::InvalidArgument("--tries must be >= 1".into()));
                }
                tries = n;
            }
            "--clear-cache-per-query" | "--drop-block-cache-before-cold" => {
                clear_cache_per_query = true;
            }
            "--cold-first-run-only" | "--no-clear-cache-per-query" => {
                clear_cache_per_query = false;
            }
            "--drop-os-caches" => {
                drop_os_caches = true;
            }
            "--queries" | "--only-queries" => {
                queries = Some(parse_queries_arg(next_val(&mut i, flag)?)?);
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(next_val(&mut i, "--out-json")?));
            }
            "--timeout-ms" => {
                timeout_ms = next_val(&mut i, "--timeout-ms")?
                    .parse::<u64>()
                    .map_err(|e| DbError::InvalidArgument(format!("invalid --timeout-ms: {e}")))?;
            }
            "--max-query-memory-mb" => {
                max_query_memory_mb = next_val(&mut i, "--max-query-memory-mb")?
                    .parse::<usize>()
                    .map_err(|e| {
                        DbError::InvalidArgument(format!("invalid --max-query-memory-mb: {e}"))
                    })?
                    .max(64);
            }
            "--no-rows" => save_rows = false,
            "--co-partition-shards" => {
                let raw = next_val(&mut i, "--co-partition-shards")?;
                if raw.eq_ignore_ascii_case("auto") {
                    co_partition_shards = None;
                } else {
                    let n = raw.parse::<usize>().map_err(|e| {
                        DbError::InvalidArgument(format!("invalid --co-partition-shards: {e}"))
                    })?;
                    co_partition_shards = Some(n);
                }
            }
            "--no-co-partition" => {
                co_partition_shards = Some(0);
            }
            "--sf" => {
                let raw = next_val(&mut i, "--sf")?;
                let val = raw.parse::<f64>().map_err(|e| {
                    DbError::InvalidArgument(format!("invalid --sf '{raw}': {e}"))
                })?;
                if !val.is_finite() || val <= 0.0 {
                    return Err(DbError::InvalidArgument(format!(
                        "--sf must be finite and > 0 (got {raw})"
                    )));
                }
                sf = Some(val);
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unknown flag '{other}' (run with --help for usage)"
                )));
            }
        }
        i += 1;
    }

    let data_dir = data_dir
        .ok_or_else(|| DbError::InvalidArgument("--data-dir <path> is required".into()))?;
    if skip_load && load_only {
        return Err(DbError::InvalidArgument(
            "--skip-load and --load-only cannot be combined".into(),
        ));
    }
    if !skip_load && parquet_dir.is_none() {
        return Err(DbError::InvalidArgument(
            "--parquet-dir <path> is required unless --skip-load is set".into(),
        ));
    }

    Ok(Some(CliConfig {
        parquet_dir,
        data_dir,
        workers,
        compression,
        block_cache_mb,
        skip_load,
        load_only,
        tries,
        clear_cache_per_query,
        drop_os_caches,
        queries,
        out_json,
        timeout_ms,
        max_query_memory_mb,
        optimize_after_load,
        save_rows,
        co_partition_shards,
        sf,
    }))
}

// =============================================================================
// Exact 8-Table TPC-H Schema Definitions
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetColKind {
    Int64,
    Float64,
    Str,
}

#[derive(Debug, Clone)]
struct ColPlan {
    name: &'static str,
    kind: TargetColKind,
}

#[derive(Debug, Clone)]
struct TablePlan {
    name: &'static str,
    columns: Vec<ColPlan>,
    order_by: Vec<&'static str>,
}

impl TablePlan {
    fn to_custom_schema(&self) -> CustomTableSchema {
        let cols = self
            .columns
            .iter()
            .map(|c| {
                let ct = match c.kind {
                    TargetColKind::Int64 => CustomColType::Int64,
                    TargetColKind::Float64 => CustomColType::Float64,
                    TargetColKind::Str => CustomColType::String,
                };
                CustomColDef::new(c.name, ct)
            })
            .collect();
        let order_by = self.order_by.iter().map(|s| (*s).to_string()).collect();
        CustomTableSchema::new(self.name, cols, CustomTableEngine::MergeTree, order_by)
    }
}

fn col(name: &'static str, kind: TargetColKind) -> ColPlan {
    ColPlan { name, kind }
}

fn build_tpch_table_plans() -> Vec<TablePlan> {
    use TargetColKind::{Float64, Int64, Str};
    vec![
        TablePlan {
            name: "region",
            columns: vec![
                col("r_regionkey", Int64),
                col("r_name", Str),
                col("r_comment", Str),
            ],
            order_by: vec!["r_regionkey"],
        },
        TablePlan {
            name: "nation",
            columns: vec![
                col("n_nationkey", Int64),
                col("n_name", Str),
                col("n_regionkey", Int64),
                col("n_comment", Str),
            ],
            order_by: vec!["n_nationkey"],
        },
        TablePlan {
            name: "supplier",
            columns: vec![
                col("s_suppkey", Int64),
                col("s_name", Str),
                col("s_address", Str),
                col("s_nationkey", Int64),
                col("s_phone", Str),
                col("s_acctbal", Float64),
                col("s_comment", Str),
            ],
            order_by: vec!["s_suppkey"],
        },
        TablePlan {
            name: "customer",
            columns: vec![
                col("c_custkey", Int64),
                col("c_name", Str),
                col("c_address", Str),
                col("c_nationkey", Int64),
                col("c_phone", Str),
                col("c_acctbal", Float64),
                col("c_mktsegment", Str),
                col("c_comment", Str),
            ],
            order_by: vec!["c_custkey"],
        },
        TablePlan {
            name: "part",
            columns: vec![
                col("p_partkey", Int64),
                col("p_name", Str),
                col("p_mfgr", Str),
                col("p_brand", Str),
                col("p_type", Str),
                col("p_size", Int64),
                col("p_container", Str),
                col("p_retailprice", Float64),
                col("p_comment", Str),
            ],
            order_by: vec!["p_partkey"],
        },
        TablePlan {
            name: "partsupp",
            columns: vec![
                col("ps_partkey", Int64),
                col("ps_suppkey", Int64),
                col("ps_availqty", Int64),
                col("ps_supplycost", Float64),
                col("ps_comment", Str),
            ],
            order_by: vec!["ps_partkey", "ps_suppkey"],
        },
        TablePlan {
            name: "orders",
            columns: vec![
                col("o_orderkey", Int64),
                col("o_custkey", Int64),
                col("o_orderstatus", Str),
                col("o_totalprice", Float64),
                col("o_orderdate", Str),
                col("o_orderpriority", Str),
                col("o_clerk", Str),
                col("o_shippriority", Int64),
                col("o_comment", Str),
            ],
            order_by: vec!["o_orderdate", "o_orderkey"],
        },
        TablePlan {
            name: "lineitem",
            columns: vec![
                col("l_orderkey", Int64),
                col("l_partkey", Int64),
                col("l_suppkey", Int64),
                col("l_linenumber", Int64),
                col("l_quantity", Float64),
                col("l_extendedprice", Float64),
                col("l_discount", Float64),
                col("l_tax", Float64),
                col("l_returnflag", Str),
                col("l_linestatus", Str),
                col("l_shipdate", Str),
                col("l_commitdate", Str),
                col("l_receiptdate", Str),
                col("l_shipinstruct", Str),
                col("l_shipmode", Str),
                col("l_comment", Str),
            ],
            order_by: vec!["l_shipdate", "l_orderkey"],
        },
    ]
}

// =============================================================================
// Parquet Discovery, Task Partitioning & Arrow Columnar Conversion
// =============================================================================

#[derive(Debug, Clone)]
struct LoadTask {
    task_idx: usize,
    table_idx: usize,
    path: PathBuf,
    row_groups: Vec<usize>,
    expected_rows: usize,
}

fn extract_parquet_numeric_key(path: &Path) -> (u8, u64, String) {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let digits = stem
        .rsplit('_')
        .next()
        .filter(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        .or_else(|| {
            let tail = stem.trim_start_matches(|c: char| !c.is_ascii_digit());
            (!tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())).then_some(tail)
        });
    if let Some(d) = digits
        && let Ok(idx) = d.parse::<u64>()
    {
        return (0, idx, file_name);
    }
    (1, u64::MAX, file_name)
}

fn discover_table_parquet_files(root: &Path, table_name: &str) -> Result<Vec<PathBuf>> {
    let sub_dir = root.join(table_name);
    if sub_dir.is_dir() {
        let mut found = Vec::new();
        for ent in fs::read_dir(&sub_dir)? {
            let ent = ent?;
            let p = ent.path();
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
            {
                found.push(p);
            }
        }
        found.sort_by_key(|p| extract_parquet_numeric_key(p));
        if !found.is_empty() {
            return Ok(found);
        }
    }

    let single = root.join(format!("{table_name}.parquet"));
    if single.is_file() {
        return Ok(vec![single]);
    }

    Err(DbError::InvalidArgument(format!(
        "no Parquet files found for TPC-H table '{table_name}' in '{}' (expected {table_name}/*.parquet or {table_name}.parquet)",
        root.display()
    )))
}

fn build_all_load_tasks(
    parquet_root: &Path,
    plans: &[TablePlan],
) -> Result<(Vec<LoadTask>, usize)> {
    let mut tasks = Vec::new();
    let mut total_files = 0usize;

    for (table_idx, plan) in plans.iter().enumerate() {
        let files = discover_table_parquet_files(parquet_root, plan.name)?;
        total_files += files.len();

        for path in files {
            let f = File::open(&path)?;
            let builder = ParquetRecordBatchReaderBuilder::try_new(f).map_err(|e| {
                DbError::Storage(format!("open parquet '{}': {e}", path.display()))
            })?;
            let meta = builder.metadata();
            let num_rgs = meta.num_row_groups();
            let mut rg_rows = Vec::with_capacity(num_rgs);
            let mut total_file_rows = 0usize;
            for rg_idx in 0..num_rgs {
                let n = meta.row_group(rg_idx).num_rows().max(0) as usize;
                rg_rows.push(n);
                total_file_rows = total_file_rows.saturating_add(n);
            }
            if total_file_rows == 0 {
                continue;
            }

            if total_file_rows <= LARGE_FILE_SPLIT_THRESHOLD_ROWS {
                let task_idx = tasks.len();
                tasks.push(LoadTask {
                    task_idx,
                    table_idx,
                    path: path.clone(),
                    row_groups: (0..num_rgs).collect(),
                    expected_rows: total_file_rows,
                });
            } else {
                // Split monolithic large Parquet files into ~3.75M-row chunks so SF10 60M
                // lineitem yields ~16 segments for full 16-core parallelism & bounded RSS.
                let mut cur_rgs = Vec::new();
                let mut cur_rows = 0usize;
                for (rg_idx, &n) in rg_rows.iter().enumerate() {
                    if !cur_rgs.is_empty() && cur_rows.saturating_add(n) > TARGET_SEGMENT_ROWS {
                        let task_idx = tasks.len();
                        tasks.push(LoadTask {
                            task_idx,
                            table_idx,
                            path: path.clone(),
                            row_groups: std::mem::take(&mut cur_rgs),
                            expected_rows: cur_rows,
                        });
                        cur_rows = 0;
                    }
                    cur_rgs.push(rg_idx);
                    cur_rows = cur_rows.saturating_add(n);
                }
                if !cur_rgs.is_empty() {
                    let task_idx = tasks.len();
                    tasks.push(LoadTask {
                        task_idx,
                        table_idx,
                        path: path.clone(),
                        row_groups: cur_rgs,
                        expected_rows: cur_rows,
                    });
                }
            }
        }
    }

    if tasks.is_empty() {
        return Err(DbError::InvalidArgument(
            "selected TPC-H Parquet files contain 0 rows".into(),
        ));
    }

    // Longest-Processing-Time-First (LPT) scheduling keeps all workers saturated.
    tasks.sort_by(|a, b| {
        b.expected_rows
            .cmp(&a.expected_rows)
            .then_with(|| a.table_idx.cmp(&b.table_idx))
            .then_with(|| a.task_idx.cmp(&b.task_idx))
    });
    for (i, t) in tasks.iter_mut().enumerate() {
        t.task_idx = i;
    }

    Ok((tasks, total_files))
}

/// O(1) civil-from-days conversion (Howard Hinnant's algorithm) formatting days since
/// `1970-01-01` into canonical ISO `'YYYY-MM-DD'` with zero external date crates.
#[inline]
fn format_days_since_epoch(days: i64) -> String {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y0 = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dd = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yy = y0 + i64::from(mo <= 2);
    format!("{yy:04}-{mo:02}-{dd:02}")
}

#[inline]
fn format_days_cached(days: i64, cache: &mut HashMap<i64, String>) -> String {
    if let Some(s) = cache.get(&days) {
        return s.clone();
    }
    if cache.len() > 8_192 {
        cache.clear();
    }
    let formatted = format_days_since_epoch(days);
    cache.insert(days, formatted.clone());
    formatted
}

enum ColAccumulator {
    Int64 {
        values: Vec<i64>,
        null_bm: Option<Vec<u8>>,
    },
    Float64 {
        values: Vec<f64>,
        null_bm: Option<Vec<u8>>,
    },
    Str {
        values: Vec<String>,
        null_bm: Option<Vec<u8>>,
    },
}

impl ColAccumulator {
    fn with_capacity(kind: TargetColKind, cap: usize) -> Self {
        match kind {
            TargetColKind::Int64 => Self::Int64 {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
            TargetColKind::Float64 => Self::Float64 {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
            TargetColKind::Str => Self::Str {
                values: Vec::with_capacity(cap),
                null_bm: None,
            },
        }
    }

    fn into_bulk_input(self) -> BulkColumnInput {
        match self {
            Self::Int64 { values, null_bm } => BulkColumnInput::Int64 { values, null_bm },
            Self::Float64 { values, null_bm } => BulkColumnInput::Float64 { values, null_bm },
            Self::Str { values, null_bm } => BulkColumnInput::Str { values, null_bm },
        }
    }
}

/// Update TrajectDB null bitmap (`bit 1 = NULL`) lazily only when nulls are actually present.
fn mark_nulls(null_bm: &mut Option<Vec<u8>>, base_row: usize, arr: &dyn Array) {
    let n = arr.len();
    let needed = (base_row + n).div_ceil(8);
    if arr.null_count() == 0 {
        if let Some(bm) = null_bm.as_mut()
            && bm.len() < needed
        {
            bm.resize(needed, 0);
        }
        return;
    }
    let bm = null_bm.get_or_insert_with(|| vec![0u8; needed]);
    if bm.len() < needed {
        bm.resize(needed, 0);
    }
    for i in 0..n {
        if arr.is_null(i) {
            let row = base_row + i;
            bm[row >> 3] |= 1u8 << (row & 7);
        }
    }
}

fn zero_null_i64_slots(values: &mut [i64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0;
        }
    }
}

fn zero_null_f64_slots(values: &mut [f64], base_row: usize, arr: &dyn Array) {
    if arr.null_count() == 0 {
        return;
    }
    for i in 0..arr.len() {
        if arr.is_null(i) {
            values[base_row + i] = 0.0;
        }
    }
}

fn append_date_days<I>(
    values: &mut Vec<String>,
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    arr: &dyn Array,
    iter: I,
    date_cache: &mut HashMap<i64, String>,
) where
    I: Iterator<Item = i64>,
{
    mark_nulls(null_bm, base_row, arr);
    if arr.null_count() == 0 {
        for days in iter {
            values.push(format_days_cached(days, date_cache));
        }
    } else {
        for (i, days) in iter.enumerate() {
            if arr.is_null(i) {
                values.push(String::new());
            } else {
                values.push(format_days_cached(days, date_cache));
            }
        }
    }
}

fn append_scaled_decimal_iter<I>(values: &mut Vec<f64>, iter: I, scale: i8)
where
    I: Iterator<Item = f64>,
{
    if scale == 0 {
        values.extend(iter);
    } else if scale > 0 {
        let divisor = 10_f64.powi(i32::from(scale));
        values.extend(iter.map(|v| v / divisor));
    } else {
        let factor = 10_f64.powi(-i32::from(scale));
        values.extend(iter.map(|v| v * factor));
    }
}

fn append_column_batch(
    plan: &ColPlan,
    acc: &mut ColAccumulator,
    arr: &dyn Array,
    base_row: usize,
    date_cache: &mut HashMap<i64, String>,
) -> Result<()> {
    let col_name = plan.name;
    match (plan.kind, acc) {
        (TargetColKind::Int64, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match arr.data_type() {
                DataType::Int8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int8Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::Int16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int16Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    values.extend_from_slice(a.values());
                }
                DataType::UInt8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt8Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::UInt16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt16Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt16Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::UInt32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt32Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::UInt64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt64Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                DataType::Decimal32(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal32Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| i64::from(v)));
                }
                DataType::Decimal64(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal64Array downcast"))
                        })?;
                    values.extend_from_slice(a.values());
                }
                DataType::Decimal128(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal128Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal128Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v as i64));
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for Int64 column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots(values, base_row, arr);
        }
        (TargetColKind::Float64, ColAccumulator::Float64 { values, null_bm }) => {
            mark_nulls(null_bm, base_row, arr);
            match *arr.data_type() {
                DataType::Decimal128(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal128Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal128Array downcast"))
                        })?;
                    append_scaled_decimal_iter(
                        values,
                        a.values().iter().map(|&v| v as f64),
                        scale,
                    );
                }
                DataType::Decimal64(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal64Array downcast"))
                        })?;
                    append_scaled_decimal_iter(
                        values,
                        a.values().iter().map(|&v| v as f64),
                        scale,
                    );
                }
                DataType::Decimal32(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal32Array downcast"))
                        })?;
                    append_scaled_decimal_iter(
                        values,
                        a.values().iter().map(|&v| f64::from(v)),
                        scale,
                    );
                }
                DataType::Float16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float16Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float16Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| v.to_f64()));
                }
                DataType::Float32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float32Array downcast"))
                        })?;
                    values.extend(a.values().iter().map(|&v| f64::from(v)));
                }
                DataType::Float64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float64Array downcast"))
                        })?;
                    values.extend_from_slice(a.values());
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| f64::from(v)));
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    values.extend(a.values().iter().map(|&v| v as f64));
                }
                ref other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for Float64 column '{col_name}'"
                    )));
                }
            }
            zero_null_f64_slots(values, base_row, arr);
        }
        (TargetColKind::Str, ColAccumulator::Str { values, null_bm }) => {
            let n = arr.len();
            let has_nulls = arr.null_count() > 0;
            match arr.data_type() {
                DataType::Date32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Date32Array downcast"))
                        })?;
                    append_date_days(
                        values,
                        null_bm,
                        base_row,
                        arr,
                        a.values().iter().map(|&d| i64::from(d)),
                        date_cache,
                    );
                }
                DataType::Date64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Date64Array downcast"))
                        })?;
                    append_date_days(
                        values,
                        null_bm,
                        base_row,
                        arr,
                        a.values().iter().map(|&ms| ms.div_euclid(86_400_000)),
                        date_cache,
                    );
                }
                DataType::Utf8 => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' StringArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(a.value(i).to_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                a.value(i).to_owned()
                            });
                        }
                    }
                }
                DataType::LargeUtf8 => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<LargeStringArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' LargeStringArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(a.value(i).to_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                a.value(i).to_owned()
                            });
                        }
                    }
                }
                DataType::Utf8View => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringViewArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' StringViewArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(a.value(i).to_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                a.value(i).to_owned()
                            });
                        }
                    }
                }
                DataType::Binary => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<BinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' BinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(i)).into_owned()
                            });
                        }
                    }
                }
                DataType::LargeBinary => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<LargeBinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' LargeBinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(i)).into_owned()
                            });
                        }
                    }
                }
                DataType::BinaryView => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<BinaryViewArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' BinaryViewArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(i)).into_owned()
                            });
                        }
                    }
                }
                DataType::FixedSizeBinary(_) => {
                    mark_nulls(null_bm, base_row, arr);
                    let a = arr
                        .as_any()
                        .downcast_ref::<FixedSizeBinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' FixedSizeBinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for i in 0..n {
                            values.push(String::from_utf8_lossy(a.value(i)).into_owned());
                        }
                    } else {
                        for i in 0..n {
                            values.push(if a.is_null(i) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(i)).into_owned()
                            });
                        }
                    }
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for String column '{col_name}'"
                    )));
                }
            }
        }
        _ => {
            return Err(DbError::Storage(format!(
                "internal accumulator mismatch for column '{col_name}'"
            )));
        }
    }
    Ok(())
}

fn read_task_to_columns(
    task: &LoadTask,
    table_plan: &TablePlan,
) -> Result<(usize, Vec<(String, BulkColumnInput)>)> {
    let file = File::open(&task.path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
        DbError::Storage(format!("open parquet '{}': {e}", task.path.display()))
    })?;
    let arrow_schema = builder.schema();

    let mut col_indices = Vec::with_capacity(table_plan.columns.len());
    for col_plan in &table_plan.columns {
        let idx = arrow_schema
            .index_of(col_plan.name)
            .ok()
            .or_else(|| {
                arrow_schema
                    .fields()
                    .iter()
                    .position(|f| f.name().eq_ignore_ascii_case(col_plan.name))
            })
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "parquet '{}' for table '{}' missing column '{}'",
                    task.path.display(),
                    table_plan.name,
                    col_plan.name
                ))
            })?;
        col_indices.push(idx);
    }

    let reader = builder
        .with_row_groups(task.row_groups.clone())
        .with_batch_size(PARQUET_READ_BATCH_ROWS)
        .build()
        .map_err(|e| {
            DbError::Storage(format!(
                "build parquet reader '{}': {e}",
                task.path.display()
            ))
        })?;

    let mut accs: Vec<ColAccumulator> = table_plan
        .columns
        .iter()
        .map(|c| ColAccumulator::with_capacity(c.kind, task.expected_rows))
        .collect();
    let mut date_cache: HashMap<i64, String> = HashMap::with_capacity(2_560);
    let mut row_count: usize = 0;

    for batch_res in reader {
        let batch: RecordBatch = batch_res.map_err(|e| {
            DbError::Storage(format!("read parquet batch '{}': {e}", task.path.display()))
        })?;
        let n = batch.num_rows();
        if n == 0 {
            continue;
        }
        for ((&col_idx, col_plan), acc) in col_indices
            .iter()
            .zip(table_plan.columns.iter())
            .zip(accs.iter_mut())
        {
            let arr = batch.column(col_idx).as_ref();
            append_column_batch(col_plan, acc, arr, row_count, &mut date_cache)?;
        }
        row_count += n;
    }

    let columns: Vec<(String, BulkColumnInput)> = table_plan
        .columns
        .iter()
        .zip(accs)
        .map(|(c, acc)| (c.name.to_string(), acc.into_bulk_input()))
        .collect();
    Ok((row_count, columns))
}

// =============================================================================
// 2-Level Horizontal Range Co-Partitioning (TPC-H Clause 1.5)
// =============================================================================

const CO_PARTITION_MAX_WAVE_SHARDS: usize = 16;
const CO_PARTITION_MAX_WAVE_ROWS: usize = 16_000_000;

fn resolve_co_partition_shards(cfg_opt: Option<usize>, lineitem_rows: u64) -> usize {
    match cfg_opt {
        Some(n) => n,
        None => {
            if lineitem_rows >= 10_000_000 {
                64
            } else if lineitem_rows >= 1_000_000 {
                16
            } else {
                1
            }
        }
    }
}

/// Monotonic horizontal range partition function mapping a 1-based TPC-H key into `[0, shards)`.
#[inline]
fn compute_range_shard(key: i64, max_key: i64, shards: usize) -> usize {
    debug_assert!(shards >= 1);
    let clamped = key.saturating_sub(1).max(0) as u128;
    let denom = max_key.max(1) as u128;
    ((clamped * (shards as u128)) / denom).min((shards - 1) as u128) as usize
}

#[derive(Debug, Clone)]
struct RgKeyMeta {
    rg_idx: usize,
    /// Exact `(min_key, max_key)` for the partition key column when `null_count == 0`.
    key_min_max: Option<(i64, i64)>,
}

#[derive(Debug, Clone)]
struct TableFileMeta {
    path: PathBuf,
    total_rows: usize,
    row_groups: Vec<RgKeyMeta>,
}

#[derive(Debug, Clone)]
struct ShardIngestInfo {
    shard_id: usize,
    seg_id: u64,
    row_count: usize,
    min_key: i64,
    max_key: i64,
}

fn extract_rg_i64_min_max(stats: &Statistics, arrow_dt: &DataType) -> Option<(i64, i64)> {
    if stats.null_count_opt() != Some(0) {
        return None;
    }
    let (min_v, max_v) = match (stats, arrow_dt) {
        (Statistics::Int64(s), DataType::Int64) => (*s.min_opt()?, *s.max_opt()?),
        (Statistics::Int64(s), DataType::UInt64) => {
            let lo = *s.min_opt()? as u64;
            let hi = *s.max_opt()? as u64;
            if hi > i64::MAX as u64 || lo > hi {
                return None;
            }
            (lo as i64, hi as i64)
        }
        (Statistics::Int32(s), DataType::Int8 | DataType::Int16 | DataType::Int32) => {
            (i64::from(*s.min_opt()?), i64::from(*s.max_opt()?))
        }
        (Statistics::Int32(s), DataType::UInt8 | DataType::UInt16 | DataType::UInt32) => (
            i64::from(*s.min_opt()? as u32),
            i64::from(*s.max_opt()? as u32),
        ),
        _ => return None,
    };
    if min_v <= max_v {
        Some((min_v, max_v))
    } else {
        None
    }
}

fn resolve_arrow_col_index(
    arrow_schema: &arrow_schema::Schema,
    table_name: &str,
    col_name: &str,
    path: &Path,
) -> Result<usize> {
    arrow_schema
        .index_of(col_name)
        .ok()
        .or_else(|| {
            arrow_schema
                .fields()
                .iter()
                .position(|f| f.name().eq_ignore_ascii_case(col_name))
        })
        .ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "parquet '{}' for table '{}' missing column '{}'",
                path.display(),
                table_name,
                col_name
            ))
        })
}

fn inspect_table_files(
    parquet_root: &Path,
    table_name: &str,
    key_col_name: Option<&str>,
) -> Result<Vec<TableFileMeta>> {
    let paths = discover_table_parquet_files(parquet_root, table_name)?;
    let mut out = Vec::with_capacity(paths.len());

    for path in paths {
        let f = File::open(&path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(f)
            .map_err(|e| DbError::Storage(format!("open parquet '{}': {e}", path.display())))?;
        let meta = builder.metadata();
        let arrow_schema = builder.schema();

        let key_lookup: Option<(usize, DataType)> = if let Some(kname) = key_col_name {
            let arrow_idx = resolve_arrow_col_index(arrow_schema, table_name, kname, &path)?;
            let arrow_dt = arrow_schema.field(arrow_idx).data_type().clone();
            let leaf_idx = meta
                .file_metadata()
                .schema_descr()
                .columns()
                .iter()
                .position(|c| c.name().eq_ignore_ascii_case(kname));
            leaf_idx.map(|li| (li, arrow_dt))
        } else {
            None
        };

        let num_rgs = meta.num_row_groups();
        let mut row_groups = Vec::with_capacity(num_rgs);
        let mut total_rows = 0usize;
        for rg_idx in 0..num_rgs {
            let rg_meta = meta.row_group(rg_idx);
            let n = rg_meta.num_rows().max(0) as usize;
            if n == 0 {
                continue;
            }
            let key_min_max = key_lookup.as_ref().and_then(|(leaf_idx, dt)| {
                let stats = rg_meta.column(*leaf_idx).statistics()?;
                extract_rg_i64_min_max(stats, dt)
            });
            row_groups.push(RgKeyMeta {
                rg_idx,
                key_min_max,
            });
            total_rows = total_rows.saturating_add(n);
        }

        if total_rows > 0 {
            out.push(TableFileMeta {
                path,
                total_rows,
                row_groups,
            });
        }
    }

    Ok(out)
}

fn extract_i64_column_values(arr: &dyn Array, col_name: &str, out: &mut Vec<i64>) -> Result<()> {
    out.clear();
    out.reserve(arr.len());
    let has_nulls = arr.null_count() > 0;
    match arr.data_type() {
        DataType::Int8 => {
            let a = arr
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int8Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::Int16 => {
            let a = arr
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::Int32 => {
            let a = arr
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::Int64 => {
            let a = arr
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
            out.extend_from_slice(a.values());
        }
        DataType::UInt8 => {
            let a = arr
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt8Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::UInt16 => {
            let a = arr
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt16Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::UInt32 => {
            let a = arr
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt32Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::UInt64 => {
            let a = arr
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt64Array downcast")))?;
            out.extend(a.values().iter().map(|&v| v as i64));
        }
        DataType::Decimal32(_, 0) => {
            let a = arr
                .as_any()
                .downcast_ref::<Decimal32Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Decimal32Array downcast")))?;
            out.extend(a.values().iter().map(|&v| i64::from(v)));
        }
        DataType::Decimal64(_, 0) => {
            let a = arr
                .as_any()
                .downcast_ref::<Decimal64Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Decimal64Array downcast")))?;
            out.extend_from_slice(a.values());
        }
        DataType::Decimal128(_, 0) => {
            let a = arr
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec(format!("'{col_name}' Decimal128Array downcast")))?;
            out.extend(a.values().iter().map(|&v| v as i64));
        }
        other => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported Arrow type {other:?} for partition key column '{col_name}'"
            )));
        }
    }
    if has_nulls {
        for (i, slot) in out.iter_mut().enumerate() {
            if arr.is_null(i) {
                *slot = 0;
            }
        }
    }
    Ok(())
}

fn compute_table_max_key(
    files: &[TableFileMeta],
    table_name: &str,
    key_col_name: &str,
) -> Result<i64> {
    let mut max_key = 0i64;
    let mut missing_rgs: Vec<(&Path, Vec<usize>)> = Vec::new();

    for f in files {
        let mut rgs = Vec::new();
        for rg in &f.row_groups {
            if let Some((_, hi)) = rg.key_min_max {
                if hi > max_key {
                    max_key = hi;
                }
            } else {
                rgs.push(rg.rg_idx);
            }
        }
        if !rgs.is_empty() {
            missing_rgs.push((f.path.as_path(), rgs));
        }
    }

    if !missing_rgs.is_empty() {
        let mut scratch = Vec::with_capacity(PARQUET_READ_BATCH_ROWS);
        for (path, rgs) in missing_rgs {
            let file = File::open(path)?;
            let builder = ParquetRecordBatchReaderBuilder::try_new(file)
                .map_err(|e| DbError::Storage(format!("open parquet '{}': {e}", path.display())))?;
            let col_idx = resolve_arrow_col_index(builder.schema(), table_name, key_col_name, path)?;
            let mask = ProjectionMask::roots(builder.parquet_schema(), [col_idx]);
            let reader = builder
                .with_projection(mask)
                .with_row_groups(rgs)
                .with_batch_size(PARQUET_READ_BATCH_ROWS)
                .build()
                .map_err(|e| {
                    DbError::Storage(format!(
                        "build key-scan parquet reader '{}': {e}",
                        path.display()
                    ))
                })?;
            for batch_res in reader {
                let batch = batch_res.map_err(|e| {
                    DbError::Storage(format!("read key-scan batch '{}': {e}", path.display()))
                })?;
                if batch.num_rows() == 0 {
                    continue;
                }
                extract_i64_column_values(batch.column(0).as_ref(), key_col_name, &mut scratch)?;
                for &v in &scratch {
                    if v > max_key {
                        max_key = v;
                    }
                }
            }
        }
    }

    Ok(max_key.max(1))
}

fn mark_nulls_indexed(
    null_bm: &mut Option<Vec<u8>>,
    base_row: usize,
    arr: &dyn Array,
    indices: &[usize],
) {
    let needed = (base_row + indices.len()).div_ceil(8);
    if arr.null_count() == 0 {
        if let Some(bm) = null_bm.as_mut()
            && bm.len() < needed
        {
            bm.resize(needed, 0);
        }
        return;
    }
    for (k, &row_idx) in indices.iter().enumerate() {
        if arr.is_null(row_idx) {
            let bm = null_bm.get_or_insert_with(|| vec![0u8; needed]);
            if bm.len() < needed {
                bm.resize(needed, 0);
            }
            let dst = base_row + k;
            bm[dst >> 3] |= 1u8 << (dst & 7);
        }
    }
    if let Some(bm) = null_bm.as_mut()
        && bm.len() < needed
    {
        bm.resize(needed, 0);
    }
}

fn zero_null_i64_slots_indexed(
    values: &mut [i64],
    base_row: usize,
    arr: &dyn Array,
    indices: &[usize],
) {
    if arr.null_count() == 0 {
        return;
    }
    for (k, &row_idx) in indices.iter().enumerate() {
        if arr.is_null(row_idx) {
            values[base_row + k] = 0;
        }
    }
}

fn zero_null_f64_slots_indexed(
    values: &mut [f64],
    base_row: usize,
    arr: &dyn Array,
    indices: &[usize],
) {
    if arr.null_count() == 0 {
        return;
    }
    for (k, &row_idx) in indices.iter().enumerate() {
        if arr.is_null(row_idx) {
            values[base_row + k] = 0.0;
        }
    }
}

fn append_column_batch_indexed(
    plan: &ColPlan,
    acc: &mut ColAccumulator,
    arr: &dyn Array,
    base_row: usize,
    indices: &[usize],
    date_cache: &mut HashMap<i64, String>,
) -> Result<()> {
    let col_name = plan.name;
    let has_nulls = arr.null_count() > 0;
    match (plan.kind, acc) {
        (TargetColKind::Int64, ColAccumulator::Int64 { values, null_bm }) => {
            mark_nulls_indexed(null_bm, base_row, arr, indices);
            values.reserve(indices.len());
            match arr.data_type() {
                DataType::Int8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int8Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::Int16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int16Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int16Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r]));
                }
                DataType::UInt8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt8Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt8Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::UInt16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt16Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt16Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::UInt32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt32Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::UInt64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<UInt64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' UInt64Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r] as i64));
                }
                DataType::Decimal32(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal32Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| i64::from(src[r])));
                }
                DataType::Decimal64(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal64Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r]));
                }
                DataType::Decimal128(_, 0) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal128Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal128Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r] as i64));
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for Int64 column '{col_name}'"
                    )));
                }
            }
            zero_null_i64_slots_indexed(values, base_row, arr, indices);
        }
        (TargetColKind::Float64, ColAccumulator::Float64 { values, null_bm }) => {
            mark_nulls_indexed(null_bm, base_row, arr, indices);
            values.reserve(indices.len());
            match *arr.data_type() {
                DataType::Decimal128(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal128Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal128Array downcast"))
                        })?;
                    let src = a.values();
                    append_scaled_decimal_iter(
                        values,
                        indices.iter().map(|&r| src[r] as f64),
                        scale,
                    );
                }
                DataType::Decimal64(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal64Array downcast"))
                        })?;
                    let src = a.values();
                    append_scaled_decimal_iter(
                        values,
                        indices.iter().map(|&r| src[r] as f64),
                        scale,
                    );
                }
                DataType::Decimal32(_, scale) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Decimal32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Decimal32Array downcast"))
                        })?;
                    let src = a.values();
                    append_scaled_decimal_iter(
                        values,
                        indices.iter().map(|&r| f64::from(src[r])),
                        scale,
                    );
                }
                DataType::Float16 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float16Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float16Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r].to_f64()));
                }
                DataType::Float32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float32Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| f64::from(src[r])));
                }
                DataType::Float64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Float64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Float64Array downcast"))
                        })?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r]));
                }
                DataType::Int32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int32Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int32Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| f64::from(src[r])));
                }
                DataType::Int64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Int64Array>()
                        .ok_or_else(|| DbError::Codec(format!("'{col_name}' Int64Array downcast")))?;
                    let src = a.values();
                    values.extend(indices.iter().map(|&r| src[r] as f64));
                }
                ref other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for Float64 column '{col_name}'"
                    )));
                }
            }
            zero_null_f64_slots_indexed(values, base_row, arr, indices);
        }
        (TargetColKind::Str, ColAccumulator::Str { values, null_bm }) => {
            mark_nulls_indexed(null_bm, base_row, arr, indices);
            values.reserve(indices.len());
            match arr.data_type() {
                DataType::Date32 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date32Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Date32Array downcast"))
                        })?;
                    let src = a.values();
                    if !has_nulls {
                        for &r in indices {
                            values.push(format_days_cached(i64::from(src[r]), date_cache));
                        }
                    } else {
                        for &r in indices {
                            if a.is_null(r) {
                                values.push(String::new());
                            } else {
                                values.push(format_days_cached(i64::from(src[r]), date_cache));
                            }
                        }
                    }
                }
                DataType::Date64 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<Date64Array>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' Date64Array downcast"))
                        })?;
                    let src = a.values();
                    if !has_nulls {
                        for &r in indices {
                            values.push(format_days_cached(
                                src[r].div_euclid(86_400_000),
                                date_cache,
                            ));
                        }
                    } else {
                        for &r in indices {
                            if a.is_null(r) {
                                values.push(String::new());
                            } else {
                                values.push(format_days_cached(
                                    src[r].div_euclid(86_400_000),
                                    date_cache,
                                ));
                            }
                        }
                    }
                }
                DataType::Utf8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' StringArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(a.value(r).to_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                a.value(r).to_owned()
                            });
                        }
                    }
                }
                DataType::LargeUtf8 => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<LargeStringArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' LargeStringArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(a.value(r).to_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                a.value(r).to_owned()
                            });
                        }
                    }
                }
                DataType::Utf8View => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<StringViewArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' StringViewArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(a.value(r).to_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                a.value(r).to_owned()
                            });
                        }
                    }
                }
                DataType::Binary => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<BinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' BinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(String::from_utf8_lossy(a.value(r)).into_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(r)).into_owned()
                            });
                        }
                    }
                }
                DataType::LargeBinary => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<LargeBinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' LargeBinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(String::from_utf8_lossy(a.value(r)).into_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(r)).into_owned()
                            });
                        }
                    }
                }
                DataType::BinaryView => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<BinaryViewArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' BinaryViewArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(String::from_utf8_lossy(a.value(r)).into_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(r)).into_owned()
                            });
                        }
                    }
                }
                DataType::FixedSizeBinary(_) => {
                    let a = arr
                        .as_any()
                        .downcast_ref::<FixedSizeBinaryArray>()
                        .ok_or_else(|| {
                            DbError::Codec(format!("'{col_name}' FixedSizeBinaryArray downcast"))
                        })?;
                    if !has_nulls {
                        for &r in indices {
                            values.push(String::from_utf8_lossy(a.value(r)).into_owned());
                        }
                    } else {
                        for &r in indices {
                            values.push(if a.is_null(r) {
                                String::new()
                            } else {
                                String::from_utf8_lossy(a.value(r)).into_owned()
                            });
                        }
                    }
                }
                other => {
                    return Err(DbError::InvalidArgument(format!(
                        "unsupported Arrow type {other:?} for String column '{col_name}'"
                    )));
                }
            }
        }
        _ => {
            return Err(DbError::Storage(format!(
                "internal accumulator mismatch for column '{col_name}'"
            )));
        }
    }
    Ok(())
}

/// Read all Parquet files of a dimension table (`region`, `nation`, `supplier`, `customer`, `part`)
/// into a single `ORDER BY pk` `.ctseg` segment so Invention #15 applies directly to all 5 tables.
fn load_single_segment_table(
    db: &TrajectDb,
    table_plan: &TablePlan,
    files: &[TableFileMeta],
) -> Result<(Option<u64>, usize, f64, f64)> {
    let total_rows: usize = files.iter().map(|f| f.total_rows).sum();
    if total_rows == 0 {
        return Ok((None, 0, 0.0, 0.0));
    }

    let t_read = Instant::now();
    let mut accs: Vec<ColAccumulator> = table_plan
        .columns
        .iter()
        .map(|c| ColAccumulator::with_capacity(c.kind, total_rows))
        .collect();
    let mut date_cache: HashMap<i64, String> = HashMap::with_capacity(2_560);
    let mut row_count = 0usize;

    for fm in files {
        let file = File::open(&fm.path)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(file)
            .map_err(|e| DbError::Storage(format!("open parquet '{}': {e}", fm.path.display())))?;
        let arrow_schema = builder.schema();
        let mut col_indices = Vec::with_capacity(table_plan.columns.len());
        for col_plan in &table_plan.columns {
            col_indices.push(resolve_arrow_col_index(
                arrow_schema,
                table_plan.name,
                col_plan.name,
                &fm.path,
            )?);
        }
        let rgs: Vec<usize> = fm.row_groups.iter().map(|rg| rg.rg_idx).collect();
        let reader = builder
            .with_row_groups(rgs)
            .with_batch_size(PARQUET_READ_BATCH_ROWS)
            .build()
            .map_err(|e| {
                DbError::Storage(format!(
                    "build parquet reader '{}': {e}",
                    fm.path.display()
                ))
            })?;
        for batch_res in reader {
            let batch = batch_res.map_err(|e| {
                DbError::Storage(format!("read parquet batch '{}': {e}", fm.path.display()))
            })?;
            let n = batch.num_rows();
            if n == 0 {
                continue;
            }
            for ((&col_idx, col_plan), acc) in col_indices
                .iter()
                .zip(table_plan.columns.iter())
                .zip(accs.iter_mut())
            {
                append_column_batch(
                    col_plan,
                    acc,
                    batch.column(col_idx).as_ref(),
                    row_count,
                    &mut date_cache,
                )?;
            }
            row_count += n;
        }
    }
    let read_secs = t_read.elapsed().as_secs_f64();

    let columns: Vec<(String, BulkColumnInput)> = table_plan
        .columns
        .iter()
        .zip(accs)
        .map(|(c, acc)| (c.name.to_string(), acc.into_bulk_input()))
        .collect();
    let t_ing = Instant::now();
    let seg_id = db
        .custom_tables()
        .ingest_columnar_segment_no_wal(table_plan.name, row_count, columns)?;
    let ing_secs = t_ing.elapsed().as_secs_f64();
    Ok((Some(seg_id), row_count, read_secs, ing_secs))
}

struct ShardAcc {
    accs: Vec<ColAccumulator>,
    row_count: usize,
    min_key: i64,
    max_key: i64,
}

impl ShardAcc {
    fn new(table_plan: &TablePlan, cap: usize) -> Self {
        Self {
            accs: table_plan
                .columns
                .iter()
                .map(|c| ColAccumulator::with_capacity(c.kind, cap))
                .collect(),
            row_count: 0,
            min_key: i64::MAX,
            max_key: i64::MIN,
        }
    }
}

struct WaveReadJob<'a> {
    path: &'a Path,
    row_groups: Vec<usize>,
}

/// Memory-bounded streaming wave range-partitioned table loader:
/// - Processes `shards` in waves of up to `CO_PARTITION_MAX_WAVE_SHARDS` (16) shards
///   (and `<= CO_PARTITION_MAX_WAVE_ROWS` rows/wave) so SF10 60M `lineitem` uses 4 waves
///   of 16 shards with bounded Peak RSS.
/// - Prunes Parquet row groups per wave using exact row-group `[min_key, max_key]` metadata
///   statistics (so `dbgen`-ordered Parquet is read ~1x total across all waves!).
/// - Ingests each non-empty shard in parallel as ONE `.ctseg` segment sorted by `schema.order_by`,
///   dropping each shard's column vectors immediately upon completion.
#[allow(clippy::too_many_arguments)]
fn load_range_partitioned_table(
    db: &TrajectDb,
    table_plan: &TablePlan,
    files: &[TableFileMeta],
    key_col_name: &str,
    max_key: i64,
    shards: usize,
    workers: usize,
    t_load: Instant,
    loaded_rows: &AtomicU64,
    per_table_rows: &AtomicU64,
    print_lock: &Mutex<()>,
) -> Result<Vec<ShardIngestInfo>> {
    let total_rows: usize = files.iter().map(|f| f.total_rows).sum();
    if total_rows == 0 {
        return Ok(Vec::new());
    }

    let est_rows_per_shard = total_rows.div_ceil(shards).max(1);
    let max_shards_per_wave = (CO_PARTITION_MAX_WAVE_ROWS / est_rows_per_shard)
        .clamp(1, CO_PARTITION_MAX_WAVE_SHARDS)
        .min(shards);
    let num_waves = shards.div_ceil(max_shards_per_wave);
    let shard_cap = est_rows_per_shard.saturating_add(est_rows_per_shard / 16);

    let mut all_shard_infos: Vec<ShardIngestInfo> = Vec::with_capacity(shards);

    for wave in 0..num_waves {
        let shard_lo = wave * max_shards_per_wave;
        let shard_hi = (shard_lo + max_shards_per_wave).min(shards);
        let wave_len = shard_hi - shard_lo;

        // Collect all row groups whose key statistics overlap `[shard_lo, shard_hi)`.
        let mut overlapping_per_file: Vec<(&Path, Vec<usize>)> = Vec::new();
        let mut total_overlapping_rgs = 0usize;
        for fm in files {
            let mut rgs = Vec::new();
            for rg in &fm.row_groups {
                let overlaps = match rg.key_min_max {
                    Some((rg_min, rg_max)) => {
                        let lo_s = compute_range_shard(rg_min, max_key, shards);
                        let hi_s = compute_range_shard(rg_max, max_key, shards);
                        !(hi_s < shard_lo || lo_s >= shard_hi)
                    }
                    None => true,
                };
                if overlaps {
                    rgs.push(rg.rg_idx);
                }
            }
            if !rgs.is_empty() {
                total_overlapping_rgs += rgs.len();
                overlapping_per_file.push((fm.path.as_path(), rgs));
            }
        }

        if total_overlapping_rgs == 0 {
            continue;
        }

        // Split overlapping row groups into balanced read jobs to saturate `workers`.
        let target_jobs = workers.saturating_mul(2).max(1);
        let rgs_per_job = total_overlapping_rgs.div_ceil(target_jobs).max(1);
        let mut read_jobs: Vec<WaveReadJob<'_>> = Vec::new();
        for (path, rgs) in overlapping_per_file {
            for chunk in rgs.chunks(rgs_per_job) {
                read_jobs.push(WaveReadJob {
                    path,
                    row_groups: chunk.to_vec(),
                });
            }
        }

        let wave_shards: Vec<Mutex<ShardAcc>> = (0..wave_len)
            .map(|_| Mutex::new(ShardAcc::new(table_plan, shard_cap)))
            .collect();

        // Phase A: Parallel Parquet read + range scatter into `wave_shards`.
        let t_wave_read = Instant::now();
        let next_job = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let first_error: Mutex<Option<DbError>> = Mutex::new(None);
        let read_workers = workers.min(read_jobs.len()).max(1);
        let num_jobs = read_jobs.len();

        std::thread::scope(|scope| {
            for _ in 0..read_workers {
                scope.spawn(|| {
                    let mut key_buf: Vec<i64> = Vec::with_capacity(PARQUET_READ_BATCH_ROWS);
                    let mut local_buckets: Vec<Vec<usize>> =
                        (0..wave_len).map(|_| Vec::new()).collect();
                    let mut local_minmax: Vec<(i64, i64)> = vec![(i64::MAX, i64::MIN); wave_len];
                    let mut date_cache: HashMap<i64, String> = HashMap::with_capacity(2_560);

                    loop {
                        if failed.load(Ordering::Acquire) {
                            break;
                        }
                        let job_idx = next_job.fetch_add(1, Ordering::Relaxed);
                        if job_idx >= num_jobs {
                            break;
                        }
                        let job = &read_jobs[job_idx];
                        let res: Result<()> = (|| {
                            let file = File::open(job.path)?;
                            let builder =
                                ParquetRecordBatchReaderBuilder::try_new(file).map_err(|e| {
                                    DbError::Storage(format!(
                                        "open parquet '{}': {e}",
                                        job.path.display()
                                    ))
                                })?;
                            let arrow_schema = builder.schema();
                            let key_col_idx = resolve_arrow_col_index(
                                arrow_schema,
                                table_plan.name,
                                key_col_name,
                                job.path,
                            )?;
                            let mut col_indices = Vec::with_capacity(table_plan.columns.len());
                            for col_plan in &table_plan.columns {
                                col_indices.push(resolve_arrow_col_index(
                                    arrow_schema,
                                    table_plan.name,
                                    col_plan.name,
                                    job.path,
                                )?);
                            }

                            let reader = builder
                                .with_row_groups(job.row_groups.clone())
                                .with_batch_size(PARQUET_READ_BATCH_ROWS)
                                .build()
                                .map_err(|e| {
                                    DbError::Storage(format!(
                                        "build parquet reader '{}': {e}",
                                        job.path.display()
                                    ))
                                })?;

                            for batch_res in reader {
                                let batch = batch_res.map_err(|e| {
                                    DbError::Storage(format!(
                                        "read parquet batch '{}': {e}",
                                        job.path.display()
                                    ))
                                })?;
                                let n = batch.num_rows();
                                if n == 0 {
                                    continue;
                                }

                                extract_i64_column_values(
                                    batch.column(key_col_idx).as_ref(),
                                    key_col_name,
                                    &mut key_buf,
                                )?;

                                // Fast path check: does the entire batch map to ONE shard?
                                let first_s = compute_range_shard(key_buf[0], max_key, shards);
                                let mut all_same_shard = true;
                                let mut b_min = key_buf[0];
                                let mut b_max = key_buf[0];
                                for &k in &key_buf[1..] {
                                    if k < b_min {
                                        b_min = k;
                                    }
                                    if k > b_max {
                                        b_max = k;
                                    }
                                    if compute_range_shard(k, max_key, shards) != first_s {
                                        all_same_shard = false;
                                        break;
                                    }
                                }

                                if all_same_shard {
                                    if first_s < shard_lo || first_s >= shard_hi {
                                        continue;
                                    }
                                    let local_s = first_s - shard_lo;
                                    let mut guard = wave_shards[local_s]
                                        .lock()
                                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                    let base_row = guard.row_count;
                                    for ((&col_idx, col_plan), acc) in col_indices
                                        .iter()
                                        .zip(table_plan.columns.iter())
                                        .zip(guard.accs.iter_mut())
                                    {
                                        append_column_batch(
                                            col_plan,
                                            acc,
                                            batch.column(col_idx).as_ref(),
                                            base_row,
                                            &mut date_cache,
                                        )?;
                                    }
                                    guard.row_count += n;
                                    if b_min < guard.min_key {
                                        guard.min_key = b_min;
                                    }
                                    if b_max > guard.max_key {
                                        guard.max_key = b_max;
                                    }
                                    continue;
                                }

                                // General scatter path across shards in this wave.
                                for b in &mut local_buckets {
                                    b.clear();
                                }
                                local_minmax.fill((i64::MAX, i64::MIN));
                                for (row_idx, &k) in key_buf.iter().enumerate() {
                                    let s = compute_range_shard(k, max_key, shards);
                                    if s >= shard_lo && s < shard_hi {
                                        let ls = s - shard_lo;
                                        local_buckets[ls].push(row_idx);
                                        let mm = &mut local_minmax[ls];
                                        if k < mm.0 {
                                            mm.0 = k;
                                        }
                                        if k > mm.1 {
                                            mm.1 = k;
                                        }
                                    }
                                }

                                for ls in 0..wave_len {
                                    if local_buckets[ls].is_empty() {
                                        continue;
                                    }
                                    let indices = &local_buckets[ls];
                                    let (mm_lo, mm_hi) = local_minmax[ls];
                                    let mut guard = wave_shards[ls]
                                        .lock()
                                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                    let base_row = guard.row_count;
                                    for ((&col_idx, col_plan), acc) in col_indices
                                        .iter()
                                        .zip(table_plan.columns.iter())
                                        .zip(guard.accs.iter_mut())
                                    {
                                        append_column_batch_indexed(
                                            col_plan,
                                            acc,
                                            batch.column(col_idx).as_ref(),
                                            base_row,
                                            indices,
                                            &mut date_cache,
                                        )?;
                                    }
                                    guard.row_count += indices.len();
                                    if mm_lo < guard.min_key {
                                        guard.min_key = mm_lo;
                                    }
                                    if mm_hi > guard.max_key {
                                        guard.max_key = mm_hi;
                                    }
                                }
                            }
                            Ok(())
                        })();

                        if let Err(e) = res {
                            failed.store(true, Ordering::Release);
                            if let Ok(mut g) = first_error.lock()
                                && g.is_none()
                            {
                                *g = Some(e);
                            }
                            break;
                        }
                    }
                });
            }
        });

        if let Some(err) = first_error
            .into_inner()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        {
            return Err(err);
        }
        let wave_read_secs = t_wave_read.elapsed().as_secs_f64();

        // Unwrap populated wave shards so each worker can consume and immediately drop its shard.
        let shard_slots: Vec<Mutex<Option<ShardAcc>>> = wave_shards
            .into_iter()
            .map(|m| {
                m.into_inner()
                    .map(|acc| Mutex::new(Some(acc)))
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))
            })
            .collect::<Result<Vec<_>>>()?;

        // Phase B: Parallel `.ctseg` ingest for all shards in this wave.
        let t_wave_ing = Instant::now();
        let next_shard = AtomicUsize::new(0);
        let ing_failed = AtomicBool::new(false);
        let ing_error: Mutex<Option<DbError>> = Mutex::new(None);
        let wave_infos: Mutex<Vec<ShardIngestInfo>> = Mutex::new(Vec::with_capacity(wave_len));
        let ing_workers = workers.min(wave_len).max(1);

        std::thread::scope(|scope| {
            for _ in 0..ing_workers {
                scope.spawn(|| loop {
                    if ing_failed.load(Ordering::Acquire) {
                        break;
                    }
                    let ls = next_shard.fetch_add(1, Ordering::Relaxed);
                    if ls >= wave_len {
                        break;
                    }
                    let shard_id = shard_lo + ls;
                    let taken = match shard_slots[ls].lock() {
                        Ok(mut g) => g.take(),
                        Err(e) => {
                            ing_failed.store(true, Ordering::Release);
                            if let Ok(mut eg) = ing_error.lock()
                                && eg.is_none()
                            {
                                *eg = Some(DbError::LockPoisoned(e.to_string()));
                            }
                            break;
                        }
                    };
                    let Some(acc) = taken else {
                        continue;
                    };
                    if acc.row_count == 0 {
                        continue;
                    }
                    let row_count = acc.row_count;
                    let min_key = acc.min_key;
                    let max_key_shard = acc.max_key;
                    let cols: Vec<(String, BulkColumnInput)> = table_plan
                        .columns
                        .iter()
                        .zip(acc.accs)
                        .map(|(c, a)| (c.name.to_string(), a.into_bulk_input()))
                        .collect();
                    match db.custom_tables().ingest_columnar_segment_no_wal(
                        table_plan.name,
                        row_count,
                        cols,
                    ) {
                        Ok(seg_id) => {
                            per_table_rows.fetch_add(row_count as u64, Ordering::Relaxed);
                            loaded_rows.fetch_add(row_count as u64, Ordering::Relaxed);
                            if let Ok(mut wg) = wave_infos.lock() {
                                wg.push(ShardIngestInfo {
                                    shard_id,
                                    seg_id,
                                    row_count,
                                    min_key,
                                    max_key: max_key_shard,
                                });
                            }
                        }
                        Err(e) => {
                            ing_failed.store(true, Ordering::Release);
                            if let Ok(mut eg) = ing_error.lock()
                                && eg.is_none()
                            {
                                *eg = Some(DbError::Storage(format!(
                                    "co-partition ingest failed for '{}' shard {}: {e}",
                                    table_plan.name, shard_id
                                )));
                            }
                            break;
                        }
                    }
                });
            }
        });

        if let Some(err) = ing_error
            .into_inner()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        {
            return Err(err);
        }

        let wave_ing_secs = t_wave_ing.elapsed().as_secs_f64();
        let mut wave_done = wave_infos
            .into_inner()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let wave_rows: usize = wave_done.iter().map(|s| s.row_count).sum();
        let tot = loaded_rows.load(Ordering::Acquire);
        let elapsed = t_load.elapsed().as_secs_f64().max(1e-6);
        let rate_m = (tot as f64 / elapsed) / 1_000_000.0;
        if let Ok(_g) = print_lock.lock() {
            println!(
                "  [copart {:<8} wave {:>2}/{:<2}] shards {:>2}..{:<2} ({:>2} segs) | +{:>10} rows ({} total) | read={:.2}s ingest={:.2}s | {:.2}M rows/s",
                table_plan.name,
                wave + 1,
                num_waves,
                shard_lo,
                shard_hi,
                wave_done.len(),
                format_u64_commas(wave_rows as u64),
                format_u64_commas(tot),
                wave_read_secs,
                wave_ing_secs,
                rate_m
            );
        }
        all_shard_infos.append(&mut wave_done);
    }

    all_shard_infos.sort_by_key(|s| s.shard_id);

    // Verify exact row preservation and strict pairwise disjointness across all shards.
    let ingested_sum: usize = all_shard_infos.iter().map(|s| s.row_count).sum();
    if ingested_sum != total_rows {
        return Err(DbError::Storage(format!(
            "co-partition row count mismatch for '{}': ingested {} != expected {}",
            table_plan.name, ingested_sum, total_rows
        )));
    }
    for pair in all_shard_infos.windows(2) {
        if pair[0].max_key >= pair[1].min_key {
            return Err(DbError::Storage(format!(
                "co-partition key overlap for '{}': shard {} [{}..={}] overlaps shard {} [{}..={}]",
                table_plan.name,
                pair[0].shard_id,
                pair[0].min_key,
                pair[0].max_key,
                pair[1].shard_id,
                pair[1].min_key,
                pair[1].max_key,
            )));
        }
    }

    Ok(all_shard_infos)
}

fn verify_copartitioned_pair(
    orders_shards: &[ShardIngestInfo],
    lineitem_shards: &[ShardIngestInfo],
    max_orderkey: i64,
    shards: usize,
) -> Result<()> {
    // Verify that every shard's orders and lineitem ranges respect identical shard boundaries
    // and that combined `[min, max]` intervals are strictly pairwise disjoint across all shards.
    let mut combined: Vec<(usize, i64, i64)> = Vec::with_capacity(shards);
    for s in 0..shards {
        let o = orders_shards.iter().find(|x| x.shard_id == s);
        let l = lineitem_shards.iter().find(|x| x.shard_id == s);
        let mut lo = i64::MAX;
        let mut hi = i64::MIN;
        for info in o.into_iter().chain(l) {
            if compute_range_shard(info.min_key, max_orderkey, shards) != s
                || compute_range_shard(info.max_key, max_orderkey, shards) != s
            {
                return Err(DbError::Storage(format!(
                    "co-partition boundary violation in shard {s}: [{}..={}]",
                    info.min_key, info.max_key
                )));
            }
            lo = lo.min(info.min_key);
            hi = hi.max(info.max_key);
        }
        if lo <= hi {
            combined.push((s, lo, hi));
        }
    }
    for pair in combined.windows(2) {
        if pair[0].2 >= pair[1].1 {
            return Err(DbError::Storage(format!(
                "cross-table co-partition overlap: shard {} [{}..={}] overlaps shard {} [{}..={}]",
                pair[0].0, pair[0].1, pair[0].2, pair[1].0, pair[1].1, pair[1].2
            )));
        }
    }
    Ok(())
}

// =============================================================================
// Storage Accounting & OS Cache Helpers
// =============================================================================

#[derive(Debug, Default, Clone)]
struct DiskBreakdown {
    disk_bytes: u64,
    ctseg_bytes: u64,
    ctseg_count: usize,
    pgm_bytes: u64,
    ctidx_bytes: u64,
    by_ext: BTreeMap<String, u64>,
}

fn scan_dir_recursive(dir: &Path, out: &mut DiskBreakdown) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let p = ent.path();
        let meta = ent.metadata()?;
        if meta.is_dir() {
            scan_dir_recursive(&p, out)?;
        } else if meta.is_file() {
            let sz = meta.len();
            out.disk_bytes = out.disk_bytes.saturating_add(sz);
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| format!(".{}", e.to_ascii_lowercase()))
                .unwrap_or_else(|| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("other")
                        .to_string()
                });
            match ext.as_str() {
                ".ctseg" => {
                    out.ctseg_bytes = out.ctseg_bytes.saturating_add(sz);
                    out.ctseg_count += 1;
                }
                ".pgm" => {
                    out.pgm_bytes = out.pgm_bytes.saturating_add(sz);
                }
                ".ctidx" => {
                    out.ctidx_bytes = out.ctidx_bytes.saturating_add(sz);
                }
                _ => {}
            }
            *out.by_ext.entry(ext).or_insert(0) += sz;
        }
    }
    Ok(())
}

fn measure_disk_breakdown(data_dir: &Path) -> Result<DiskBreakdown> {
    let mut bd = DiskBreakdown::default();
    scan_dir_recursive(data_dir, &mut bd)?;
    Ok(bd)
}

fn drop_linux_os_page_cache() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let status = std::process::Command::new("sync")
            .status()
            .map_err(|e| DbError::Storage(format!("sync failed before drop_caches: {e}")))?;
        if !status.success() {
            return Err(DbError::Storage(format!(
                "sync exited with status {status}"
            )));
        }
        fs::write("/proc/sys/vm/drop_caches", b"3\n").map_err(|e| {
            DbError::Storage(format!(
                "failed to write /proc/sys/vm/drop_caches (requires root on Linux): {e}"
            ))
        })?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DbError::InvalidArgument(
            "--drop-os-caches is only supported on Linux (requires root access to /proc/sys/vm/drop_caches)"
                .into(),
        ))
    }
}

// =============================================================================
// Load Phase
// =============================================================================

#[derive(Debug, Clone)]
struct LoadSummary {
    load_secs: f64,
    optimize_secs: Option<f64>,
    total_rows: u64,
    files_loaded: usize,
    segments_ingested: usize,
    table_rows: BTreeMap<String, u64>,
    table_segments: BTreeMap<String, usize>,
    co_partition_shards: usize,
    co_partition_max_orderkey: Option<i64>,
    co_partition_max_partkey: Option<i64>,
    orders_shard_ranges: Vec<ShardIngestInfo>,
    lineitem_shard_ranges: Vec<ShardIngestInfo>,
    partsupp_shard_ranges: Vec<ShardIngestInfo>,
}

fn run_load_phase(cli: &CliConfig) -> Result<LoadSummary> {
    let parquet_root = cli
        .parquet_dir
        .as_deref()
        .ok_or_else(|| DbError::InvalidArgument("--parquet-dir is required for loading".into()))?;
    let plans = build_tpch_table_plans();

    // Quick metadata inspection for lineitem row count to resolve auto co-partitioning.
    let lineitem_meta_probe = inspect_table_files(parquet_root, "lineitem", Some("l_orderkey"))?;
    let lineitem_rows: u64 = lineitem_meta_probe.iter().map(|f| f.total_rows as u64).sum();
    let effective_shards = resolve_co_partition_shards(cli.co_partition_shards, lineitem_rows);

    // Guard against deleting filesystem root.
    if cli.data_dir.parent().is_none() || cli.data_dir.as_os_str().is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "refusing to wipe unsafe --data-dir '{}'",
            cli.data_dir.display()
        )));
    }
    if cli.data_dir.exists() {
        fs::remove_dir_all(&cli.data_dir)?;
    }
    fs::create_dir_all(&cli.data_dir)?;

    let mut cfg = DbConfig::new(&cli.data_dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.compression_profile = cli.compression;
    cfg.wal_sync_mode = SyncMode::Buffered;
    cfg.block_cache_bytes = 0;
    cfg.max_query_ms = None;
    cfg.max_query_memory_bytes = cli.max_query_memory_mb.saturating_mul(1024 * 1024);

    let db = TrajectDb::open(cfg)?;
    db.custom_tables().set_block_cache_bytes(0);

    for plan in &plans {
        db.custom_tables()
            .create_table(plan.to_custom_schema(), false)?;
    }

    let t_load = Instant::now();
    let loaded_rows = AtomicU64::new(0);
    let per_table_rows: Vec<AtomicU64> = (0..plans.len()).map(|_| AtomicU64::new(0)).collect();
    let print_lock: Mutex<()> = Mutex::new(());

    let total_files: usize;
    let mut co_partition_max_orderkey: Option<i64> = None;
    let mut co_partition_max_partkey: Option<i64> = None;
    let mut orders_shard_ranges: Vec<ShardIngestInfo> = Vec::new();
    let mut lineitem_shard_ranges: Vec<ShardIngestInfo> = Vec::new();
    let mut partsupp_shard_ranges: Vec<ShardIngestInfo> = Vec::new();

    if effective_shards >= 2 {
        // Inspect remaining 7 tables' Parquet metadata (with partition-key min/max stats).
        let mut table_files: Vec<Vec<TableFileMeta>> = Vec::with_capacity(plans.len());
        for plan in &plans {
            if plan.name == "lineitem" {
                table_files.push(lineitem_meta_probe.clone());
            } else {
                let key_col = match plan.name {
                    "orders" => Some("o_orderkey"),
                    "partsupp" => Some("ps_partkey"),
                    _ => None,
                };
                table_files.push(inspect_table_files(parquet_root, plan.name, key_col)?);
            }
        }
        total_files = table_files.iter().map(Vec::len).sum();
        let planned_rows: u64 = table_files
            .iter()
            .flat_map(|v| v.iter())
            .map(|f| f.total_rows as u64)
            .sum();
        let partsupp_shards = effective_shards.min(16);

        let orders_idx = plans
            .iter()
            .position(|p| p.name == "orders")
            .ok_or_else(|| DbError::Storage("missing 'orders' plan".into()))?;
        let lineitem_idx = plans
            .iter()
            .position(|p| p.name == "lineitem")
            .ok_or_else(|| DbError::Storage("missing 'lineitem' plan".into()))?;
        let partsupp_idx = plans
            .iter()
            .position(|p| p.name == "partsupp")
            .ok_or_else(|| DbError::Storage("missing 'partsupp' plan".into()))?;

        let max_orderkey =
            compute_table_max_key(&table_files[orders_idx], "orders", "o_orderkey")?;
        let max_partkey =
            compute_table_max_key(&table_files[partsupp_idx], "partsupp", "ps_partkey")?;
        co_partition_max_orderkey = Some(max_orderkey);
        co_partition_max_partkey = Some(max_partkey);

        let effective_workers = cli.workers.max(1);
        println!("=== TrajectDB TPC-H 8-Table 2-Level Co-Partitioned Parquet Loader ===");
        println!(
            "  tables={} | parquet_files={} | planned_rows={} | workers={} | compression={}",
            plans.len(),
            total_files,
            format_u64_commas(planned_rows),
            effective_workers,
            compression_name(cli.compression)
        );
        println!(
            "  co_partition_shards={} (orders/lineitem max_orderkey={} | partsupp={} shards max_partkey={} | 5 dims = 1 sorted seg each)",
            effective_shards,
            format_u64_commas(max_orderkey as u64),
            partsupp_shards,
            format_u64_commas(max_partkey as u64),
        );

        // Stage 1: Load all 5 dimension tables in parallel as 1 single sorted segment each (`ORDER BY pk`).
        let dim_indices: Vec<usize> = plans
            .iter()
            .enumerate()
            .filter_map(|(idx, p)| {
                matches!(p.name, "region" | "nation" | "supplier" | "customer" | "part")
                    .then_some(idx)
            })
            .collect();
        let next_dim = AtomicUsize::new(0);
        let dim_failed = AtomicBool::new(false);
        let dim_error: Mutex<Option<DbError>> = Mutex::new(None);
        let dim_workers = effective_workers.min(dim_indices.len()).max(1);

        std::thread::scope(|scope| {
            for _ in 0..dim_workers {
                scope.spawn(|| loop {
                    if dim_failed.load(Ordering::Acquire) {
                        break;
                    }
                    let pos = next_dim.fetch_add(1, Ordering::Relaxed);
                    if pos >= dim_indices.len() {
                        break;
                    }
                    let tidx = dim_indices[pos];
                    let plan = &plans[tidx];
                    match load_single_segment_table(&db, plan, &table_files[tidx]) {
                        Ok((seg_opt, row_count, read_secs, ing_secs)) => {
                            per_table_rows[tidx].fetch_add(row_count as u64, Ordering::Relaxed);
                            let tot = loaded_rows.fetch_add(row_count as u64, Ordering::Relaxed)
                                + row_count as u64;
                            let elapsed = t_load.elapsed().as_secs_f64().max(1e-6);
                            let rate_m = (tot as f64 / elapsed) / 1_000_000.0;
                            if let Ok(_g) = print_lock.lock() {
                                println!(
                                    "  [dim    {:<8}] seg_id={:<4} +{:>10} rows ({} total) | read={:.2}s ingest={:.2}s | {:.2}M rows/s",
                                    plan.name,
                                    seg_opt.unwrap_or(0),
                                    format_u64_commas(row_count as u64),
                                    format_u64_commas(tot),
                                    read_secs,
                                    ing_secs,
                                    rate_m
                                );
                            }
                        }
                        Err(e) => {
                            dim_failed.store(true, Ordering::Release);
                            if let Ok(mut g) = dim_error.lock()
                                && g.is_none()
                            {
                                *g = Some(e);
                            }
                            break;
                        }
                    }
                });
            }
        });
        if let Some(err) = dim_error
            .into_inner()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        {
            return Err(err);
        }

        // Stage 2: Partition `partsupp` into `min(P, 16)` disjoint `ps_partkey` shards sorted by `(ps_partkey, ps_suppkey)`.
        partsupp_shard_ranges = load_range_partitioned_table(
            &db,
            &plans[partsupp_idx],
            &table_files[partsupp_idx],
            "ps_partkey",
            max_partkey,
            partsupp_shards,
            effective_workers,
            t_load,
            &loaded_rows,
            &per_table_rows[partsupp_idx],
            &print_lock,
        )?;

        // Stage 3: Partition `orders` into `P` disjoint `o_orderkey` shards sorted by `(o_orderdate, o_orderkey)`.
        orders_shard_ranges = load_range_partitioned_table(
            &db,
            &plans[orders_idx],
            &table_files[orders_idx],
            "o_orderkey",
            max_orderkey,
            effective_shards,
            effective_workers,
            t_load,
            &loaded_rows,
            &per_table_rows[orders_idx],
            &print_lock,
        )?;

        // Stage 4: Partition `lineitem` using the EXACT SAME `(max_orderkey, P)` boundaries sorted by `(l_shipdate, l_orderkey)`.
        lineitem_shard_ranges = load_range_partitioned_table(
            &db,
            &plans[lineitem_idx],
            &table_files[lineitem_idx],
            "l_orderkey",
            max_orderkey,
            effective_shards,
            effective_workers,
            t_load,
            &loaded_rows,
            &per_table_rows[lineitem_idx],
            &print_lock,
        )?;

        verify_copartitioned_pair(
            &orders_shard_ranges,
            &lineitem_shard_ranges,
            max_orderkey,
            effective_shards,
        )?;

        println!(
            "  Co-Partition Verification: OK ({} orders + {} lineitem shards pairwise disjoint on [1..={}], {} partsupp shards disjoint on [1..={}])",
            orders_shard_ranges.len(),
            lineitem_shard_ranges.len(),
            format_u64_commas(max_orderkey as u64),
            partsupp_shard_ranges.len(),
            format_u64_commas(max_partkey as u64),
        );
    } else {
        let (tasks, files_count) = build_all_load_tasks(parquet_root, &plans)?;
        total_files = files_count;
        let planned_rows: usize = tasks.iter().map(|t| t.expected_rows).sum();
        let effective_workers = cli.workers.clamp(1, tasks.len());

        println!("=== TrajectDB TPC-H 8-Table Native Parquet Bulk Loader ===");
        println!(
            "  tables={} | parquet_files={} | load_tasks={} | planned_rows={} | workers={} | compression={} | co_partition_shards={}",
            plans.len(),
            total_files,
            tasks.len(),
            format_u64_commas(planned_rows as u64),
            effective_workers,
            compression_name(cli.compression),
            effective_shards
        );

        let next_task = AtomicUsize::new(0);
        let completed_tasks = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let first_error: Mutex<Option<DbError>> = Mutex::new(None);
        let total_tasks = tasks.len();

        std::thread::scope(|scope| {
            for _ in 0..effective_workers {
                scope.spawn(|| loop {
                    if failed.load(Ordering::Acquire) {
                        break;
                    }
                    let idx = next_task.fetch_add(1, Ordering::Relaxed);
                    if idx >= total_tasks {
                        break;
                    }
                    let task = &tasks[idx];
                    let table_plan = &plans[task.table_idx];
                    let t_read = Instant::now();
                    let read_res = read_task_to_columns(task, table_plan);
                    let read_secs = t_read.elapsed().as_secs_f64();

                    match read_res {
                        Ok((row_count, cols)) => {
                            let t_ing = Instant::now();
                            let ing_res = db.custom_tables().ingest_columnar_segment_no_wal(
                                table_plan.name,
                                row_count,
                                cols,
                            );
                            let ing_secs = t_ing.elapsed().as_secs_f64();

                            match ing_res {
                                Ok(seg_id) => {
                                    let done = completed_tasks.fetch_add(1, Ordering::Relaxed) + 1;
                                    per_table_rows[task.table_idx]
                                        .fetch_add(row_count as u64, Ordering::Relaxed);
                                    let tot = loaded_rows
                                        .fetch_add(row_count as u64, Ordering::Relaxed)
                                        + row_count as u64;
                                    let elapsed = t_load.elapsed().as_secs_f64().max(1e-6);
                                    let rate_m = (tot as f64 / elapsed) / 1_000_000.0;
                                    if let Ok(_g) = print_lock.lock() {
                                        println!(
                                            "  [load {:>3}/{:<3}] {:<9} seg_id={:<4} +{:>10} rows ({} total) | read={:.2}s ingest={:.2}s | {:.2}M rows/s",
                                            done,
                                            total_tasks,
                                            table_plan.name,
                                            seg_id,
                                            format_u64_commas(row_count as u64),
                                            format_u64_commas(tot),
                                            read_secs,
                                            ing_secs,
                                            rate_m
                                        );
                                    }
                                }
                                Err(e) => {
                                    failed.store(true, Ordering::Release);
                                    if let Ok(mut guard) = first_error.lock()
                                        && guard.is_none()
                                    {
                                        *guard = Some(DbError::Storage(format!(
                                            "ingest failed for table '{}' file '{}' (task {}): {e}",
                                            table_plan.name,
                                            task.path.display(),
                                            task.task_idx
                                        )));
                                    }
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            failed.store(true, Ordering::Release);
                            if let Ok(mut guard) = first_error.lock()
                                && guard.is_none()
                            {
                                *guard = Some(e);
                            }
                            break;
                        }
                    }
                });
            }
        });

        if let Some(err) = first_error
            .into_inner()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        {
            return Err(err);
        }
    }

    let optimize_secs = if cli.optimize_after_load {
        println!("  Running OPTIMIZE TABLE ... FINAL on all 8 TPC-H tables ...");
        let t_opt = Instant::now();
        for plan in &plans {
            db.query(&format!("OPTIMIZE TABLE {} FINAL", plan.name))?;
        }
        let secs = t_opt.elapsed().as_secs_f64();
        println!("  OPTIMIZE TABLE FINAL completed in {secs:.2}s");
        Some(secs)
    } else {
        None
    };

    let mut table_rows = BTreeMap::new();
    let mut table_segments = BTreeMap::new();
    let mut segments_ingested = 0usize;

    for (idx, plan) in plans.iter().enumerate() {
        db.custom_tables().flush_table(plan.name)?;
        let st = db.custom_tables().table_disk_stats(plan.name)?;
        let rows = per_table_rows[idx].load(Ordering::Acquire);
        table_rows.insert(plan.name.to_string(), rows);
        table_segments.insert(plan.name.to_string(), st.segment_count);
        segments_ingested += st.segment_count;
    }

    let total_rows = loaded_rows.load(Ordering::Acquire);
    let load_secs = t_load.elapsed().as_secs_f64();

    // Close DB cleanly before measuring final on-disk size or starting cold query phase.
    drop(db);

    let bd = measure_disk_breakdown(&cli.data_dir)?;
    let rate_m = (total_rows as f64 / load_secs.max(1e-6)) / 1_000_000.0;
    println!(
        "\n=== TPC-H Load Complete ===\n  rows={} | segments={} | co_partition_shards={} | load_time={:.2}s ({:.2}M rows/s)\n  disk={} | ctseg={} ({} files) | pgm={}",
        format_u64_commas(total_rows),
        segments_ingested,
        effective_shards,
        load_secs,
        rate_m,
        format_bytes_human(bd.disk_bytes),
        format_bytes_human(bd.ctseg_bytes),
        bd.ctseg_count,
        format_bytes_human(bd.pgm_bytes),
    );
    for &tbl in &TPCH_TABLE_NAMES {
        println!(
            "    {:<10} : {:>12} rows | {:>3} segment(s)",
            tbl,
            format_u64_commas(*table_rows.get(tbl).unwrap_or(&0)),
            *table_segments.get(tbl).unwrap_or(&0)
        );
    }

    Ok(LoadSummary {
        load_secs,
        optimize_secs,
        total_rows,
        files_loaded: total_files,
        segments_ingested,
        table_rows,
        table_segments,
        co_partition_shards: effective_shards,
        co_partition_max_orderkey,
        co_partition_max_partkey,
        orders_shard_ranges,
        lineitem_shard_ranges,
        partsupp_shard_ranges,
    })
}

// =============================================================================
// Multi-Statement Execution (Q15 CREATE VIEW / SELECT / DROP VIEW)
// =============================================================================

/// Split a SQL script on `;` while respecting single-quoted string literals and `--` line comments.
fn split_sql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut stmts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single_quote = false;
    let mut in_line_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_single_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single_quote = true,
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                in_line_comment = true;
                i += 2;
                continue;
            }
            b';' => {
                let piece = sql[start..i].trim();
                if !piece.is_empty() {
                    stmts.push(piece);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = sql[start..].trim();
    if !tail.is_empty() {
        stmts.push(tail);
    }
    stmts
}

/// First keyword of a statement as written (`SELECT`, `CREATE`, ...); empty for a blank statement.
fn stmt_head(stmt: &str) -> &str {
    stmt.split_whitespace().next().unwrap_or("")
}

fn is_select_like_stmt(stmt: &str) -> bool {
    let head = stmt_head(stmt);
    head.eq_ignore_ascii_case("SELECT") || head.eq_ignore_ascii_case("WITH")
}

/// Lowercased first keyword of a statement (`select`, `create`, `drop`, ...).
fn stmt_kind(stmt: &str) -> String {
    stmt_head(stmt).to_ascii_lowercase()
}

/// Timing of one statement of a (possibly multi-statement) script.
///
/// Reporting only: these values sit next to the headline `runs_ms` timer and never replace it.
/// While a try is timed, `head` borrows the statement's first keyword from the script, so
/// recording a statement allocates nothing; [`StmtTiming::into_owned`] copies it once the try's
/// elapsed time has been captured.
#[derive(Debug, Clone, PartialEq)]
struct StmtTiming<'a> {
    /// First keyword of the statement as written (`SELECT`, `CREATE`, `DROP`, ...).
    head: Cow<'a, str>,
    /// Wall-clock time measured around the whole call, so it includes audit logging and any
    /// DDL bookkeeping done outside the executor.
    wall_ms: f64,
    /// `QueryResult::elapsed_ms` reported by the engine for this statement. It excludes audit
    /// time, so `wall_ms - engine_ms` shows how much of a statement is spent outside the executor.
    engine_ms: f64,
}

impl StmtTiming<'_> {
    /// A copy that no longer borrows the script, so it can be kept in a [`TryRecord`].
    fn into_owned(self) -> StmtTiming<'static> {
        StmtTiming {
            head: Cow::Owned(self.head.into_owned()),
            wall_ms: self.wall_ms,
            engine_ms: self.engine_ms,
        }
    }
}

/// Execute a single-statement or multi-statement TPC-H query (e.g. Q15 `CREATE VIEW; SELECT; DROP VIEW;`),
/// returning the `QueryResult` of the `SELECT` statement and cleaning up `revenue0` on error.
///
/// One [`StmtTiming`] per successful statement is appended to `stmt_times`, in script order and
/// for single-statement queries too, so DDL cost (for example a view created and dropped around
/// the `SELECT`) can be told apart from `SELECT` time.
fn execute_tpch_sql<'a>(
    db: &TrajectDb,
    q_nr: usize,
    sql: &'a str,
    stmt_times: &mut Vec<StmtTiming<'a>>,
) -> Result<QueryResult> {
    run_sql_script(q_nr, sql, stmt_times, |stmt| db.query(stmt))
}

/// Statement loop behind [`execute_tpch_sql`]. `exec` runs one statement; it is a closure so the
/// per-statement timing can be unit-tested without a database. Give `stmt_times` spare capacity
/// before a timed try so that recording a statement does not allocate inside the timed region.
fn run_sql_script<'a, F>(
    q_nr: usize,
    sql: &'a str,
    stmt_times: &mut Vec<StmtTiming<'a>>,
    mut exec: F,
) -> Result<QueryResult>
where
    F: FnMut(&str) -> Result<QueryResult>,
{
    let stmts = split_sql_statements(sql);
    if stmts.len() == 1 {
        let t0 = Instant::now();
        let res = exec(stmts[0])?;
        stmt_times.push(StmtTiming {
            head: Cow::Borrowed(stmt_head(stmts[0])),
            wall_ms: t0.elapsed().as_secs_f64() * 1_000.0,
            engine_ms: res.elapsed_ms,
        });
        return Ok(res);
    }

    let mut select_res: Option<QueryResult> = None;
    let mut last_res: Option<QueryResult> = None;
    for stmt in stmts {
        let t0 = Instant::now();
        match exec(stmt) {
            Ok(res) => {
                stmt_times.push(StmtTiming {
                    head: Cow::Borrowed(stmt_head(stmt)),
                    wall_ms: t0.elapsed().as_secs_f64() * 1_000.0,
                    engine_ms: res.elapsed_ms,
                });
                if is_select_like_stmt(stmt) {
                    select_res = Some(res);
                } else {
                    last_res = Some(res);
                }
            }
            Err(e) => {
                if q_nr == 15 {
                    let _ = exec("DROP VIEW IF EXISTS revenue0");
                }
                return Err(e);
            }
        }
    }
    select_res
        .or(last_res)
        .ok_or_else(|| DbError::QueryExec(format!("Q{q_nr:02} produced no statement result")))
}

// =============================================================================
// Per-Try Process & Cache Counters
// =============================================================================
//
// Every timed try records page-fault counts, resident set size and block cache counters
// before and after the try. All reads happen outside the timed region: before `t0` and after
// the elapsed time has been captured. Comparing these per try separates effects of the run
// index (for example a cache that only fills on a later run) from effects of process age
// (allocator state, page faults on first touch).

/// Page-fault counts, resident set size and read I/O of this process. Every field is `None`
/// when the platform does not expose them (anything other than Linux) or when a read fails.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcCounters {
    minflt: Option<u64>,
    majflt: Option<u64>,
    vm_rss_kb: Option<u64>,
    /// `read_bytes` of `/proc/self/io`: bytes this process caused to be fetched from storage
    /// (page-cache hits do not count). `None` when the kernel has no per-task I/O accounting.
    read_bytes: Option<u64>,
    /// `rchar` of `/proc/self/io`: bytes passed to read-like system calls, page-cache hits
    /// included. Each snapshot reads small `/proc` files, so a delta includes a few KiB of
    /// those reads.
    rchar: Option<u64>,
}

/// Parse `(read_bytes, rchar)` from the text of `/proc/<pid>/io` (`name: value` lines). A
/// field that is missing or not a number is `None`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_io(io: &str) -> (Option<u64>, Option<u64>) {
    let mut read_bytes = None;
    let mut rchar = None;
    for line in io.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().parse::<u64>().ok();
        match name.trim() {
            "read_bytes" => read_bytes = value,
            "rchar" => rchar = value,
            _ => {}
        }
    }
    (read_bytes, rchar)
}

/// `(read_bytes, rchar)` from the `/proc/<pid>/io` file at `path`; both `None` when the file
/// cannot be read.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_proc_io_from(path: &Path) -> (Option<u64>, Option<u64>) {
    fs::read_to_string(path)
        .ok()
        .map_or((None, None), |s| parse_proc_io(&s))
}

/// Parse the minor and major fault counts from the text of `/proc/<pid>/stat`.
///
/// The second field (`comm`) is the executable name in parentheses and may itself contain
/// spaces and `)`, so the other fields are split only after the last `)`. Numbered from 1
/// over the whole line, `minflt` is field 10 and `majflt` is field 12; the first token after
/// the last `)` is field 3, so they are tokens 7 and 9 after it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_stat_faults(stat: &str) -> Option<(u64, u64)> {
    let close = stat.rfind(')')?;
    let mut fields = stat[close + 1..].split_ascii_whitespace();
    let minflt = fields.nth(7)?.parse::<u64>().ok()?;
    let majflt = fields.nth(1)?.parse::<u64>().ok()?;
    Some((minflt, majflt))
}

/// Parse `VmRSS` in kB from the text of `/proc/<pid>/status`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_status_vm_rss_kb(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let rest = line.strip_prefix("VmRSS:")?;
        let mut parts = rest.split_ascii_whitespace();
        let value = parts.next()?.parse::<u64>().ok()?;
        match parts.next() {
            None | Some("kB") => Some(value),
            Some(_) => None,
        }
    })
}

/// `(minflt, majflt)` from the `/proc/<pid>/stat` file at `path`; `None` when the file cannot
/// be read or does not parse.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_proc_stat_faults_from(path: &Path) -> Option<(u64, u64)> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| parse_proc_stat_faults(&s))
}

/// `VmRSS` in kB from the `/proc/<pid>/status` file at `path`; `None` when the file cannot be
/// read or has no valid `VmRSS` line.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn read_proc_status_vm_rss_kb_from(path: &Path) -> Option<u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| parse_proc_status_vm_rss_kb(&s))
}

#[cfg(target_os = "linux")]
fn read_proc_counters() -> ProcCounters {
    let faults = read_proc_stat_faults_from(Path::new("/proc/self/stat"));
    let vm_rss_kb = read_proc_status_vm_rss_kb_from(Path::new("/proc/self/status"));
    let (read_bytes, rchar) = read_proc_io_from(Path::new("/proc/self/io"));
    ProcCounters {
        minflt: faults.map(|f| f.0),
        majflt: faults.map(|f| f.1),
        vm_rss_kb,
        read_bytes,
        rchar,
    }
}

#[cfg(not(target_os = "linux"))]
fn read_proc_counters() -> ProcCounters {
    ProcCounters::default()
}

/// Counters taken immediately before or immediately after one timed try.
#[derive(Debug, Clone, Copy, Default)]
struct TrySnapshot {
    proc_counters: ProcCounters,
    /// `CustomTableStore::block_cache_stats()`: `(hits, misses, used_bytes, entries)`.
    block_cache: (u64, u64, usize, usize),
    /// Optional per-tier split of the block cache counters. Reported only when present, so
    /// the 4-tuple above stays the primary record.
    block_cache_detail: Option<BlockCacheStatsDetailed>,
}

fn take_try_snapshot(db: &TrajectDb) -> TrySnapshot {
    TrySnapshot {
        proc_counters: read_proc_counters(),
        block_cache: db.custom_tables().block_cache_stats(),
        block_cache_detail: Some(db.custom_tables().block_cache_stats_detailed()),
    }
}

/// One successful timed try of a query.
#[derive(Debug, Clone)]
struct TryRecord {
    attempt: usize,
    run_ms: f64,
    before: TrySnapshot,
    after: TrySnapshot,
    /// One timing per statement, in script order, single-statement queries included. The
    /// `per_try` JSON lists them only for multi-statement scripts; the per-query `stmt_ms` JSON
    /// lists every one.
    statements: Vec<StmtTiming<'static>>,
}

/// Result of the timed tries of one query.
struct TimedTries {
    runs_ms: Vec<f64>,
    per_try: Vec<TryRecord>,
    error: Option<String>,
}

/// Run up to `tries` timed attempts, stopping at the first error.
///
/// `snapshot` is called strictly outside the timed region: once before `t0` and once after
/// the elapsed time has been captured. `exec` runs the query and may append per-statement
/// times to the vector it is given; that vector is allocated before `t0` and copied into the
/// try's record after the elapsed time is captured. `on_ok` receives each successful result
/// after the second snapshot, so result handling is never timed. `runs_ms` and `per_try` always
/// have the same length: one entry per successful try.
fn run_timed_tries<'s, T>(
    tries: usize,
    mut snapshot: impl FnMut() -> TrySnapshot,
    mut exec: impl FnMut(&mut Vec<StmtTiming<'s>>) -> Result<T>,
    mut on_ok: impl FnMut(usize, T),
) -> TimedTries {
    let mut out = TimedTries {
        runs_ms: Vec::with_capacity(tries),
        per_try: Vec::with_capacity(tries),
        error: None,
    };
    for attempt in 0..tries {
        let mut stmt_times: Vec<StmtTiming<'s>> = Vec::with_capacity(4);
        let before = snapshot();
        let t0 = Instant::now();
        let res = exec(&mut stmt_times);
        let ms = t0.elapsed().as_secs_f64() * 1_000.0;
        let after = snapshot();
        match res {
            Ok(value) => {
                out.runs_ms.push(ms);
                out.per_try.push(TryRecord {
                    attempt,
                    run_ms: ms,
                    before,
                    after,
                    statements: stmt_times
                        .into_iter()
                        .map(StmtTiming::into_owned)
                        .collect(),
                });
                on_ok(attempt, value);
            }
            Err(e) => {
                out.error = Some(e.to_string());
                break;
            }
        }
    }
    out
}

fn json_u64(v: u64) -> JsonValue {
    JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

fn json_opt_u64(v: Option<u64>) -> JsonValue {
    v.map_or(JsonValue::Null, json_u64)
}

/// `after - before` for a counter that only grows. `None` when either side is missing. A
/// counter that moved backwards reports 0, so a delta is never negative.
fn counter_delta(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    Some(after?.saturating_sub(before?))
}

/// Insert `read_bytes_delta` and `rchar_delta` (from `/proc/self/io`) into `m`. Each is `null`
/// when either side is missing, as off Linux.
fn insert_proc_io_deltas(
    m: &mut BTreeMap<String, JsonValue>,
    before: &ProcCounters,
    after: &ProcCounters,
) {
    m.insert(
        "read_bytes_delta".into(),
        json_opt_u64(counter_delta(before.read_bytes, after.read_bytes)),
    );
    m.insert(
        "rchar_delta".into(),
        json_opt_u64(counter_delta(before.rchar, after.rchar)),
    );
}

// =============================================================================
// Process Phase Counters
// =============================================================================
//
// The stretches of a benchmark process before its first query: start-up (from the first
// statement of `main`; it includes the load phase when this process ran one), the
// data-directory size walk, configuration, `TrajectDb::open`, and the work between open and
// the first query. Each phase records its wall time and counter growth, so the time a fresh
// process spends outside `open_ms` and the timed tries can be assigned to code paging (major
// faults), first-touch memory (minor faults) or data reads (`read_bytes`). The counters around
// open are read outside the open timer, so `open_ms` is unchanged.

/// Process counters read at one point, with the time they were read.
#[derive(Debug, Clone, Copy)]
struct PhaseMark {
    at: Instant,
    counters: ProcCounters,
}

impl PhaseMark {
    fn now() -> Self {
        let counters = read_proc_counters();
        Self {
            at: Instant::now(),
            counters,
        }
    }
}

/// Wall time and counters at both ends of one phase.
#[derive(Debug, Clone, Copy)]
struct PhaseRecord {
    name: &'static str,
    ms: f64,
    before: ProcCounters,
    after: ProcCounters,
}

impl PhaseRecord {
    fn between(name: &'static str, start: &PhaseMark, end: &PhaseMark) -> Self {
        Self {
            name,
            ms: end.at.saturating_duration_since(start.at).as_secs_f64() * 1_000.0,
            before: start.counters,
            after: end.counters,
        }
    }
}

/// Counters at the start of `main` and the phases before the first query, in time order.
#[derive(Debug, Clone, Default)]
struct ProcessPhases {
    at_main_start: ProcCounters,
    phases: Vec<PhaseRecord>,
}

/// Absolute counter values; each field is `null` when it could not be read.
fn proc_counters_json(c: &ProcCounters) -> JsonValue {
    let mut m: BTreeMap<String, JsonValue> = BTreeMap::new();
    m.insert("minflt".into(), json_opt_u64(c.minflt));
    m.insert("majflt".into(), json_opt_u64(c.majflt));
    m.insert("vm_rss_kb".into(), json_opt_u64(c.vm_rss_kb));
    m.insert("read_bytes".into(), json_opt_u64(c.read_bytes));
    m.insert("rchar".into(), json_opt_u64(c.rchar));
    JsonValue::Object(m)
}

/// JSON for one phase, with the same counter keys as a per-try record. Growing counters are
/// non-negative deltas, `null` when either side is missing; RSS is reported before and after.
fn phase_record_json(p: &PhaseRecord) -> JsonValue {
    let mut m: BTreeMap<String, JsonValue> = BTreeMap::new();
    m.insert("phase".into(), JsonValue::String(p.name.to_string()));
    m.insert("ms".into(), JsonValue::Float(round3(p.ms)));
    m.insert(
        "minflt_delta".into(),
        json_opt_u64(counter_delta(p.before.minflt, p.after.minflt)),
    );
    m.insert(
        "majflt_delta".into(),
        json_opt_u64(counter_delta(p.before.majflt, p.after.majflt)),
    );
    insert_proc_io_deltas(&mut m, &p.before, &p.after);
    m.insert("vm_rss_kb_before".into(), json_opt_u64(p.before.vm_rss_kb));
    m.insert("vm_rss_kb_after".into(), json_opt_u64(p.after.vm_rss_kb));
    JsonValue::Object(m)
}

/// The report's top-level `process_phases` value; `null` when no query phase ran (load only).
fn process_phases_json(p: Option<&ProcessPhases>) -> JsonValue {
    let Some(p) = p else {
        return JsonValue::Null;
    };
    let mut m: BTreeMap<String, JsonValue> = BTreeMap::new();
    m.insert("at_main_start".into(), proc_counters_json(&p.at_main_start));
    m.insert(
        "phases".into(),
        JsonValue::Array(p.phases.iter().map(phase_record_json).collect()),
    );
    JsonValue::Object(m)
}

/// JSON object with the per-tier block cache split for one try: a non-negative `_delta` for
/// every counter, and the after-try level for every byte and entry count.
fn block_cache_detail_json(b: &BlockCacheStatsDetailed, a: &BlockCacheStatsDetailed) -> JsonValue {
    let deltas: [(&str, u64, u64); 16] = [
        ("raw_hits_delta", b.raw_hits, a.raw_hits),
        ("raw_misses_delta", b.raw_misses, a.raw_misses),
        ("raw_misses_empty_delta", b.raw_misses_empty, a.raw_misses_empty),
        ("raw_rejected_delta", b.raw_rejected, a.raw_rejected),
        ("decoded_hits_delta", b.decoded_hits, a.decoded_hits),
        ("decoded_misses_delta", b.decoded_misses, a.decoded_misses),
        (
            "decoded_rejected_budget_delta",
            b.decoded_rejected_budget,
            a.decoded_rejected_budget,
        ),
        (
            "decoded_rejected_reserve_delta",
            b.decoded_rejected_reserve,
            a.decoded_rejected_reserve,
        ),
        ("parsed_hits_delta", b.parsed_hits, a.parsed_hits),
        ("parsed_misses_delta", b.parsed_misses, a.parsed_misses),
        ("parsed_rejected_delta", b.parsed_rejected, a.parsed_rejected),
        (
            "parsed_shard_drains_delta",
            b.parsed_shard_drains,
            a.parsed_shard_drains,
        ),
        (
            "partial_not_admitted_delta",
            b.partial_not_admitted,
            a.partial_not_admitted,
        ),
        (
            "sparse_not_admitted_delta",
            b.sparse_not_admitted,
            a.sparse_not_admitted,
        ),
        // Two sums for easier reading: all raw-tier misses, and all parsed-tier lookups.
        (
            "raw_misses_total_delta",
            b.raw_misses.saturating_add(b.raw_misses_empty),
            a.raw_misses.saturating_add(a.raw_misses_empty),
        ),
        (
            "parsed_lookups_delta",
            b.parsed_hits.saturating_add(b.parsed_misses),
            a.parsed_hits.saturating_add(a.parsed_misses),
        ),
    ];
    let levels: [(&str, usize); 7] = [
        ("capacity_bytes", a.capacity_bytes),
        ("raw_used_bytes_after", a.raw_used_bytes),
        ("raw_entries_after", a.raw_entries),
        ("decoded_used_bytes_after", a.decoded_used_bytes),
        ("decoded_entries_after", a.decoded_entries),
        ("parsed_used_bytes_after", a.parsed_used_bytes),
        ("parsed_entries_after", a.parsed_entries),
    ];
    let mut m: BTreeMap<String, JsonValue> = BTreeMap::new();
    for (key, before, after) in deltas {
        m.insert(key.to_string(), json_u64(after.saturating_sub(before)));
    }
    for (key, level) in levels {
        m.insert(key.to_string(), json_u64(level as u64));
    }
    JsonValue::Object(m)
}

/// JSON object for one try. Counters that only grow (faults, cache hits and misses) are
/// reported as non-negative deltas; levels that can go down (RSS, cached bytes, entries) are
/// reported as before/after values. Fault, read I/O and RSS fields are `null` off Linux.
fn try_record_json(r: &TryRecord) -> JsonValue {
    let mut m: BTreeMap<String, JsonValue> = BTreeMap::new();
    m.insert("attempt".into(), JsonValue::Int(r.attempt as i64));
    m.insert("run_ms".into(), JsonValue::Float(round3(r.run_ms)));
    let (pb, pa) = (&r.before.proc_counters, &r.after.proc_counters);
    m.insert(
        "minflt_delta".into(),
        json_opt_u64(counter_delta(pb.minflt, pa.minflt)),
    );
    m.insert(
        "majflt_delta".into(),
        json_opt_u64(counter_delta(pb.majflt, pa.majflt)),
    );
    insert_proc_io_deltas(&mut m, pb, pa);
    m.insert("vm_rss_kb_before".into(), json_opt_u64(pb.vm_rss_kb));
    m.insert("vm_rss_kb_after".into(), json_opt_u64(pa.vm_rss_kb));

    let (bh, bm, bu, be) = r.before.block_cache;
    let (ah, am, au, ae) = r.after.block_cache;
    let mut bc: BTreeMap<String, JsonValue> = BTreeMap::new();
    bc.insert("hits_delta".into(), json_u64(ah.saturating_sub(bh)));
    bc.insert("misses_delta".into(), json_u64(am.saturating_sub(bm)));
    bc.insert("used_bytes_before".into(), json_u64(bu as u64));
    bc.insert("used_bytes_after".into(), json_u64(au as u64));
    bc.insert("entries_before".into(), json_u64(be as u64));
    bc.insert("entries_after".into(), json_u64(ae as u64));
    m.insert("block_cache".into(), JsonValue::Object(bc));

    if let (Some(bd), Some(ad)) = (
        r.before.block_cache_detail.as_ref(),
        r.after.block_cache_detail.as_ref(),
    ) {
        m.insert("block_cache_detail".into(), block_cache_detail_json(bd, ad));
    }

    // Listed for multi-statement scripts only: a single statement's time is `run_ms` itself,
    // and the per-query `stmt_ms` array already carries every statement.
    if r.statements.len() > 1 {
        m.insert(
            "statements".into(),
            JsonValue::Array(
                r.statements
                    .iter()
                    .map(|t| {
                        let mut s: BTreeMap<String, JsonValue> = BTreeMap::new();
                        s.insert("head".into(), JsonValue::String(t.head.to_ascii_uppercase()));
                        s.insert("ms".into(), JsonValue::Float(round3(t.wall_ms)));
                        JsonValue::Object(s)
                    })
                    .collect(),
            ),
        );
    }
    JsonValue::Object(m)
}

/// Value of `GLIBC_TUNABLES` when set and non-empty. A run with changed allocator tunables
/// is a diagnostic pass only: it is never a reported result and is never applied to another
/// engine for comparison.
fn glibc_tunables_env() -> Option<String> {
    std::env::var("GLIBC_TUNABLES")
        .ok()
        .filter(|v| !v.trim().is_empty())
}

// =============================================================================
// Query Benchmark Phase & Reporting
// =============================================================================

/// Derive TPC-H scale factor from `--sf` or ingested `supplier` (10,000 * SF) / `lineitem` rows.
fn resolve_scale_factor(cli_sf: Option<f64>, table_rows: &BTreeMap<String, u64>) -> f64 {
    if let Some(sf) = cli_sf {
        return sf;
    }
    if let Some(&sup) = table_rows.get("supplier")
        && sup > 0
    {
        return (sup as f64) / 10_000.0;
    }
    if let Some(&li) = table_rows.get("lineitem")
        && li > 0
    {
        return (li as f64) / 6_001_215.0;
    }
    1.0
}

/// Build the TPC-H SQL for query `q_nr` (1..=22), substituting `FRACTION = 0.0001 / SF` into Q11.
fn build_tpch_query_sql(q_nr: usize, scale_factor: f64) -> (String, Option<f64>) {
    let (idx_check, raw_sql) = TPCH_QUERIES[q_nr - 1];
    debug_assert_eq!(idx_check, q_nr);
    if q_nr == 11 {
        let fraction = 0.0001_f64 / scale_factor.max(1e-9);
        let frac_lit = if fraction >= 1e-8 {
            format!("{fraction:.10}")
        } else {
            format!("{fraction:.14}")
        };
        let substituted = raw_sql.replace("* 0.0001000000", &format!("* {frac_lit}"));
        return (substituted, Some(fraction));
    }
    (raw_sql.to_string(), None)
}

#[derive(Debug, Clone)]
struct QueryBenchRecord {
    index: usize,
    id: String,
    sql: String,
    q11_fraction: Option<f64>,
    runs_ms: Vec<f64>,
    cold_ms: Option<f64>,
    hot_min_ms: Option<f64>,
    warm_median_ms: Option<f64>,
    min_ms: Option<f64>,
    /// Per-run engine `elapsed_ms` of the returned (SELECT) result, aligned with `runs_ms`.
    /// Per-run statement timings live in `per_try[i].statements` and are written as `stmt_ms`.
    engine_elapsed_ms: Vec<f64>,
    columns: Vec<String>,
    row_count: usize,
    sample_rows: Vec<Vec<JsonValue>>,
    rows: Option<Vec<Vec<JsonValue>>>,
    error: Option<String>,
    /// One record per successful try, in the same order as `runs_ms`.
    per_try: Vec<TryRecord>,
    /// 0-based position of this query among the queries run by this process.
    ordinal_in_process: usize,
    /// Milliseconds from the end of `TrajectDb::open` to the start of this query (before the
    /// per-query cache clear), so results can be compared by process age.
    ms_since_open_at_start: f64,
}

/// JSON array of the per-try records of one query; its length equals `runs_ms.len()`.
fn per_try_json(q: &QueryBenchRecord) -> JsonValue {
    JsonValue::Array(q.per_try.iter().map(try_record_json).collect())
}

struct ReportContext<'a> {
    cli: &'a CliConfig,
    load: Option<&'a LoadSummary>,
    disk: &'a DiskBreakdown,
    scale_factor: f64,
    total_rows: u64,
    table_rows: &'a BTreeMap<String, u64>,
    table_segments: &'a BTreeMap<String, usize>,
    segment_count: usize,
    open_ms: Option<f64>,
    effective_block_cache_mb: usize,
    query_cache_hits: u64,
    block_cache_stats: Option<(u64, u64, usize, usize)>,
    queries: &'a [QueryBenchRecord],
    completed: bool,
    /// Counters for start-up, the size walk, open and the work before the first query;
    /// `None` when no query phase ran (load only).
    process_phases: Option<&'a ProcessPhases>,
}

fn round3(v: f64) -> f64 {
    (v * 1_000.0).round() / 1_000.0
}

fn geomean_f64(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let sum_ln: f64 = vals.iter().map(|&v| v.max(0.001).ln()).sum();
    Some((sum_ln / vals.len() as f64).exp())
}

fn median_f64(vals: &[f64]) -> Option<f64> {
    if vals.is_empty() {
        return None;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() & 1 == 1 {
        Some(sorted[mid])
    } else {
        Some((sorted[mid - 1] + sorted[mid]) * 0.5)
    }
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let parts: Vec<&str> = s
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or(""))
        .collect();
    parts.join(",")
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB ({:.2} MB)", b / GIB, b / 1_000_000.0)
    } else if b >= MIB {
        format!("{:.2} MiB ({:.2} MB)", b / MIB, b / 1_000_000.0)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_utf8(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

fn format_cell_short(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f:.4}"),
        JsonValue::String(s) => format!("'{}'", truncate_utf8(s, 22)),
        other => truncate_utf8(&other.to_canonical_string(), 26),
    }
}

fn format_sample_row_short(rows: &[Vec<JsonValue>]) -> String {
    let Some(first) = rows.first() else {
        return "[]".to_string();
    };
    let mut parts: Vec<String> = first.iter().take(4).map(format_cell_short).collect();
    if first.len() > 4 {
        parts.push(format!("...(+{} cols)", first.len() - 4));
    }
    format!("[{}]", parts.join(", "))
}

fn format_opt_ms(v: Option<f64>) -> String {
    match v {
        Some(ms) => format!("{ms:>9.2}"),
        None => "        -".to_string(),
    }
}

fn write_json_report(path: &Path, ctx: &ReportContext<'_>) -> Result<()> {
    let mut root: BTreeMap<String, JsonValue> = BTreeMap::new();
    root.insert("completed".into(), JsonValue::Bool(ctx.completed));
    root.insert("engine".into(), JsonValue::String("trajectdb".to_string()));
    // A run with GLIBC_TUNABLES set is a diagnostic pass, never a reported result.
    let glibc_tunables = glibc_tunables_env();
    root.insert(
        "diagnostic_only".into(),
        JsonValue::Bool(glibc_tunables.is_some()),
    );
    root.insert(
        "glibc_tunables".into(),
        glibc_tunables.map_or(JsonValue::Null, JsonValue::String),
    );
    root.insert("scale_factor".into(), JsonValue::Float(ctx.scale_factor));
    root.insert(
        "q11_fraction".into(),
        JsonValue::Float(0.0001_f64 / ctx.scale_factor.max(1e-9)),
    );
    root.insert("total_rows".into(), JsonValue::Int(ctx.total_rows as i64));
    root.insert(
        "segment_count".into(),
        JsonValue::Int(ctx.segment_count as i64),
    );

    let table_rows_obj: BTreeMap<String, JsonValue> = ctx
        .table_rows
        .iter()
        .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
        .collect();
    root.insert("table_rows".into(), JsonValue::Object(table_rows_obj));

    let table_segs_obj: BTreeMap<String, JsonValue> = ctx
        .table_segments
        .iter()
        .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
        .collect();
    root.insert("table_segments".into(), JsonValue::Object(table_segs_obj));

    root.insert(
        "disk_bytes".into(),
        JsonValue::Int(ctx.disk.disk_bytes as i64),
    );
    root.insert(
        "ctseg_bytes".into(),
        JsonValue::Int(ctx.disk.ctseg_bytes as i64),
    );
    root.insert(
        "ctseg_count".into(),
        JsonValue::Int(ctx.disk.ctseg_count as i64),
    );
    root.insert("pgm_bytes".into(), JsonValue::Int(ctx.disk.pgm_bytes as i64));
    root.insert(
        "ctidx_bytes".into(),
        JsonValue::Int(ctx.disk.ctidx_bytes as i64),
    );

    let by_ext_obj: BTreeMap<String, JsonValue> = ctx
        .disk
        .by_ext
        .iter()
        .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
        .collect();
    root.insert(
        "by_extension_bytes".into(),
        JsonValue::Object(by_ext_obj),
    );

    if let Some(load) = ctx.load {
        root.insert("load_secs".into(), JsonValue::Float(round3(load.load_secs)));
        root.insert(
            "load_rows_per_sec".into(),
            JsonValue::Float(round3(load.total_rows as f64 / load.load_secs.max(1e-6))),
        );
        root.insert(
            "files_loaded".into(),
            JsonValue::Int(load.files_loaded as i64),
        );
        root.insert(
            "optimize_secs".into(),
            load.optimize_secs
                .map_or(JsonValue::Null, |s| JsonValue::Float(round3(s))),
        );
        root.insert(
            "co_partition_shards".into(),
            JsonValue::Int(load.co_partition_shards as i64),
        );
        if let Some(mk) = load.co_partition_max_orderkey {
            root.insert("co_partition_max_orderkey".into(), JsonValue::Int(mk));
        }
        if let Some(pk) = load.co_partition_max_partkey {
            root.insert("co_partition_max_partkey".into(), JsonValue::Int(pk));
        }
        let encode_shards = |shards: &[ShardIngestInfo]| -> JsonValue {
            JsonValue::Array(
                shards
                    .iter()
                    .map(|s| {
                        let mut m = BTreeMap::new();
                        m.insert("shard_id".into(), JsonValue::Int(s.shard_id as i64));
                        m.insert("seg_id".into(), JsonValue::Int(s.seg_id as i64));
                        m.insert("rows".into(), JsonValue::Int(s.row_count as i64));
                        m.insert("min_key".into(), JsonValue::Int(s.min_key));
                        m.insert("max_key".into(), JsonValue::Int(s.max_key));
                        JsonValue::Object(m)
                    })
                    .collect(),
            )
        };
        if !load.orders_shard_ranges.is_empty() {
            let mut cp_obj = BTreeMap::new();
            cp_obj.insert("orders".into(), encode_shards(&load.orders_shard_ranges));
            cp_obj.insert(
                "lineitem".into(),
                encode_shards(&load.lineitem_shard_ranges),
            );
            cp_obj.insert(
                "partsupp".into(),
                encode_shards(&load.partsupp_shard_ranges),
            );
            root.insert("co_partition_ranges".into(), JsonValue::Object(cp_obj));
        }
    } else {
        root.insert("load_secs".into(), JsonValue::Null);
    }

    root.insert(
        "open_ms".into(),
        ctx.open_ms
            .map_or(JsonValue::Null, |ms| JsonValue::Float(round3(ms))),
    );
    root.insert(
        "process_phases".into(),
        process_phases_json(ctx.process_phases),
    );
    root.insert(
        "query_cache_hits".into(),
        JsonValue::Int(ctx.query_cache_hits as i64),
    );
    root.insert(
        "query_cache_hits_zero".into(),
        JsonValue::Bool(ctx.query_cache_hits == 0),
    );

    let mut cfg_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    cfg_obj.insert(
        "compression".into(),
        JsonValue::String(compression_name(ctx.cli.compression).to_string()),
    );
    cfg_obj.insert("workers".into(), JsonValue::Int(ctx.cli.workers as i64));
    cfg_obj.insert(
        "block_cache_mb".into(),
        JsonValue::Int(ctx.effective_block_cache_mb as i64),
    );
    cfg_obj.insert("tries".into(), JsonValue::Int(ctx.cli.tries as i64));
    cfg_obj.insert(
        "cache_clear_mode".into(),
        JsonValue::String(
            if ctx.cli.clear_cache_per_query {
                "per_query"
            } else {
                "first_run_only"
            }
            .to_string(),
        ),
    );
    cfg_obj.insert(
        "drop_os_caches".into(),
        JsonValue::Bool(ctx.cli.drop_os_caches),
    );
    cfg_obj.insert(
        "timeout_ms".into(),
        JsonValue::Int(ctx.cli.timeout_ms as i64),
    );
    cfg_obj.insert(
        "max_query_memory_mb".into(),
        JsonValue::Int(ctx.cli.max_query_memory_mb as i64),
    );
    cfg_obj.insert("enable_query_cache".into(), JsonValue::Bool(false));
    cfg_obj.insert(
        "co_partition_shards".into(),
        match ctx.cli.co_partition_shards {
            Some(n) => JsonValue::Int(n as i64),
            None => JsonValue::String("auto".to_string()),
        },
    );
    cfg_obj.insert("scale_factor".into(), JsonValue::Float(ctx.scale_factor));
    root.insert("config".into(), JsonValue::Object(cfg_obj));

    if let Some((hits, misses, used_bytes, entries)) = ctx.block_cache_stats {
        let mut bc_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
        bc_obj.insert("hits".into(), JsonValue::Int(hits as i64));
        bc_obj.insert("misses".into(), JsonValue::Int(misses as i64));
        bc_obj.insert("used_bytes".into(), JsonValue::Int(used_bytes as i64));
        bc_obj.insert("entries".into(), JsonValue::Int(entries as i64));
        root.insert("block_cache_stats".into(), JsonValue::Object(bc_obj));
    }

    let mut ok_count: usize = 0;
    let mut err_count: usize = 0;
    let mut cold_vals: Vec<f64> = Vec::with_capacity(ctx.queries.len());
    let mut hot_min_vals: Vec<f64> = Vec::with_capacity(ctx.queries.len());
    let mut query_arr: Vec<JsonValue> = Vec::with_capacity(ctx.queries.len());

    for q in ctx.queries {
        if q.error.is_none() {
            ok_count += 1;
        } else {
            err_count += 1;
        }
        if let Some(c) = q.cold_ms {
            cold_vals.push(c);
        }
        if let Some(h) = q.hot_min_ms {
            hot_min_vals.push(h);
        }

        let mut qm: BTreeMap<String, JsonValue> = BTreeMap::new();
        qm.insert("index".into(), JsonValue::Int(q.index as i64));
        qm.insert("id".into(), JsonValue::String(q.id.clone()));
        qm.insert("sql".into(), JsonValue::String(q.sql.clone()));
        if let Some(frac) = q.q11_fraction {
            qm.insert("q11_fraction".into(), JsonValue::Float(frac));
        }
        qm.insert(
            "status".into(),
            JsonValue::String(if q.error.is_none() { "OK" } else { "ERROR" }.to_string()),
        );
        if let Some(ref err) = q.error {
            qm.insert("error".into(), JsonValue::String(err.clone()));
        }
        qm.insert(
            "runs_ms".into(),
            JsonValue::Array(q.runs_ms.iter().map(|&v| JsonValue::Float(round3(v))).collect()),
        );
        qm.insert(
            "cold_ms".into(),
            q.cold_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "hot_min_ms".into(),
            q.hot_min_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "warm_median_ms".into(),
            q.warm_median_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        qm.insert(
            "min_ms".into(),
            q.min_ms
                .map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
        );
        // New keys only: per-statement timings and engine-reported time. Existing keys above are
        // unchanged so parity and scorecard tooling keep reading `runs_ms` / `cold_ms` / `hot_min_ms`.
        // `stmt_ms` holds one inner array per successful run (taken from `per_try`, so it lines
        // up with `runs_ms`), single-statement queries included.
        qm.insert(
            "stmt_ms".into(),
            JsonValue::Array(
                q.per_try
                    .iter()
                    .map(|run| {
                        JsonValue::Array(
                            run.statements
                                .iter()
                                .map(|t| {
                                    let mut o: BTreeMap<String, JsonValue> = BTreeMap::new();
                                    o.insert("kind".into(), JsonValue::String(stmt_kind(&t.head)));
                                    o.insert("wall_ms".into(), JsonValue::Float(round3(t.wall_ms)));
                                    o.insert(
                                        "engine_ms".into(),
                                        JsonValue::Float(round3(t.engine_ms)),
                                    );
                                    JsonValue::Object(o)
                                })
                                .collect(),
                        )
                    })
                    .collect(),
            ),
        );
        qm.insert(
            "engine_elapsed_ms".into(),
            JsonValue::Array(
                q.engine_elapsed_ms
                    .iter()
                    .map(|&v| JsonValue::Float(round3(v)))
                    .collect(),
            ),
        );
        qm.insert("per_try".into(), per_try_json(q));
        qm.insert(
            "ordinal_in_process".into(),
            JsonValue::Int(q.ordinal_in_process as i64),
        );
        qm.insert(
            "ms_since_open_at_start".into(),
            JsonValue::Float(round3(q.ms_since_open_at_start)),
        );
        qm.insert(
            "columns".into(),
            JsonValue::Array(
                q.columns
                    .iter()
                    .map(|c| JsonValue::String(c.clone()))
                    .collect(),
            ),
        );
        qm.insert("row_count".into(), JsonValue::Int(q.row_count as i64));
        qm.insert(
            "sample_rows".into(),
            JsonValue::Array(
                q.sample_rows
                    .iter()
                    .map(|r| JsonValue::Array(r.clone()))
                    .collect(),
            ),
        );
        if let Some(ref full_rows) = q.rows {
            qm.insert(
                "rows".into(),
                JsonValue::Array(
                    full_rows
                        .iter()
                        .map(|r| JsonValue::Array(r.clone()))
                        .collect(),
                ),
            );
        }
        query_arr.push(JsonValue::Object(qm));
    }

    let cold_sum_ms: f64 = cold_vals.iter().sum();
    let hot_min_sum_ms: f64 = hot_min_vals.iter().sum();
    let mut summary_obj: BTreeMap<String, JsonValue> = BTreeMap::new();
    summary_obj.insert("queries_run".into(), JsonValue::Int(ctx.queries.len() as i64));
    summary_obj.insert("queries_ok".into(), JsonValue::Int(ok_count as i64));
    summary_obj.insert("queries_err".into(), JsonValue::Int(err_count as i64));
    summary_obj.insert(
        "cold_sum_ms".into(),
        JsonValue::Float(round3(cold_sum_ms)),
    );
    summary_obj.insert(
        "hot_min_sum_ms".into(),
        JsonValue::Float(round3(hot_min_sum_ms)),
    );
    summary_obj.insert(
        "cold_sum_secs".into(),
        JsonValue::Float(round3(cold_sum_ms / 1_000.0)),
    );
    summary_obj.insert(
        "hot_min_sum_secs".into(),
        JsonValue::Float(round3(hot_min_sum_ms / 1_000.0)),
    );
    summary_obj.insert(
        "cold_geomean_ms".into(),
        geomean_f64(&cold_vals).map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
    );
    summary_obj.insert(
        "hot_min_geomean_ms".into(),
        geomean_f64(&hot_min_vals).map_or(JsonValue::Null, |v| JsonValue::Float(round3(v))),
    );
    root.insert("summary".into(), JsonValue::Object(summary_obj));
    root.insert("queries".into(), JsonValue::Array(query_arr));

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let text = JsonValue::Object(root).to_pretty_string();
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn run_query_phase(
    cli: &CliConfig,
    load_summary: Option<&LoadSummary>,
    main_start: &PhaseMark,
) -> Result<()> {
    if !cli.data_dir.exists() {
        return Err(DbError::InvalidArgument(format!(
            "--data-dir '{}' does not exist",
            cli.data_dir.display()
        )));
    }

    let before_disk_walk = PhaseMark::now();
    let disk = measure_disk_breakdown(&cli.data_dir)?;
    let after_disk_walk = PhaseMark::now();

    let mut cfg = DbConfig::new(&cli.data_dir);
    cfg.enable_query_cache = false;
    cfg.query_cache_capacity = 0;
    cfg.compression_profile = cli.compression;
    cfg.max_query_ms = if cli.timeout_ms == 0 {
        None
    } else {
        Some(cli.timeout_ms)
    };
    cfg.max_query_memory_bytes = cli.max_query_memory_mb.saturating_mul(1024 * 1024);

    // Counters are read before the open timer starts and after it stops, never inside it.
    let before_open = PhaseMark::now();
    let t_open = Instant::now();
    let db = TrajectDb::open(cfg)?;
    let opened_at = Instant::now();
    let open_ms = opened_at.duration_since(t_open).as_secs_f64() * 1_000.0;
    let after_open = PhaseMark::now();

    let mut table_rows = BTreeMap::new();
    let mut table_segments = BTreeMap::new();
    let mut total_rows = 0u64;
    let mut segment_count = 0usize;
    for &tbl in &TPCH_TABLE_NAMES {
        let st = db.custom_tables().table_disk_stats(tbl)?;
        let rows = st.disk_rows.saturating_add(st.memtable_rows as u64);
        table_rows.insert(tbl.to_string(), rows);
        table_segments.insert(tbl.to_string(), st.segment_count);
        total_rows = total_rows.saturating_add(rows);
        segment_count += st.segment_count;
    }

    let effective_block_cache_mb = cli.block_cache_mb.unwrap_or(
        if total_rows >= LARGE_DATASET_ROW_THRESHOLD {
            DEFAULT_BLOCK_CACHE_LARGE_MB
        } else {
            DEFAULT_BLOCK_CACHE_SMALL_MB
        },
    );
    db.custom_tables()
        .set_block_cache_bytes(effective_block_cache_mb.saturating_mul(1024 * 1024));
    db.custom_tables().clear_block_cache();

    let hits_before = db.stats()?.query_cache_hits;
    if hits_before != 0 {
        return Err(DbError::Storage(format!(
            "expected query_cache_hits == 0 before benchmark, got {hits_before}"
        )));
    }

    let selected: Vec<usize> = cli
        .queries
        .clone()
        .unwrap_or_else(|| (1..=TPCH_QUERIES.len()).collect());

    let scale_factor = resolve_scale_factor(cli.sf, &table_rows);
    println!("\n=== TrajectDB Official TPC-H 22-Query Benchmark (SF={scale_factor}) ===");
    println!(
        "  total_rows={} (lineitem={}) | segments={} | open={:.2}ms | disk={} (ctseg={}, pgm={})",
        format_u64_commas(total_rows),
        format_u64_commas(*table_rows.get("lineitem").unwrap_or(&0)),
        segment_count,
        open_ms,
        format_bytes_human(disk.disk_bytes),
        format_bytes_human(disk.ctseg_bytes),
        format_bytes_human(disk.pgm_bytes),
    );
    println!(
        "  queries={} | tries={} | block_cache={} MiB | cache_clear={} | drop_os_caches={} | query_cache=OFF",
        selected.len(),
        cli.tries,
        effective_block_cache_mb,
        if cli.clear_cache_per_query {
            "per_query"
        } else {
            "first_run_only"
        },
        cli.drop_os_caches,
    );
    if let Some(tunables) = glibc_tunables_env() {
        println!(
            "  DIAGNOSTIC ONLY: GLIBC_TUNABLES={tunables} is set; this run is not a reported result"
        );
    }
    println!(
        "\n{:<5} | {:>9} | {:>9} | {:>9} | {:>10} | {:>6} | {:<6} | Sample",
        "Query", "Cold(ms)", "Run1(ms)", "Run2(ms)", "HotMin(ms)", "Rows", "Status"
    );
    println!("{}", "-".repeat(104));

    let before_queries = PhaseMark::now();
    let process_phases = ProcessPhases {
        at_main_start: main_start.counters,
        phases: vec![
            PhaseRecord::between("startup", main_start, &before_disk_walk),
            PhaseRecord::between("disk_walk", &before_disk_walk, &after_disk_walk),
            PhaseRecord::between("pre_open", &after_disk_walk, &before_open),
            PhaseRecord::between("open", &before_open, &after_open),
            PhaseRecord::between("post_open", &after_open, &before_queries),
        ],
    };

    let mut records: Vec<QueryBenchRecord> = Vec::with_capacity(selected.len());

    for &q_nr in &selected {
        let (sql_owned, q11_fraction) = build_tpch_query_sql(q_nr, scale_factor);
        let sql = sql_owned.as_str();
        let qid = format!("Q{q_nr:02}");
        let ordinal_in_process = records.len();
        let ms_since_open_at_start = opened_at.elapsed().as_secs_f64() * 1_000.0;

        if cli.clear_cache_per_query {
            db.custom_tables().clear_block_cache();
        }
        if cli.drop_os_caches {
            drop_linux_os_page_cache()?;
        }

        let mut columns: Vec<String> = Vec::new();
        let mut row_count: usize = 0;
        let mut sample_rows: Vec<Vec<JsonValue>> = Vec::new();
        let mut full_rows: Option<Vec<Vec<JsonValue>>> = None;
        let mut engine_elapsed_ms: Vec<f64> = Vec::with_capacity(cli.tries);

        // Counters are read before t0 and after the elapsed time is captured, never inside
        // the timed region. The headline timer still covers the whole statement sequence;
        // per-statement times are recorded inside it into a vector allocated before t0.
        let timed = run_timed_tries(
            cli.tries,
            || take_try_snapshot(&db),
            |stmt_times| execute_tpch_sql(&db, q_nr, sql, stmt_times),
            |attempt, res: QueryResult| {
                engine_elapsed_ms.push(res.elapsed_ms);
                row_count = res.rows.len();
                if attempt == 0 {
                    columns = res.columns;
                    sample_rows = res.rows.iter().take(3).cloned().collect();
                    if cli.save_rows {
                        full_rows = Some(res.rows);
                    }
                }
            },
        );
        let TimedTries {
            runs_ms,
            per_try,
            error: err_msg,
        } = timed;

        let cold_ms = runs_ms.first().copied();
        let run1_ms = runs_ms.get(1).copied();
        let run2_ms = runs_ms.get(2).copied();
        let hot_min_ms = if runs_ms.len() >= 2 {
            runs_ms[1..].iter().copied().reduce(f64::min)
        } else {
            cold_ms
        };
        let warm_median_ms = if runs_ms.len() >= 2 {
            median_f64(&runs_ms[1..])
        } else {
            cold_ms
        };
        let min_ms = runs_ms.iter().copied().reduce(f64::min);

        if let Some(ref e) = err_msg {
            println!(
                "{:<5} | {} | {} | {} | {:>10} | {:>6} | {:<6} | {}",
                qid,
                format_opt_ms(cold_ms),
                format_opt_ms(run1_ms),
                format_opt_ms(run2_ms),
                "-",
                row_count,
                "ERROR",
                truncate_utf8(e, 72)
            );
        } else {
            let hot_col =
                hot_min_ms.map_or_else(|| "         -".to_string(), |v| format!("{v:>10.2}"));
            println!(
                "{:<5} | {} | {} | {} | {} | {:>6} | {:<6} | {}",
                qid,
                format_opt_ms(cold_ms),
                format_opt_ms(run1_ms),
                format_opt_ms(run2_ms),
                hot_col,
                row_count,
                "OK",
                format_sample_row_short(&sample_rows)
            );
        }

        records.push(QueryBenchRecord {
            index: q_nr,
            id: qid,
            sql: sql.to_string(),
            q11_fraction,
            runs_ms,
            cold_ms,
            hot_min_ms,
            warm_median_ms,
            min_ms,
            engine_elapsed_ms,
            columns,
            row_count,
            sample_rows,
            rows: full_rows,
            error: err_msg,
            per_try,
            ordinal_in_process,
            ms_since_open_at_start,
        });

        if let Some(ref out_path) = cli.out_json {
            let qch = db.stats()?.query_cache_hits;
            let bc = db.custom_tables().block_cache_stats();
            let report_ctx = ReportContext {
                cli,
                load: load_summary,
                disk: &disk,
                scale_factor,
                total_rows,
                table_rows: &table_rows,
                table_segments: &table_segments,
                segment_count,
                open_ms: Some(open_ms),
                effective_block_cache_mb,
                query_cache_hits: qch,
                block_cache_stats: Some(bc),
                queries: &records,
                completed: false,
                process_phases: Some(&process_phases),
            };
            write_json_report(out_path, &report_ctx)?;
        }
    }

    let query_cache_hits = db.stats()?.query_cache_hits;
    let bc_stats = db.custom_tables().block_cache_stats();

    let ok_count = records.iter().filter(|r| r.error.is_none()).count();
    let err_count = records.len() - ok_count;
    let cold_vals: Vec<f64> = records.iter().filter_map(|r| r.cold_ms).collect();
    let hot_vals: Vec<f64> = records.iter().filter_map(|r| r.hot_min_ms).collect();
    let cold_sum_ms: f64 = cold_vals.iter().sum();
    let hot_sum_ms: f64 = hot_vals.iter().sum();

    println!("{}", "-".repeat(104));
    println!("=== TPC-H Summary ===");
    println!(
        "  Queries Passed : {ok_count}/{} (errors: {err_count})",
        records.len()
    );
    println!(
        "  Cold Sum       : {:.2} ms ({:.3} s) | Geomean: {:.2} ms",
        cold_sum_ms,
        cold_sum_ms / 1_000.0,
        geomean_f64(&cold_vals).unwrap_or(0.0)
    );
    println!(
        "  Hot Min Sum    : {:.2} ms ({:.3} s) | Geomean: {:.2} ms",
        hot_sum_ms,
        hot_sum_ms / 1_000.0,
        geomean_f64(&hot_vals).unwrap_or(0.0)
    );
    if let Some(load) = load_summary {
        println!(
            "  Load Time      : {:.2} s ({} rows, {:.2}M rows/s)",
            load.load_secs,
            format_u64_commas(load.total_rows),
            (load.total_rows as f64 / load.load_secs.max(1e-6)) / 1_000_000.0
        );
    }
    println!(
        "  Storage Size   : {} total (ctseg={}, pgm={}, segments={})",
        format_bytes_human(disk.disk_bytes),
        format_bytes_human(disk.ctseg_bytes),
        format_bytes_human(disk.pgm_bytes),
        segment_count
    );
    println!(
        "  Block Cache    : hits={} misses={} used={} entries={}",
        bc_stats.0,
        bc_stats.1,
        format_bytes_human(bc_stats.2 as u64),
        bc_stats.3
    );
    println!(
        "  Query Cache    : query_cache_hits={} ({})",
        query_cache_hits,
        if query_cache_hits == 0 {
            "verified == 0"
        } else {
            "FAILED: must be 0"
        }
    );

    if let Some(ref out_path) = cli.out_json {
        let report_ctx = ReportContext {
            cli,
            load: load_summary,
            disk: &disk,
            scale_factor,
            total_rows,
            table_rows: &table_rows,
            table_segments: &table_segments,
            segment_count,
            open_ms: Some(open_ms),
            effective_block_cache_mb,
            query_cache_hits,
            block_cache_stats: Some(bc_stats),
            queries: &records,
            completed: true,
            process_phases: Some(&process_phases),
        };
        write_json_report(out_path, &report_ctx)?;
        println!("  JSON Report    : {}", out_path.display());
    }

    if query_cache_hits != 0 {
        return Err(DbError::Storage(format!(
            "benchmark integrity failure: query_cache_hits={query_cache_hits} (must be 0)"
        )));
    }
    if err_count > 0 {
        return Err(DbError::QueryExec(format!(
            "TPC-H finished with {err_count}/{} failed queries",
            records.len()
        )));
    }
    Ok(())
}

fn run(args: &[String], main_start: &PhaseMark) -> Result<()> {
    let Some(cli) = parse_cli(args)? else {
        return Ok(());
    };

    let load_summary = if cli.skip_load {
        None
    } else {
        Some(run_load_phase(&cli)?)
    };

    if cli.load_only {
        if let Some(ref out_path) = cli.out_json
            && let Some(ref load) = load_summary
        {
            let disk = measure_disk_breakdown(&cli.data_dir)?;
            let effective_block_cache_mb = cli.block_cache_mb.unwrap_or(
                if load.total_rows >= LARGE_DATASET_ROW_THRESHOLD {
                    DEFAULT_BLOCK_CACHE_LARGE_MB
                } else {
                    DEFAULT_BLOCK_CACHE_SMALL_MB
                },
            );
            let report_ctx = ReportContext {
                cli: &cli,
                load: Some(load),
                disk: &disk,
                scale_factor: resolve_scale_factor(cli.sf, &load.table_rows),
                total_rows: load.total_rows,
                table_rows: &load.table_rows,
                table_segments: &load.table_segments,
                segment_count: load.segments_ingested,
                open_ms: None,
                effective_block_cache_mb,
                query_cache_hits: 0,
                block_cache_stats: None,
                queries: &[],
                completed: true,
                process_phases: None,
            };
            write_json_report(out_path, &report_ctx)?;
            println!("  JSON Report    : {}", out_path.display());
        }
        return Ok(());
    }

    run_query_phase(&cli, load_summary.as_ref(), main_start)
}

fn main() {
    // First statement, so the start-up phase covers everything `main` does before the query
    // phase; faults counted here already include those of process start and dynamic loading.
    let main_start = PhaseMark::now();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args, &main_start) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tra145_tpch_q11_fraction_scales_with_sf() {
        let (sql_sf10, frac10) = build_tpch_query_sql(11, 10.0);
        assert!((frac10.unwrap() - 0.00001).abs() < 1e-12);
        assert!(
            sql_sf10.contains("* 0.0000100000"),
            "SF10 Q11 must substitute FRACTION=0.0000100000, got:\n{sql_sf10}"
        );
        assert!(!sql_sf10.contains("0.0001000000"));

        let (sql_sf1, frac1) = build_tpch_query_sql(11, 1.0);
        assert!((frac1.unwrap() - 0.0001).abs() < 1e-12);
        assert!(sql_sf1.contains("* 0.0001000000"));

        let (sql_sf100, frac100) = build_tpch_query_sql(11, 100.0);
        assert!((frac100.unwrap() - 0.000001).abs() < 1e-12);
        assert!(sql_sf100.contains("* 0.0000010000"));

        let mut rows = BTreeMap::new();
        rows.insert("supplier".to_string(), 100_000u64);
        assert!((resolve_scale_factor(None, &rows) - 10.0).abs() < 1e-9);
        assert!((resolve_scale_factor(Some(2.5), &rows) - 2.5).abs() < 1e-9);
    }

    #[test]
    fn split_sql_statements_handles_quotes_comments_and_empty_pieces() {
        assert_eq!(split_sql_statements("SELECT 1"), vec!["SELECT 1"]);
        assert_eq!(split_sql_statements("SELECT 1;"), vec!["SELECT 1"]);
        assert_eq!(
            split_sql_statements("CREATE VIEW v AS SELECT 1; SELECT * FROM v; DROP VIEW v;"),
            vec!["CREATE VIEW v AS SELECT 1", "SELECT * FROM v", "DROP VIEW v"]
        );
        // `;` inside a string literal (including an escaped quote) does not split.
        assert_eq!(
            split_sql_statements("SELECT 'a;b', 'it''s;x'; SELECT 2"),
            vec!["SELECT 'a;b', 'it''s;x'", "SELECT 2"]
        );
        // `;` inside a `--` comment does not split; the comment stays with its statement.
        assert_eq!(
            split_sql_statements("SELECT 1 -- a;b\n; SELECT 2"),
            vec!["SELECT 1 -- a;b", "SELECT 2"]
        );
        // Empty pieces and whitespace-only input give no statements.
        assert_eq!(split_sql_statements(" ; ;\n ;"), Vec::<&str>::new());
        assert_eq!(split_sql_statements(""), Vec::<&str>::new());
    }

    fn stub_result(elapsed_ms: f64, rows: usize) -> QueryResult {
        QueryResult {
            columns: vec!["c".to_string()],
            rows: vec![vec![JsonValue::Int(1)]; rows],
            elapsed_ms,
            segments_scanned: 0,
            segments_pruned: 0,
            text_output: None,
            extra_json: None,
        }
    }

    fn json_obj(v: &JsonValue) -> &BTreeMap<String, JsonValue> {
        match v {
            JsonValue::Object(m) => m,
            other => panic!("expected a JSON object, got {other:?}"),
        }
    }

    fn assert_non_negative_int(m: &BTreeMap<String, JsonValue>, key: &str) {
        match m.get(key) {
            Some(JsonValue::Int(v)) => assert!(*v >= 0, "{key} must be non-negative, got {v}"),
            other => panic!("{key} must be an integer, got {other:?}"),
        }
    }

    fn sample_snapshot(base: u64) -> TrySnapshot {
        TrySnapshot {
            proc_counters: ProcCounters {
                minflt: Some(1_000 + base),
                majflt: Some(base / 10),
                vm_rss_kb: Some(50_000 + base),
                read_bytes: Some(4_096 * base),
                rchar: Some(8_192 * base),
            },
            block_cache: (base, 2 * base, 4_096 + base as usize, 3),
            block_cache_detail: Some(BlockCacheStatsDetailed {
                capacity_bytes: 1 << 20,
                raw_hits: base,
                raw_misses_empty: base,
                parsed_hits: base,
                parsed_misses: 2 * base,
                partial_not_admitted: base,
                ..Default::default()
            }),
        }
    }

    #[test]
    fn run_sql_script_times_each_statement() {
        // 3-statement script: one timing entry per statement, in order, with the SELECT result
        // returned and each entry carrying the engine time of its own statement.
        let mut seen: Vec<String> = Vec::new();
        let mut timings: Vec<StmtTiming<'_>> = Vec::new();
        let res = run_sql_script(
            15,
            "CREATE VIEW v AS SELECT 1; SELECT * FROM v; DROP VIEW v",
            &mut timings,
            |stmt| {
                seen.push(stmt.to_string());
                Ok(match stmt_kind(stmt).as_str() {
                    "select" => stub_result(2.0, 3),
                    "create" => stub_result(1.0, 0),
                    _ => stub_result(0.5, 0),
                })
            },
        )
        .unwrap();
        assert_eq!(seen.len(), 3);
        assert_eq!(res.rows.len(), 3, "the SELECT result must be returned");
        assert_eq!(timings.len(), 3);
        let kinds: Vec<String> = timings.iter().map(|t| stmt_kind(&t.head)).collect();
        assert_eq!(kinds, vec!["create", "select", "drop"]);
        // `head` keeps the keyword as written; it borrows from the script.
        assert!(matches!(timings[0].head, Cow::Borrowed("CREATE")));
        assert_eq!(timings[0].engine_ms, 1.0);
        assert_eq!(timings[1].engine_ms, 2.0);
        assert_eq!(timings[2].engine_ms, 0.5);
        assert!(timings.iter().all(|t| t.wall_ms >= 0.0));

        // Single statement: exactly one entry.
        let mut timings1: Vec<StmtTiming<'_>> = Vec::new();
        let res1 =
            run_sql_script(1, "SELECT 1", &mut timings1, |_| Ok(stub_result(4.0, 1))).unwrap();
        assert_eq!(res1.rows.len(), 1);
        assert_eq!(timings1.len(), 1);
        assert_eq!(stmt_kind(&timings1[0].head), "select");
        assert_eq!(timings1[0].engine_ms, 4.0);

        // The owned copy kept in a per-try record holds the same values.
        let owned = timings1[0].clone().into_owned();
        assert_eq!(owned, timings1[0]);
    }

    #[test]
    fn run_sql_script_error_keeps_q15_cleanup() {
        // A failing SELECT in Q15 still issues the cleanup DROP and returns the original error.
        let mut seen: Vec<String> = Vec::new();
        let mut timings: Vec<StmtTiming<'_>> = Vec::new();
        let err = run_sql_script(
            15,
            "CREATE VIEW revenue0 AS SELECT 1; SELECT x; DROP VIEW revenue0",
            &mut timings,
            |stmt| {
                seen.push(stmt.to_string());
                if stmt.starts_with("SELECT") {
                    Err(DbError::QueryExec("boom".into()))
                } else {
                    Ok(stub_result(0.0, 0))
                }
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("boom"));
        assert_eq!(
            seen,
            vec![
                "CREATE VIEW revenue0 AS SELECT 1".to_string(),
                "SELECT x".to_string(),
                "DROP VIEW IF EXISTS revenue0".to_string(),
            ]
        );
        // Only the statement that succeeded before the error is timed; the cleanup is not.
        assert_eq!(timings.len(), 1);
        assert_eq!(stmt_kind(&timings[0].head), "create");
    }

    #[test]
    fn proc_stat_parser_handles_comm_with_spaces_and_parens() {
        // `comm` holds spaces and a ')' of its own; only the last ')' ends it.
        let tricky =
            "4242 (tpch bench) (x)) R 1 4242 4242 0 -1 4194304 1234 55 7 0 10 2 0 0 20 0 17 0";
        assert_eq!(parse_proc_stat_faults(tricky), Some((1234, 7)));
        let plain = "1 (init) S 0 1 1 0 -1 4194560 900 0 3 0 5 6";
        assert_eq!(parse_proc_stat_faults(plain), Some((900, 3)));
        // Boundary: the line ends right after majflt.
        let shortest = "7 (a) S 0 0 0 0 0 0 11 0 22";
        assert_eq!(parse_proc_stat_faults(shortest), Some((11, 22)));
        // Malformed input gives None rather than a wrong count.
        assert_eq!(parse_proc_stat_faults(""), None);
        assert_eq!(parse_proc_stat_faults("12 (no close paren S 0 1"), None);
        assert_eq!(parse_proc_stat_faults("7 (a) S 0 0 0 0 0 0 11 0"), None);
        assert_eq!(parse_proc_stat_faults("7 (a) S 0 0 0 0 0 0 x 0 22"), None);
        assert_eq!(parse_proc_stat_faults("7 (a) S 0 0 0 0 0 0 -1 0 22"), None);
    }

    #[test]
    fn proc_status_parser_reads_vm_rss_in_kb() {
        let status =
            "Name:\ttpch bench\nVmPeak:\t  204800 kB\nVmRSS:\t   20480 kB\nThreads:\t17\n";
        assert_eq!(parse_proc_status_vm_rss_kb(status), Some(20_480));
        assert_eq!(parse_proc_status_vm_rss_kb("VmRSS:\t0 kB"), Some(0));
        assert_eq!(parse_proc_status_vm_rss_kb(""), None);
        assert_eq!(parse_proc_status_vm_rss_kb("Name:\tx\nVmHWM:\t 10 kB\n"), None);
        assert_eq!(parse_proc_status_vm_rss_kb("VmRSS:\tabc kB\n"), None);
        assert_eq!(parse_proc_status_vm_rss_kb("VmRSS:\t10 MB\n"), None);
    }

    #[test]
    fn proc_counters_are_present_only_on_linux() {
        let c = read_proc_counters();
        let on_linux = cfg!(target_os = "linux");
        assert_eq!(c.minflt.is_some(), on_linux);
        assert_eq!(c.majflt.is_some(), on_linux);
        assert_eq!(c.vm_rss_kb.is_some(), on_linux);
    }

    #[test]
    fn try_json_reports_null_when_process_counters_are_missing() {
        let rec = TryRecord {
            attempt: 0,
            run_ms: 1.5,
            before: TrySnapshot::default(),
            after: TrySnapshot::default(),
            statements: Vec::new(),
        };
        let json = try_record_json(&rec);
        let m = json_obj(&json);
        for key in [
            "minflt_delta",
            "majflt_delta",
            "vm_rss_kb_before",
            "vm_rss_kb_after",
        ] {
            assert_eq!(m.get(key), Some(&JsonValue::Null), "{key} must be null");
        }
        // The optional split is omitted when absent; single statements list no statements.
        assert!(!m.contains_key("block_cache_detail"));
        assert!(!m.contains_key("statements"));
        let bc = json_obj(&m["block_cache"]);
        assert_eq!(bc.get("hits_delta"), Some(&JsonValue::Int(0)));
        assert_eq!(bc.get("entries_after"), Some(&JsonValue::Int(0)));

        // One side missing is also null, never a guess.
        let mut half = rec.clone();
        half.after.proc_counters.minflt = Some(10);
        let json_half = try_record_json(&half);
        assert_eq!(json_obj(&json_half).get("minflt_delta"), Some(&JsonValue::Null));

        // A single recorded statement is still not listed: its time is `run_ms` itself.
        let mut single = rec.clone();
        single.statements.push(StmtTiming {
            head: Cow::Borrowed("SELECT"),
            wall_ms: 1.25,
            engine_ms: 1.0,
        });
        assert!(!json_obj(&try_record_json(&single)).contains_key("statements"));
    }

    #[test]
    fn counter_deltas_are_never_negative_and_levels_keep_direction() {
        assert_eq!(counter_delta(Some(10), Some(25)), Some(15));
        assert_eq!(counter_delta(Some(25), Some(25)), Some(0));
        // A counter that moved backwards reports 0, not a negative value.
        assert_eq!(counter_delta(Some(25), Some(10)), Some(0));
        assert_eq!(counter_delta(None, Some(10)), None);
        assert_eq!(counter_delta(Some(10), None), None);

        // Every counter in `before` is larger than in `after`.
        let rec = TryRecord {
            attempt: 1,
            run_ms: 2.0,
            before: sample_snapshot(50),
            after: sample_snapshot(5),
            statements: Vec::new(),
        };
        let json = try_record_json(&rec);
        let m = json_obj(&json);
        assert_eq!(m.get("minflt_delta"), Some(&JsonValue::Int(0)));
        assert_eq!(m.get("majflt_delta"), Some(&JsonValue::Int(0)));
        let bc = json_obj(&m["block_cache"]);
        assert_eq!(bc.get("hits_delta"), Some(&JsonValue::Int(0)));
        assert_eq!(bc.get("misses_delta"), Some(&JsonValue::Int(0)));
        // Levels are reported as read, in either direction.
        assert_eq!(bc.get("used_bytes_before"), Some(&JsonValue::Int(4_146)));
        assert_eq!(bc.get("used_bytes_after"), Some(&JsonValue::Int(4_101)));
        assert_eq!(m.get("vm_rss_kb_before"), Some(&JsonValue::Int(50_050)));
        assert_eq!(m.get("vm_rss_kb_after"), Some(&JsonValue::Int(50_005)));
        let detail = json_obj(&m["block_cache_detail"]);
        for (key, value) in detail {
            if key.ends_with("_delta") {
                assert_eq!(value, &JsonValue::Int(0), "{key} must clamp to 0");
            }
        }
    }

    #[test]
    fn timed_tries_record_one_entry_per_try_with_snapshots_outside_the_timed_call() {
        use std::cell::{Cell, RefCell};

        let log: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let tick = Cell::new(0u64);
        let mut seen: Vec<(usize, u32)> = Vec::new();
        let out = run_timed_tries(
            3,
            || {
                log.borrow_mut().push("snapshot");
                tick.set(tick.get() + 10);
                sample_snapshot(tick.get())
            },
            |stmt_times: &mut Vec<StmtTiming<'static>>| {
                log.borrow_mut().push("exec");
                stmt_times.push(StmtTiming {
                    head: Cow::Borrowed("create"),
                    wall_ms: 0.25,
                    engine_ms: 0.2,
                });
                stmt_times.push(StmtTiming {
                    head: Cow::Borrowed("select"),
                    wall_ms: 0.5,
                    engine_ms: 0.4,
                });
                Ok(7u32)
            },
            |attempt, v| seen.push((attempt, v)),
        );
        assert!(out.error.is_none());
        assert_eq!(out.runs_ms.len(), 3);
        assert_eq!(out.per_try.len(), 3, "one per-try record per try");
        assert_eq!(seen, vec![(0, 7), (1, 7), (2, 7)]);
        assert_eq!(
            *log.borrow(),
            ["snapshot", "exec", "snapshot"].repeat(3),
            "counters must be read before and after the timed call, never inside it"
        );
        for (i, rec) in out.per_try.iter().enumerate() {
            assert_eq!(rec.attempt, i);
            assert_eq!(rec.run_ms.to_bits(), out.runs_ms[i].to_bits());
            assert!(rec.run_ms >= 0.0);
            let json = try_record_json(rec);
            let m = json_obj(&json);
            assert_non_negative_int(m, "minflt_delta");
            assert_non_negative_int(m, "majflt_delta");
            assert_eq!(m.get("minflt_delta"), Some(&JsonValue::Int(10)));
            let bc = json_obj(&m["block_cache"]);
            assert_non_negative_int(bc, "hits_delta");
            assert_non_negative_int(bc, "misses_delta");
            let detail = json_obj(&m["block_cache_detail"]);
            for key in detail.keys().filter(|k| k.ends_with("_delta")) {
                assert_non_negative_int(detail, key);
            }
            assert_eq!(detail.get("parsed_hits_delta"), Some(&JsonValue::Int(10)));
            assert_eq!(detail.get("parsed_lookups_delta"), Some(&JsonValue::Int(30)));
            assert_eq!(detail.get("raw_misses_total_delta"), Some(&JsonValue::Int(10)));
            let JsonValue::Array(stmts) = &m["statements"] else {
                panic!("multi-statement tries must list their statements");
            };
            assert_eq!(stmts.len(), 2);
            assert_eq!(
                json_obj(&stmts[0]).get("head"),
                Some(&JsonValue::String("CREATE".into()))
            );
            assert_eq!(
                json_obj(&stmts[1]).get("head"),
                Some(&JsonValue::String("SELECT".into()))
            );
            // `ms` is the statement's wall time.
            assert_eq!(json_obj(&stmts[0]).get("ms"), Some(&JsonValue::Float(0.25)));
        }

        // The report's per-query array has exactly one entry per try.
        let record = QueryBenchRecord {
            index: 1,
            id: "Q01".into(),
            sql: String::new(),
            q11_fraction: None,
            runs_ms: out.runs_ms.clone(),
            cold_ms: out.runs_ms.first().copied(),
            hot_min_ms: None,
            warm_median_ms: None,
            min_ms: None,
            engine_elapsed_ms: Vec::new(),
            columns: Vec::new(),
            row_count: 0,
            sample_rows: Vec::new(),
            rows: None,
            error: None,
            per_try: out.per_try.clone(),
            ordinal_in_process: 0,
            ms_since_open_at_start: 0.0,
        };
        let JsonValue::Array(arr) = per_try_json(&record) else {
            panic!("per_try must be an array");
        };
        assert_eq!(arr.len(), record.runs_ms.len());
        assert_eq!(arr.len(), 3);
    }

    #[test]
    fn timed_tries_stop_at_the_first_error_and_keep_lengths_equal() {
        let mut calls = 0usize;
        let out = run_timed_tries(
            4,
            TrySnapshot::default,
            |_stmts: &mut Vec<StmtTiming<'static>>| {
                calls += 1;
                if calls == 2 {
                    Err(DbError::QueryExec("boom".into()))
                } else {
                    Ok(())
                }
            },
            |_, ()| {},
        );
        assert_eq!(calls, 2);
        assert_eq!(out.runs_ms.len(), 1);
        assert_eq!(out.per_try.len(), out.runs_ms.len());
        assert!(out.error.as_deref().is_some_and(|e| e.contains("boom")));
    }

    #[test]
    fn timed_tries_with_zero_tries_record_nothing() {
        let mut snapshots = 0usize;
        let out = run_timed_tries(
            0,
            || {
                snapshots += 1;
                TrySnapshot::default()
            },
            |_stmts: &mut Vec<StmtTiming<'static>>| Ok(()),
            |_, ()| {},
        );
        assert_eq!(snapshots, 0);
        assert!(out.runs_ms.is_empty());
        assert!(out.per_try.is_empty());
        assert!(out.error.is_none());
    }

    // The tests below run under `cargo test --example tpch_bench` (and the CI
    // `cargo nextest run --all-targets`); a plain `cargo test` builds examples without running
    // their tests.

    #[test]
    fn proc_io_parser_reads_read_bytes_and_rchar() {
        let io = "rchar: 323934931\nwchar: 323929600\nsyscr: 632687\nsyscw: 632675\n\
                  read_bytes: 4096\nwrite_bytes: 323932160\ncancelled_write_bytes: 0\n";
        assert_eq!(parse_proc_io(io), (Some(4_096), Some(323_934_931)));
        // Boundary: zero values and no trailing newline.
        assert_eq!(parse_proc_io("rchar: 0\nread_bytes: 0"), (Some(0), Some(0)));
        // A missing field is None; the other one is still read.
        assert_eq!(parse_proc_io("rchar: 17\nwchar: 3\n"), (None, Some(17)));
        assert_eq!(parse_proc_io("read_bytes: 8192\n"), (Some(8_192), None));
        // Malformed values and empty input give None rather than a wrong count.
        assert_eq!(parse_proc_io("rchar: x\nread_bytes: -1\n"), (None, None));
        assert_eq!(parse_proc_io("rchar 5\nread_bytes\n"), (None, None));
        assert_eq!(parse_proc_io(""), (None, None));
        // Fields whose names only contain the wanted names are not taken.
        assert_eq!(
            parse_proc_io("write_bytes: 5\ncancelled_write_bytes: 6\n"),
            (None, None)
        );
    }

    #[test]
    fn proc_io_reader_gives_none_when_the_file_cannot_be_read() {
        let dir =
            std::env::temp_dir().join(format!("tpch_bench_proc_io_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_proc_io_from(&dir.join("missing")), (None, None));
        // A directory cannot be read as text either.
        assert_eq!(read_proc_io_from(&dir), (None, None));
        let path = dir.join("io");
        fs::write(&path, "rchar: 10\nread_bytes: 20\n").unwrap();
        assert_eq!(read_proc_io_from(&path), (Some(20), Some(10)));
        let _ = fs::remove_dir_all(&dir);
        if !cfg!(target_os = "linux") {
            let c = read_proc_counters();
            assert_eq!((c.read_bytes, c.rchar), (None, None));
        }
    }

    #[test]
    fn proc_stat_and_status_readers_give_none_for_missing_or_truncated_files() {
        let dir =
            std::env::temp_dir().join(format!("tpch_bench_proc_stat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_proc_stat_faults_from(&dir.join("missing")), None);
        assert_eq!(read_proc_status_vm_rss_kb_from(&dir.join("missing")), None);
        assert_eq!(read_proc_stat_faults_from(&dir), None);
        assert_eq!(read_proc_status_vm_rss_kb_from(&dir), None);

        let stat = dir.join("stat");
        // `comm` with spaces and parentheses, full line.
        fs::write(&stat, "9 (a (b) c) S 1 9 9 0 -1 0 321 0 4 0 1 1\n").unwrap();
        assert_eq!(read_proc_stat_faults_from(&stat), Some((321, 4)));
        // Truncated before majflt.
        fs::write(&stat, "9 (a (b) c) S 1 9 9 0 -1 0 321 0").unwrap();
        assert_eq!(read_proc_stat_faults_from(&stat), None);
        // Truncated inside `comm`.
        fs::write(&stat, "9 (a (b").unwrap();
        assert_eq!(read_proc_stat_faults_from(&stat), None);

        let status = dir.join("status");
        fs::write(&status, "Name:\tx\nVmRSS:\t  4096 kB\n").unwrap();
        assert_eq!(read_proc_status_vm_rss_kb_from(&status), Some(4_096));
        // Truncated after the field name.
        fs::write(&status, "Name:\tx\nVmRSS:").unwrap();
        assert_eq!(read_proc_status_vm_rss_kb_from(&status), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase_and_try_json_report_io_deltas_and_nulls() {
        let before = ProcCounters {
            minflt: Some(100),
            majflt: Some(7),
            vm_rss_kb: Some(2_000),
            read_bytes: Some(4_096),
            rchar: Some(10_000),
        };
        let after = ProcCounters {
            minflt: Some(160),
            majflt: Some(9),
            vm_rss_kb: Some(1_500),
            read_bytes: Some(12_288),
            // Moved backwards: reported as 0, never negative.
            rchar: Some(9_000),
        };
        let phase = PhaseRecord {
            name: "open",
            ms: 12.5,
            before,
            after,
        };
        let json = phase_record_json(&phase);
        let m = json_obj(&json);
        assert_eq!(m.get("phase"), Some(&JsonValue::String("open".into())));
        assert_eq!(m.get("ms"), Some(&JsonValue::Float(12.5)));
        assert_eq!(m.get("minflt_delta"), Some(&JsonValue::Int(60)));
        assert_eq!(m.get("majflt_delta"), Some(&JsonValue::Int(2)));
        assert_eq!(m.get("read_bytes_delta"), Some(&JsonValue::Int(8_192)));
        assert_eq!(m.get("rchar_delta"), Some(&JsonValue::Int(0)));
        assert_eq!(m.get("vm_rss_kb_before"), Some(&JsonValue::Int(2_000)));
        assert_eq!(m.get("vm_rss_kb_after"), Some(&JsonValue::Int(1_500)));

        // Off Linux nothing can be read: every counter field is null and the time is kept.
        let empty = PhaseRecord {
            name: "disk_walk",
            ms: 0.0,
            before: ProcCounters::default(),
            after: ProcCounters::default(),
        };
        let json = phase_record_json(&empty);
        let m = json_obj(&json);
        for key in [
            "minflt_delta",
            "majflt_delta",
            "read_bytes_delta",
            "rchar_delta",
            "vm_rss_kb_before",
            "vm_rss_kb_after",
        ] {
            assert_eq!(m.get(key), Some(&JsonValue::Null), "{key} must be null");
        }
        assert_eq!(m.get("ms"), Some(&JsonValue::Float(0.0)));
        // One side missing is null too.
        let half = PhaseRecord {
            after: ProcCounters {
                read_bytes: Some(1),
                ..ProcCounters::default()
            },
            ..empty
        };
        assert_eq!(
            json_obj(&phase_record_json(&half)).get("read_bytes_delta"),
            Some(&JsonValue::Null)
        );
        let start = proc_counters_json(&ProcCounters::default());
        assert!(json_obj(&start).values().all(|v| *v == JsonValue::Null));

        // Per-try records carry the same I/O deltas, warm-up tries included.
        let mut snaps = [sample_snapshot(5), sample_snapshot(15)].into_iter();
        let out = run_timed_tries(
            1,
            || snaps.next().unwrap(),
            |_stmts: &mut Vec<StmtTiming<'static>>| Ok(()),
            |_, ()| {},
        );
        let json = try_record_json(&out.per_try[0]);
        let m = json_obj(&json);
        assert_eq!(m.get("read_bytes_delta"), Some(&JsonValue::Int(40_960)));
        assert_eq!(m.get("rchar_delta"), Some(&JsonValue::Int(81_920)));
        let out = run_timed_tries(
            1,
            TrySnapshot::default,
            |_stmts: &mut Vec<StmtTiming<'static>>| Ok(()),
            |_, ()| {},
        );
        let json = try_record_json(&out.per_try[0]);
        let m = json_obj(&json);
        assert_eq!(m.get("read_bytes_delta"), Some(&JsonValue::Null));
        assert_eq!(m.get("rchar_delta"), Some(&JsonValue::Null));
    }

    #[test]
    fn report_json_has_process_phases_and_per_try_io_for_ok_and_failed_queries() {
        fn record(id: &str, t: TimedTries) -> QueryBenchRecord {
            QueryBenchRecord {
                index: 1,
                id: id.into(),
                sql: String::new(),
                q11_fraction: None,
                cold_ms: t.runs_ms.first().copied(),
                runs_ms: t.runs_ms,
                hot_min_ms: None,
                warm_median_ms: None,
                min_ms: None,
                engine_elapsed_ms: Vec::new(),
                columns: Vec::new(),
                row_count: 0,
                sample_rows: Vec::new(),
                rows: None,
                error: t.error,
                per_try: t.per_try,
                ordinal_in_process: 0,
                ms_since_open_at_start: 0.0,
            }
        }

        let dir =
            std::env::temp_dir().join(format!("tpch_bench_report_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let cli = parse_cli(&[
            "--data-dir".to_string(),
            dir.display().to_string(),
            "--skip-load".to_string(),
        ])
        .unwrap()
        .unwrap();
        let disk = DiskBreakdown::default();
        let table_rows = BTreeMap::new();
        let table_segments = BTreeMap::new();

        // One query with a warm-up try and a timed try, and one whose first try failed.
        let mut snaps = (1..=4u64).map(|i| sample_snapshot(10 * i));
        let ok = run_timed_tries(
            2,
            || snaps.next().unwrap(),
            |_stmts: &mut Vec<StmtTiming<'static>>| Ok(()),
            |_, ()| {},
        );
        let failed = run_timed_tries(
            2,
            TrySnapshot::default,
            |_stmts: &mut Vec<StmtTiming<'static>>| -> Result<()> {
                Err(DbError::QueryExec("boom".into()))
            },
            |_, ()| {},
        );
        let queries = vec![record("Q01", ok), record("Q02", failed)];
        let phases = ProcessPhases {
            at_main_start: ProcCounters {
                minflt: Some(5),
                majflt: Some(1),
                ..ProcCounters::default()
            },
            phases: vec![PhaseRecord {
                name: "open",
                ms: 2.5,
                before: ProcCounters::default(),
                after: ProcCounters::default(),
            }],
        };

        let out_path = dir.join("report.json");
        for with_phases in [true, false] {
            let ctx = ReportContext {
                cli: &cli,
                load: None,
                disk: &disk,
                scale_factor: 1.0,
                total_rows: 0,
                table_rows: &table_rows,
                table_segments: &table_segments,
                segment_count: 0,
                open_ms: Some(1.0),
                effective_block_cache_mb: 0,
                query_cache_hits: 0,
                block_cache_stats: None,
                queries: &queries,
                completed: true,
                process_phases: with_phases.then_some(&phases),
            };
            write_json_report(&out_path, &ctx).unwrap();
            let root =
                trajectdb::codec::json::parse(&fs::read_to_string(&out_path).unwrap()).unwrap();
            let root = json_obj(&root);

            let pp = &root["process_phases"];
            if with_phases {
                let pp = json_obj(pp);
                let start = json_obj(&pp["at_main_start"]);
                assert_eq!(start.get("minflt"), Some(&JsonValue::Int(5)));
                assert_eq!(start.get("read_bytes"), Some(&JsonValue::Null));
                let JsonValue::Array(list) = &pp["phases"] else {
                    panic!("phases must be an array");
                };
                assert_eq!(list.len(), 1);
                let open = json_obj(&list[0]);
                assert_eq!(open.get("phase"), Some(&JsonValue::String("open".into())));
                assert_eq!(open.get("read_bytes_delta"), Some(&JsonValue::Null));
            } else {
                assert_eq!(pp, &JsonValue::Null, "no query phase: process_phases is null");
            }

            let JsonValue::Array(qs) = &root["queries"] else {
                panic!("queries must be an array");
            };
            // The successful query: one per-try entry per run, warm-up included.
            let q_ok = json_obj(&qs[0]);
            let JsonValue::Array(runs) = &q_ok["runs_ms"] else {
                panic!("runs_ms must be an array");
            };
            let JsonValue::Array(tries) = &q_ok["per_try"] else {
                panic!("per_try must be an array");
            };
            assert_eq!(runs.len(), 2);
            assert_eq!(tries.len(), runs.len());
            for t in tries {
                let t = json_obj(t);
                assert_eq!(t.get("read_bytes_delta"), Some(&JsonValue::Int(40_960)));
                assert_eq!(t.get("rchar_delta"), Some(&JsonValue::Int(81_920)));
            }
            // Per-statement timings sit next to `per_try`, one inner array per run.
            let JsonValue::Array(stmt_runs) = &q_ok["stmt_ms"] else {
                panic!("stmt_ms must be an array");
            };
            assert_eq!(stmt_runs.len(), runs.len());
            assert!(q_ok.contains_key("engine_elapsed_ms"));
            // The failed query: no successful try, so no timings and no per-try entry.
            let q_err = json_obj(&qs[1]);
            assert_eq!(q_err.get("status"), Some(&JsonValue::String("ERROR".into())));
            assert_eq!(q_err.get("runs_ms"), Some(&JsonValue::Array(Vec::new())));
            assert_eq!(q_err.get("per_try"), Some(&JsonValue::Array(Vec::new())));
            assert_eq!(q_err.get("stmt_ms"), Some(&JsonValue::Array(Vec::new())));
            assert_eq!(q_err.get("engine_elapsed_ms"), Some(&JsonValue::Array(Vec::new())));
            assert_eq!(q_err.get("cold_ms"), Some(&JsonValue::Null));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
