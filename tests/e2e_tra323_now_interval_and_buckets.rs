//! E2E verification for TRA-323:
//! Relative `now() - INTERVAL` bounds fold once per query into literal bounds for zonemap
//! segment pruning and vectorized prefiltering; `toStartOfInterval`, `toStartOfTenMinutes`,
//! `toStartOfMonth`, and `toMonday` stay on the vectorized span aggregation path without
//! hitting the query memory budget; and full-span queries still enforce the memory budget
//! when genuinely materializing large payloads.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

static COUNTER: AtomicU64 = AtomicU64::new(1);

const DAY_NS: u64 = 86_400_000_000_000;

/// Proleptic Gregorian `year * 12 + month` (month 1..=12) of a UTC epoch-ns timestamp
/// (Hinnant's `civil_from_days`).
fn month_index(ts_ns: u64) -> i64 {
    let z = (ts_ns / DAY_NS) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    year * 12 + month
}

/// Epoch day of the Monday that starts the UTC week of `ts_ns` (1970-01-01 was a Thursday).
fn monday_day(ts_ns: u64) -> i64 {
    let day = (ts_ns / DAY_NS) as i64;
    day - (day + 3).rem_euclid(7)
}

/// Expected `count()` of each `fn_name(start_ns)` bucket over the spans starting at or after
/// `min_start_ns`, in ascending bucket order (UTC, epoch-aligned like the executor).
fn expected_bucket_counts(fn_name: &str, starts: &[u64], min_start_ns: u64) -> Vec<i64> {
    let mut groups: BTreeMap<i64, i64> = BTreeMap::new();
    for &s in starts.iter().filter(|&&s| s >= min_start_ns) {
        let key = match fn_name {
            "toStartOfFifteenMinutes" => (s / 900_000_000_000) as i64,
            "toStartOfTenMinutes" => (s / 600_000_000_000) as i64,
            "toMonday" => monday_day(s),
            "toStartOfMonth" => month_index(s),
            other => panic!("no expected buckets for {other}"),
        };
        *groups.entry(key).or_insert(0) += 1;
    }
    groups.into_values().collect()
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_tra323_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn tra323_now_interval_pruning_and_vectorized_buckets_under_budget() {
    let g = DirGuard(temp_dir("now_interval"));
    // 2 MiB query budget: full-span decode charges >= 512 B/span (fails at 4,096 spans),
    // fast-row fallback charges 1 KiB/row (fails at 2,048 rows).
    let mut cfg = DbConfig::new(&g.0);
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    let now_ns = now_unix_nanos();
    let hour_ns = 3_600_000_000_000u64;
    let total_old = 6_000u64;
    let total_recent = 200u64;
    let six_hours_ns = 6 * hour_ns;
    let edge_gap_ns = hour_ns / 2;
    // Old spans sit 2h..48h ago. None sits in the 30 minutes just inside the 6-hour edge, so a
    // query whose `now()` trails `now_ns` by up to 30 minutes counts the same spans.
    let old_age = |i: u64| -> u64 {
        let age = 2 * hour_ns + ((i * 46 * hour_ns) / total_old);
        if age > six_hours_ns - edge_gap_ns && age <= six_hours_ns {
            age + edge_gap_ns
        } else {
            age
        }
    };
    let mut starts: Vec<u64> = Vec::with_capacity((total_old + total_recent) as usize);

    // Segment 1..3: 6,000 old spans spread across 48h..2h ago (outside the 1-hour window)
    let mut batch = Vec::with_capacity(2000);
    for i in 0..total_old {
        let start_ns = now_ns.saturating_sub(old_age(i));
        starts.push(start_ns);
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "old".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 1_000_000,
            ..Span::default()
        };
        sp.attributes.insert(
            "project_id".into(),
            trajectdb::codec::json::JsonValue::String("acme_prod".into()),
        );
        batch.push(sp);
        if batch.len() == 2000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            db.flush().unwrap();
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        db.flush().unwrap();
    }

    // Recent segment: 200 spans in the last 30 minutes
    for i in 0..total_recent {
        let age = (i * (hour_ns / 2)) / total_recent + 1_000_000_000;
        let start_ns = now_ns.saturating_sub(age);
        starts.push(start_ns);
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "recent".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 1_000_000,
            ..Span::default()
        };
        sp.attributes.insert(
            "project_id".into(),
            trajectdb::codec::json::JsonValue::String("acme_prod".into()),
        );
        batch.push(sp);
    }
    db.ingest_spans(batch).unwrap();

    // Check both before and after flushing the recent spans
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }

        // Check 1: relative `now() - INTERVAL 1 HOUR` matches literal bound without budget error
        let rel = db
            .query("SELECT count() FROM spans WHERE start_ns >= now() - INTERVAL 1 HOUR")
            .unwrap();
        assert_eq!(
            rel.rows[0][0].as_i64(),
            Some(total_recent as i64),
            "flushed={flushed}: relative now() - INTERVAL 1 HOUR count"
        );
        // Verify segments_pruned > 0 and EXPLAIN shows zonemap pruning
        assert!(
            rel.segments_pruned > 0,
            "flushed={flushed}: expected segments_pruned > 0 for relative now() - INTERVAL 1 HOUR, got {}",
            rel.segments_pruned
        );
        let expl = db
            .query("EXPLAIN SELECT count() FROM spans WHERE start_ns >= now() - INTERVAL 1 HOUR")
            .unwrap();
        let expl_txt = format!("{:?}", expl.rows);
        assert!(
            expl_txt.contains("zonemap=true") && !expl_txt.contains("pruned_by_zonemap_or_bloom=0"),
            "expected EXPLAIN to show zonemap pruning for now() - INTERVAL 1 HOUR, got: {expl_txt}"
        );

        // Check 2: toStartOfInterval(start_ns, INTERVAL 5 MINUTE) matches toStartOfFiveMinutes
        let iv5 = db
            .query("SELECT toStartOfInterval(start_ns, INTERVAL 5 MINUTE) AS bucket, COUNT(*) FROM spans GROUP BY bucket ORDER BY bucket DESC LIMIT 10")
            .unwrap();
        let fm5 = db
            .query("SELECT toStartOfFiveMinutes(start_ns) AS bucket, COUNT(*) FROM spans GROUP BY bucket ORDER BY bucket DESC LIMIT 10")
            .unwrap();
        assert_eq!(iv5.rows, fm5.rows, "flushed={flushed}: INTERVAL 5 MINUTE vs toStartOfFiveMinutes");
        assert_eq!(iv5.rows.len(), 10);

        // Check 3: cheat-sheet shape with project_id + now() - INTERVAL 6 HOUR + INTERVAL 15 MINUTE
        // Note: old spans span 2h..48h ago (those aged 2h..5.5h fall inside the window) plus all
        // 200 recent spans! Every 15-minute bucket must hold exactly the generated spans.
        let cutoff_6h = now_ns.saturating_sub(six_hours_ns);
        let expected_old_in_6h = (0..total_old)
            .filter(|&i| now_ns.saturating_sub(old_age(i)) >= cutoff_6h)
            .count() as i64;
        let cs = db
            .query("SELECT toStartOfInterval(start_ns, INTERVAL 15 MINUTE) AS b, count() AS c FROM spans WHERE project_id = 'acme_prod' AND start_ns >= now() - INTERVAL 6 HOUR GROUP BY b ORDER BY b")
            .unwrap();
        let cs_sum: i64 = cs.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
        assert_eq!(
            cs_sum,
            expected_old_in_6h + total_recent as i64,
            "flushed={flushed}: cheat-sheet exact 6-hour sum"
        );
        let cs_counts: Vec<i64> = cs.rows.iter().map(|r| r[1].as_i64().unwrap()).collect();
        assert_eq!(
            cs_counts,
            expected_bucket_counts("toStartOfFifteenMinutes", &starts, cutoff_6h),
            "flushed={flushed}: cheat-sheet per-bucket counts"
        );

        // Check 3b: window-function query on full-span path with time bound + FROM alias under 2 MiB budget
        let win = db
            .query("SELECT s.name, row_number() OVER (ORDER BY s.start_ns DESC) AS rn FROM spans AS s WHERE s.start_ns >= now() - INTERVAL 1 HOUR LIMIT 5")
            .unwrap();
        assert_eq!(win.rows.len(), 5, "flushed={flushed}: aliased window query with time bound");

        // Check 4: toStartOfTenMinutes, toStartOfMonth, toMonday over ALL 6,200 spans (> 2,048 fast-row budget)
        for fn_name in ["toStartOfTenMinutes", "toStartOfMonth", "toMonday"] {
            let r = db
                .query(&format!(
                    "SELECT {fn_name}(start_ns) AS b, count() FROM spans GROUP BY b"
                ))
                .unwrap();
            let sum: i64 = r.rows.iter().map(|row| row[1].as_i64().unwrap()).sum();
            assert_eq!(
                sum,
                (total_old + total_recent) as i64,
                "flushed={flushed}: {fn_name} total count"
            );
        }

        // Check 4b: the same buckets over a 24 h literal window (still > 2,048 rows), compared
        // bucket by bucket with the generated data. The literal differs by 1 ns per phase so
        // the result cache cannot answer the flushed run with the unflushed result.
        let cutoff_24h = now_ns.saturating_sub(24 * hour_ns) + u64::from(flushed);
        let in_24h = starts.iter().filter(|&&s| s >= cutoff_24h).count();
        assert!(in_24h > 2_048, "24 h window must exceed the fast-row budget: {in_24h}");
        for fn_name in ["toStartOfTenMinutes", "toStartOfMonth", "toMonday"] {
            let r = db
                .query(&format!(
                    "SELECT {fn_name}(start_ns) AS b, count() AS c FROM spans WHERE start_ns >= {cutoff_24h} GROUP BY b ORDER BY b"
                ))
                .unwrap();
            let counts: Vec<i64> = r.rows.iter().map(|row| row[1].as_i64().unwrap()).collect();
            assert_eq!(
                counts,
                expected_bucket_counts(fn_name, &starts, cutoff_24h),
                "flushed={flushed}: {fn_name} per-bucket counts over a 24 h literal window"
            );
        }
    }

    // Check 5 (positive control): genuinely heavy query still hits the 2 MiB budget error!
    let big_text = "x".repeat(4096);
    let mut big_batch = Vec::with_capacity(700);
    for _ in 0..700 {
        big_batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "big".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: now_ns,
            end_ns: now_ns + 1000,
            output_text: big_text.clone(),
            ..Span::default()
        });
    }
    db.ingest_spans(big_batch).unwrap();
    db.flush().unwrap();
    let err = db
        .query("SELECT groupArray(output_text) FROM spans")
        .expect_err("genuinely memory-heavy query must still enforce max_query_memory_bytes");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "expected budget error, got: {err}"
    );
}

fn tenant_span(start_ns: u64, name: &str, body: &str, project: &str) -> Span {
    let mut sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns,
        end_ns: start_ns + 1_000_000,
        output_text: body.into(),
        ..Span::default()
    };
    sp.attributes.insert(
        "project_id".into(),
        trajectdb::codec::json::JsonValue::String(project.into()),
    );
    sp
}

/// The full-span path (window functions, RLS roles) applies the cheap WHERE conjuncts before it
/// charges 512 B per span. Old and recent spans are interleaved, first in the memtable and then
/// in one segment, so neither zonemap nor row-group pruning separates them; the 6,000
/// out-of-window spans would charge about 3 MiB against the 2 MiB budget.
/// - Unflushed, the memtable loop has no other filter, so every bounded query needs the
///   prefilter.
/// - Flushed, a plain `start_ns >= <literal>` bound also compiles to a vectorized row filter,
///   but `intDiv(start_ns, 1000000000) >= <seconds>` does not, so those queries still need it.
#[test]
fn tra323_full_span_prefilter_runs_before_the_per_span_charge() {
    use trajectdb::security::{RlsPolicy, RoleDef};

    let g = DirGuard(temp_dir("full_span_prefilter"));
    let mut cfg = DbConfig::new(&g.0);
    cfg.max_query_memory_bytes = 2 * 1024 * 1024;
    // Each query runs again after the flush; the result cache must not answer it.
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(RoleDef {
        role_name: "acme_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: std::collections::HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        role_name: "acme_reader".into(),
        policy_name: "acme_only".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "acme_prod".into(),
        created_ns: 1,
    })
    .unwrap();

    let now_ns = now_unix_nanos();
    let hour_ns = 3_600_000_000_000u64;
    let total_old = 6_000u64;
    // One recent span (1 s to 30 min old) after every 100 old ones (2 h to 48 h old). Every
    // third recent span belongs to another project.
    let mut spans = Vec::with_capacity(6_060);
    let (mut recent_all, mut recent_acme) = (0usize, 0usize);
    for i in 0..total_old {
        let old_start = now_ns.saturating_sub(2 * hour_ns + (i * 46 * hour_ns) / total_old);
        spans.push(tenant_span(old_start, "stale", "stale body", "acme_prod"));
        if i.is_multiple_of(100) {
            let project = if recent_all.is_multiple_of(3) {
                "other"
            } else {
                "acme_prod"
            };
            recent_all += 1;
            if project == "acme_prod" {
                recent_acme += 1;
            }
            let recent_start = now_ns.saturating_sub(1_000_000_000 + i * 300_000_000);
            spans.push(tenant_span(recent_start, "fresh", "fresh body", project));
        }
    }
    db.ingest_spans(spans).unwrap();

    let cutoff_s = now_ns.saturating_sub(hour_ns) / 1_000_000_000;
    let bounds = [
        "start_ns >= now() - INTERVAL 1 HOUR".to_string(),
        format!("intDiv(start_ns, 1000000000) >= {cutoff_s}"),
    ];
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for bound in &bounds {
            let aliased_bound = bound.replace("start_ns", "s.start_ns");
            for (sql, role, want) in [
                (
                    format!("SELECT name, row_number() OVER (ORDER BY start_ns DESC) AS rn FROM spans WHERE {bound}"),
                    None,
                    recent_all,
                ),
                (
                    format!("SELECT s.name, row_number() OVER (ORDER BY s.start_ns DESC) AS rn FROM spans AS s WHERE {aliased_bound}"),
                    None,
                    recent_all,
                ),
                (
                    format!("SELECT name, row_number() OVER (ORDER BY start_ns DESC) AS rn FROM spans WHERE {bound}"),
                    Some("acme_reader"),
                    recent_acme,
                ),
                (
                    format!("SELECT name, row_number() OVER (ORDER BY start_ns DESC) AS rn FROM spans WHERE output_text LIKE '%fresh%' AND {bound}"),
                    Some("acme_reader"),
                    recent_acme,
                ),
            ] {
                let res = db
                    .query_as_role(&sql, role)
                    .unwrap_or_else(|e| panic!("flushed={flushed} role={role:?} {sql}: {e}"));
                assert_eq!(res.rows.len(), want, "flushed={flushed} role={role:?} {sql}");
                assert!(
                    res.rows.iter().all(|r| r[0].as_str() == Some("fresh")),
                    "flushed={flushed} role={role:?} {sql}: {:?}",
                    res.rows
                );
            }
        }
        // Control: with no bound the same window query charges every span and must fail.
        let err = db
            .query("SELECT name, row_number() OVER (ORDER BY start_ns DESC) AS rn FROM spans")
            .expect_err("an unbounded full-span query must exceed the 2 MiB budget");
        assert!(
            err.to_string().contains("max_query_memory_bytes"),
            "flushed={flushed}: expected budget error, got: {err}"
        );
    }
}

/// The pre-charge filter evaluates conjuncts on the extension-aware row, so a conjunct on a
/// plain `spans` extension column keeps spans that carry the value as an attribute and spans
/// that rely on the column DEFAULT.
#[test]
fn tra323_prefilter_reads_span_extension_columns() {
    let g = DirGuard(temp_dir("ext_prefilter"));
    let mut cfg = DbConfig::new(&g.0);
    // Each query runs again after the flush; the result cache must not answer it.
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query("ALTER TABLE spans ADD COLUMN region String DEFAULT 'us-east'")
        .unwrap();
    let now_ns = now_unix_nanos();
    let hour_ns = 3_600_000_000_000u64;
    // A third rely on the DEFAULT, a third say `us-east` and a third say `eu-west`.
    let spans: Vec<Span> = (0..30u64)
        .map(|i| {
            let start_ns = now_ns.saturating_sub(60_000_000_000 + i * 1_000_000_000);
            let mut sp = tenant_span(start_ns, "ext", "body", "acme_prod");
            let region = match i % 3 {
                0 => None,
                1 => Some("us-east"),
                _ => Some("eu-west"),
            };
            if let Some(r) = region {
                sp.attributes.insert(
                    "region".into(),
                    trajectdb::codec::json::JsonValue::String(r.into()),
                );
            }
            sp
        })
        .collect();
    db.ingest_spans(spans).unwrap();
    let since = now_ns.saturating_sub(hour_ns);
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for (sql, want) in [
            ("SELECT count() FROM spans WHERE region = 'us-east'".to_string(), 20),
            ("SELECT count() FROM spans WHERE region = 'eu-west'".to_string(), 10),
            (
                format!("SELECT count() FROM spans WHERE region = 'us-east' AND start_ns >= {since}"),
                20,
            ),
            (
                "SELECT count() FROM spans WHERE region != 'eu-west' AND start_ns >= now() - INTERVAL 1 HOUR"
                    .to_string(),
                20,
            ),
        ] {
            let got = db
                .query(&sql)
                .unwrap_or_else(|e| panic!("flushed={flushed} {sql}: {e}"));
            assert_eq!(got.rows[0][0].as_i64(), Some(want), "flushed={flushed}: {sql}");
        }
    }
}
