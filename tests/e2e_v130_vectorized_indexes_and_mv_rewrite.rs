use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::eval_lsm::{EvalLsmStore, EvalScoreFilter, EvalScoreGroupBy};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::scrubber::scrub_directory_with_keyring;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v130_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct CountingObjectStore {
    inner: LocalFsObjectStore,
    range_gets: AtomicU64,
    range_bytes: AtomicU64,
    full_gets: AtomicU64,
    full_bytes: AtomicU64,
}

impl CountingObjectStore {
    fn new(root: &PathBuf) -> Self {
        Self {
            inner: LocalFsObjectStore::new(root).unwrap(),
            range_gets: AtomicU64::new(0),
            range_bytes: AtomicU64::new(0),
            full_gets: AtomicU64::new(0),
            full_bytes: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.range_gets.store(0, Ordering::Relaxed);
        self.range_bytes.store(0, Ordering::Relaxed);
        self.full_gets.store(0, Ordering::Relaxed);
        self.full_bytes.store(0, Ordering::Relaxed);
    }

    fn range_gets(&self) -> u64 {
        self.range_gets.load(Ordering::Relaxed)
    }

    fn range_bytes(&self) -> u64 {
        self.range_bytes.load(Ordering::Relaxed)
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }
    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let out = self.inner.get(key)?;
        self.full_gets.fetch_add(1, Ordering::Relaxed);
        self.full_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let out = self.inner.get_range(key, start, end_inclusive)?;
        self.range_gets.fetch_add(1, Ordering::Relaxed);
        self.range_bytes
            .fetch_add(out.len() as u64, Ordering::Relaxed);
        Ok(out)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[allow(clippy::too_many_arguments)]
fn make_span(
    tid: TraceId,
    sid: SpanId,
    parent: Option<SpanId>,
    kind: SpanKind,
    start_ns: u64,
    dur_ns: u64,
    cost: f64,
    user: &str,
    attrs: Vec<(&str, JsonValue)>,
) -> Span {
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"op","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{},"input_tokens":100,"output_tokens":50,"cache_read_tokens":0,"cost_usd":{cost},"model":"gpt-4o","provider":"openai"}}"#,
        tid.to_hex(),
        sid.to_hex(),
        start_ns + dur_ns,
    );
    let mut sp = Span::from_json(&json::parse(&raw).unwrap()).unwrap();
    sp.parent_span_id = parent;
    sp.kind = kind;
    sp.user_id = user.to_string();
    sp.session_id = format!("sess_{}", user);
    sp.status = SpanStatus::Ok;
    for (k, v) in attrs {
        sp.attributes.insert(k.to_string(), v);
    }
    sp
}

#[test]
fn test_1_monotonic_attr_cursors_packed_multi_key_and_sorted_hll_parity() {
    let dir = temp_dir("p1_cursors_packed_hll");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    let fleets = ["fleet_north", "fleet_south", "fleet_west"];
    let models = ["arm_v1", "arm_v2", "quad_v3"];
    let base_hour = 1_700_000_000_000_000_000u64 - (1_700_000_000_000_000_000u64 % 3_600_000_000_000);

    // Track exact ground truth for 2-key GROUP BY (including NULL rows!) and hourly uniq(trace_id)
    type TwoKeyGt = HashMap<(Option<String>, Option<String>), (u64, u64, f64, f64, f64)>;
    let mut gt_2key: TwoKeyGt = HashMap::new();
    let mut gt_hour_traces: HashMap<u64, std::collections::HashSet<TraceId>> = HashMap::new();
    let mut gt_user_cost: HashMap<String, (u64, f64)> = HashMap::new();

    for batch_idx in 0..3u64 {
        let mut batch = Vec::new();
        for t in 0..40u64 {
            let tid = TraceId::new_random();
            let hour_idx = (batch_idx * 4 + (t % 6)) % 12;
            let hour_ns = base_hour + hour_idx * 3_600_000_000_000;
            // 8 consecutive spans per trace so sorted-trace_id HLL dedup exercises heavily!
            for s in 0..8u64 {
                let idx = batch_idx * 320 + t * 8 + s;
                let fleet = if idx % 17 == 0 {
                    None
                } else {
                    Some(fleets[(idx as usize) % fleets.len()].to_string())
                };
                let rmodel = if idx % 23 == 0 {
                    None
                } else {
                    Some(models[((idx / 3) as usize) % models.len()].to_string())
                };
                let torque = 40.0 + ((idx * 13) % 80) as f64;
                let battery = 20.0 + ((idx * 7) % 75) as f64;
                let safety_stop = idx % 5 == 0;
                let cost = 0.125 * ((idx % 19) + 1) as f64;
                let user = format!("user_{:03}", idx % 65);

                let mut attrs = vec![
                    ("project_id", JsonValue::String("proj_robotics".into())),
                    ("domain", JsonValue::String("robotics_embodied".into())),
                    ("robot.safety_stop", JsonValue::Bool(safety_stop)),
                    ("robot.joint_torque_nm", JsonValue::Float(torque)),
                    ("robot.battery_pct", JsonValue::Float(battery)),
                ];
                if let Some(ref f) = fleet {
                    attrs.push(("robot.fleet_id", JsonValue::String(f.clone())));
                }
                if let Some(ref m) = rmodel {
                    attrs.push(("robot.model", JsonValue::String(m.clone())));
                }

                let sp = make_span(
                    tid,
                    SpanId::new_random(),
                    None,
                    if s == 0 { SpanKind::Agent } else { SpanKind::Tool },
                    hour_ns + s * 1_000_000,
                    5_000_000,
                    cost,
                    &user,
                    attrs,
                );
                batch.push(sp);

                let e = gt_2key
                    .entry((fleet, rmodel))
                    .or_insert((0, 0, 0.0, f64::NEG_INFINITY, f64::INFINITY));
                e.0 += 1;
                if safety_stop {
                    e.1 += 1;
                }
                e.2 += torque;
                if torque > e.3 {
                    e.3 = torque;
                }
                if battery < e.4 {
                    e.4 = battery;
                }
                gt_hour_traces.entry(hour_ns).or_default().insert(tid);
                let ue = gt_user_cost.entry(user).or_insert((0, 0.0));
                ue.0 += 1;
                ue.1 += cost;
            }
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 1. Packed 2-key Dict GROUP BY + monotonic numeric attribute cursors + SQL NULL groups!
    let res = db
        .query(
            "SELECT attributes->'robot.fleet_id' AS fleet_id, \
                    attributes->'robot.model' AS model, \
                    count() AS cnt, \
                    countIf(attributes->'robot.safety_stop' = true) AS stops, \
                    avg(attributes->'robot.joint_torque_nm') AS avg_torque, \
                    max(attributes->'robot.joint_torque_nm') AS max_torque, \
                    min(attributes->'robot.battery_pct') AS min_battery \
             FROM spans WHERE attributes->'domain' = 'robotics_embodied' \
             GROUP BY attributes->'robot.fleet_id', attributes->'robot.model'",
        )
        .unwrap();
    assert_eq!(res.rows.len(), gt_2key.len(), "2-key group count incl NULLs");
    for row in &res.rows {
        let fk = match &row[0] {
            JsonValue::Null => None,
            JsonValue::String(s) => Some(s.clone()),
            other => panic!("unexpected fleet key {other:?}"),
        };
        let mk = match &row[1] {
            JsonValue::Null => None,
            JsonValue::String(s) => Some(s.clone()),
            other => panic!("unexpected model key {other:?}"),
        };
        let (ecnt, estops, esum_t, emax_t, emin_b) = gt_2key[&(fk, mk)];
        assert_eq!(row[2], JsonValue::Int(ecnt as i64));
        assert_eq!(row[3], JsonValue::Int(estops as i64));
        let avg_t = row[4].as_f64().unwrap();
        assert!((avg_t - esum_t / ecnt as f64).abs() < 1e-6);
        assert!((row[5].as_f64().unwrap() - emax_t).abs() < 1e-6);
        assert!((row[6].as_f64().unwrap() - emin_b).abs() < 1e-6);
    }

    // 2. Packed 3-key GROUP BY `(observation_type, robot.fleet_id, robot.model)`
    let res3 = db
        .query(
            "SELECT observation_type, attributes->'robot.fleet_id', attributes->'robot.model', count() \
             FROM spans WHERE project_id = 'proj_robotics' \
             GROUP BY observation_type, attributes->'robot.fleet_id', attributes->'robot.model'",
        )
        .unwrap();
    let total3: i64 = res3.rows.iter().map(|r| r[3].as_i64().unwrap()).sum();
    assert_eq!(total3, 960);

    // 3. Sorted-trace_id HLL dedup on hourly timeseries (`C4` pattern!)
    let res_hr = db
        .query(
            "SELECT toStartOfHour(start_time) AS bucket, count() AS cnt, uniq(trace_id) AS u_tr \
             FROM spans WHERE project_id = 'proj_robotics' \
             GROUP BY bucket ORDER BY bucket ASC",
        )
        .unwrap();
    assert_eq!(res_hr.rows.len(), gt_hour_traces.len());
    let total_hr_spans: i64 = res_hr.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
    assert_eq!(total_hr_spans, 960);
    for row in &res_hr.rows {
        let hr = row[0].as_i64().unwrap() as u64;
        let est = row[2].as_i64().unwrap();
        let exact_cnt = gt_hour_traces[&hr].len() as i64;
        assert!(
            (est - exact_cnt).abs() <= 2,
            "hourly uniq(trace_id) mismatch for hr={hr}: got {est}, exact {exact_cnt}"
        );
    }

    // 4. O(G) Top-K `select_nth_unstable_by` on `GROUP BY end_user_id ORDER BY total_cost DESC, end_user_id ASC LIMIT 10`
    let res_u = db
        .query(
            "SELECT end_user_id, count() AS cnt, sum(cost) AS total_cost \
             FROM spans WHERE project_id = 'proj_robotics' \
             GROUP BY end_user_id ORDER BY total_cost DESC, end_user_id ASC LIMIT 10",
        )
        .unwrap();
    assert_eq!(res_u.rows.len(), 10);
    let mut expected_users: Vec<(String, u64, f64)> = gt_user_cost
        .into_iter()
        .map(|(u, (c, s))| (u, c, s))
        .collect();
    expected_users.sort_by(|a, b| b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (idx, row) in res_u.rows.iter().enumerate() {
        assert_eq!(row[0], JsonValue::String(expected_users[idx].0.clone()));
        assert_eq!(row[1], JsonValue::Int(expected_users[idx].1 as i64));
        assert!((row[2].as_f64().unwrap() - expected_users[idx].2).abs() < 1e-6);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_2_parallel_self_join_single_and_multi_trace_with_memtable() {
    let dir = temp_dir("p2_parallel_self_join");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    let monster_tid = TraceId::new_random();
    let second_tid = TraceId::new_random();
    let kinds = [SpanKind::Agent, SpanKind::Llm, SpanKind::Tool, SpanKind::Retriever];
    let mut expected_single: HashMap<(String, String), (u64, f64)> = HashMap::new();

    // Build 4 segments + 1 live memtable batch for `monster_tid` (1,000 spans, 999 parent-child edges!)
    let mut all_sids: Vec<(SpanId, SpanKind)> = Vec::new();
    let root_sid = SpanId::new_random();
    all_sids.push((root_sid, SpanKind::Agent));
    db.ingest_spans(vec![make_span(
        monster_tid,
        root_sid,
        None,
        SpanKind::Agent,
        1_700_000_000_000_000_000,
        10_000_000,
        0.01,
        "u1",
        vec![("project_id", JsonValue::String("proj_m".into()))],
    )])
    .unwrap();

    for seg_i in 0..5usize {
        let mut batch = Vec::new();
        for k in 0..200usize {
            let p_idx = (seg_i * 200 + k) % all_sids.len();
            let (psid, pkind) = all_sids[p_idx];
            let ckind = kinds[(seg_i * 200 + k + 1) % kinds.len()];
            let csid = SpanId::new_random();
            let dur_ms = 5.0 + ((k * 7) % 95) as f64;
            batch.push(make_span(
                monster_tid,
                csid,
                Some(psid),
                ckind,
                1_700_000_000_000_000_000 + ((seg_i * 200 + k + 1) as u64) * 1_000_000,
                (dur_ms * 1e6) as u64,
                0.02,
                "u1",
                vec![("project_id", JsonValue::String("proj_m".into()))],
            ));
            all_sids.push((csid, ckind));
            let e = expected_single
                .entry((pkind.as_str().to_string(), ckind.as_str().to_string()))
                .or_insert((0, 0.0));
            e.0 += 1;
            e.1 += dur_ms;
        }
        db.ingest_spans(batch).unwrap();
        // Flush first 4 batches into separate segments, keep 5th batch live in memtable!
        if seg_i < 4 {
            db.flush().unwrap();
        }
    }

    // Also add a second trace to verify multi-trace join isolation!
    let r2 = SpanId::new_random();
    let c2 = SpanId::new_random();
    db.ingest_spans(vec![
        make_span(
            second_tid,
            r2,
            None,
            SpanKind::Agent,
            1_700_000_010_000_000_000,
            10_000_000,
            0.01,
            "u2",
            vec![("project_id", JsonValue::String("proj_m".into()))],
        ),
        make_span(
            second_tid,
            c2,
            Some(r2),
            SpanKind::Tool,
            1_700_000_010_001_000_000,
            25_000_000,
            0.01,
            "u2",
            vec![("project_id", JsonValue::String("proj_m".into()))],
        ),
    ])
    .unwrap();

    // Single-trace parallel `u64` fast path (`B3` pattern!)
    let mtid_hex = monster_tid.to_hex();
    let res = db
        .query(&format!(
            "SELECT p.observation_type AS parent_kind, c.observation_type AS child_kind, \
                    count() AS edges, avg(c.latency_ms) AS avg_child_ms \
             FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.id \
             WHERE c.project_id = 'proj_m' AND c.trace_id = '{mtid_hex}' \
               AND p.project_id = 'proj_m' AND p.trace_id = '{mtid_hex}' \
             GROUP BY parent_kind, child_kind ORDER BY edges DESC, parent_kind ASC, child_kind ASC"
        ))
        .unwrap();
    let total_edges: i64 = res.rows.iter().map(|r| r[2].as_i64().unwrap()).sum();
    assert_eq!(total_edges, 1_000, "all 1000 parent-child edges across 4 segs + memtable");
    assert_eq!(res.rows.len(), expected_single.len());
    for row in &res.rows {
        let pk = row[0].as_str().unwrap().to_string();
        let ck = row[1].as_str().unwrap().to_string();
        let (ecnt, esum) = expected_single[&(pk, ck)];
        assert_eq!(row[2], JsonValue::Int(ecnt as i64));
        assert!((row[3].as_f64().unwrap() - esum / ecnt as f64).abs() < 1e-4);
    }

    // Multi-trace join (`require_same_trace` with > 1 trace -> tests `(TraceId, SpanId)` FastHashMap path!)
    let res_all = db
        .query(
            "SELECT p.observation_type, c.observation_type, count() AS edges \
             FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id AND c.parent_span_id = p.id \
             WHERE c.project_id = 'proj_m' AND p.project_id = 'proj_m' \
             GROUP BY p.observation_type, c.observation_type",
        )
        .unwrap();
    let total_all: i64 = res_all.rows.iter().map(|r| r[2].as_i64().unwrap()).sum();
    assert_eq!(total_all, 1_001, "1000 monster edges + 1 second-trace edge");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_3_fused_single_pass_fst_exact_and_substring_soundness() {
    let dir = temp_dir("p3_fused_fst_soundness");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut deleted_tid = TraceId::new_random();
    for seg_i in 0..6u64 {
        let mut batch = Vec::new();
        for r in 0..50u64 {
            let tid = TraceId::new_random();
            let mut sp = make_span(
                tid,
                SpanId::new_random(),
                None,
                SpanKind::Tool,
                1_700_000_000_000_000_000 + seg_i * 100_000 + r,
                1_000_000,
                0.01,
                "u",
                vec![("project_id", JsonValue::String("proj_s".into()))],
            );
            // Exact whole-word hit in attr on r == 1
            if r == 1 {
                sp.attributes.insert(
                    "audit.tag".into(),
                    JsonValue::String("alert_quantum_needle_xyz".into()),
                );
                sp.output_text = "panic_segfault_core_xyz happened".into();
            }
            // Interior substring hit (NOT exact word!) on r == 2 -> MUST STILL MATCH!
            if r == 2 {
                sp.attributes.insert(
                    "audit.tag".into(),
                    JsonValue::String("prefix_alert_quantum_needle_xyz_suffix".into()),
                );
                sp.output_text = "xpanic_segfault_core_xyzy".into();
            }
            // Row to soft-delete via `.tdv` on seg_i == 0, r == 3
            if seg_i == 0 && r == 3 {
                deleted_tid = tid;
                sp.attributes.insert(
                    "audit.tag".into(),
                    JsonValue::String("alert_quantum_needle_xyz".into()),
                );
            }
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Soft-delete the trace on seg 0 via SQL DELETE (`.tdv`)
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        deleted_tid.to_hex()
    ))
    .unwrap();

    // Must find 6 exact-word + 6 interior-substring = 12 (and 0 phantom soft-deleted rows!)
    let r_attr = db
        .query("SELECT count() FROM spans WHERE ANY_ATTR_CONTAINS('alert_quantum_needle_xyz')")
        .unwrap();
    assert_eq!(r_attr.rows[0][0], JsonValue::Int(12));

    let r_txt = db
        .query("SELECT count() FROM spans WHERE SEARCH_TEXT('panic_segfault_core_xyz')")
        .unwrap();
    assert_eq!(r_txt.rows[0][0], JsonValue::Int(12));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_4_scol_0xb4_columnar_scores_hot_cold_aead_and_tombstones() {
    let dir = temp_dir("p4_scol_scores");
    let obj_dir = temp_dir("p4_scol_obj");

    let target_tid = TraceId::new_random();
    let other_tid = TraceId::new_random();
    let target_sid = SpanId::new_random();
    let eval_names = ["faithfulness", "toxicity", "hallucination", "coherence"];
    let base_ts = 1_700_000_000_000_000_000u64 - (1_700_000_000_000_000_000u64 % 3_600_000_000_000);

    // 1. Plaintext + Cold CountingObjectStore + LWW tombstone test
    let mut lsm = EvalLsmStore::open(&dir, 4 * 1024 * 1024).unwrap();
    let mut del_key = String::new();
    let mut expected_target: HashMap<String, (u64, f64, u64, u64)> = HashMap::new();
    let big_rationale_pad = "R".repeat(1_500);

    for i in 0..6_000u64 {
        let is_target = i < 4_500;
        let tid = if is_target { target_tid } else { other_tid };
        let name = eval_names[(i as usize) % eval_names.len()];
        let val = ((i % 100) as f64) / 100.0;
        let pass = val >= 0.5;
        let sc = EvalScore {
            score_id: format!("sc_{i:06}"),
            trace_id: tid,
            span_id: Some(if i == 0 { target_sid } else { SpanId::new_random() }),
            name: name.to_string(),
            value_num: Some(val),
            value_bool: Some(pass),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v2".into(),
            rationale: format!(
                "{{\"project_id\":\"{}\",\"custom_eval_config_id\":\"cfg_{}\",\"note\":\"{}\"}}",
                if i % 2 == 0 { "proj_a" } else { "proj_b" },
                i % 3,
                big_rationale_pad
            ),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: base_ts + (i % 4) * 3_600_000_000_000 + i,
            version_ns: base_ts + (i % 4) * 3_600_000_000_000 + i,
        };
        if i == 10 {
            del_key = sc.lsm_key();
        } else if is_target {
            let e = expected_target.entry(name.to_string()).or_insert((0, 0.0, 0, 0));
            e.0 += 1;
            e.1 += val;
            if pass {
                e.2 += 1;
            } else {
                e.3 += 1;
            }
        }
        lsm.put_score(&sc).unwrap();
    }
    // Delete score #10 via LWW tombstone (strictly newer version_ns!) BEFORE compaction
    lsm.delete_score(&del_key, base_ts + 20 * 3_600_000_000_000)
        .unwrap();
    lsm.compact_all().unwrap();
    assert!(lsm.has_scol_index(), "compacted L1 .tsst MUST carry 0xB4 SCOL index");

    // Hot SSD query via SCOL (`C5` pattern!)
    let mut hot_res = lsm
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                trace_id: Some(target_tid),
                ..Default::default()
            },
            EvalScoreGroupBy::Name,
        )
        .unwrap();
    hot_res.sort_by(|a, b| a.group_key.cmp(&b.group_key));
    assert_eq!(hot_res.len(), 4);
    for g in &hot_res {
        let nm = g.group_key.as_ref().unwrap();
        let (ec, es, ep, ef) = expected_target[nm];
        assert_eq!(g.count, ec, "tombstone must be excluded from SCOL for {nm}");
        assert!((g.value_num_sum - es).abs() < 1e-6);
        assert_eq!(g.pass_count, ep);
        assert_eq!(g.fail_count, ef);
    }

    // Filtered by span_id + project_id + HourBucket via SCOL
    let sid_res = lsm
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                trace_id: Some(target_tid),
                span_id: Some(target_sid),
                project_id: Some("proj_a".into()),
                ..Default::default()
            },
            EvalScoreGroupBy::None,
        )
        .unwrap();
    assert_eq!(sid_res[0].count, 1);

    let hr_res = lsm
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                trace_id: Some(target_tid),
                ..Default::default()
            },
            EvalScoreGroupBy::HourBucket,
        )
        .unwrap();
    assert_eq!(hr_res.len(), 4);
    assert_eq!(hr_res.iter().map(|g| g.count).sum::<u64>(), 4_499);

    // Upload the L1 .tsst to CountingObjectStore and open cold remote EvalLsmStore!
    let store = Arc::new(CountingObjectStore::new(&obj_dir));
    let store_dyn: Arc<dyn ObjectStore> = store.clone();
    let uploaded = lsm
        .upload_local_ssts_to_object_store(&store_dyn, "scol_ns")
        .unwrap();
    let sst_file_size: u64 = uploaded.iter().map(|(e, _)| e.file_size_bytes).sum();
    let entries_manifest: Vec<_> = uploaded.into_iter().map(|(e, _)| e).collect();
    assert!(!entries_manifest.is_empty());

    let cold_dir = temp_dir("p4_scol_cold_local");
    let mut cold_lsm = EvalLsmStore::open(&cold_dir, 4 * 1024 * 1024).unwrap();
    cold_lsm
        .mount_remote_ssts(&entries_manifest, store_dyn)
        .unwrap();
    assert!(cold_lsm.has_scol_index(), "remote cold SST must parse 0xB4 SCOL dir");

    store.reset();
    let mut cold_res = cold_lsm
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                trace_id: Some(target_tid),
                ..Default::default()
            },
            EvalScoreGroupBy::Name,
        )
        .unwrap();
    cold_res.sort_by(|a, b| a.group_key.cmp(&b.group_key));
    assert_eq!(cold_res, hot_res, "Cold SCOL must match Hot SSD bit-for-bit!");
    assert!(
        store.range_gets() <= 2,
        "Cold SCOL should fetch in 1 coalesced slab GET, got {}",
        store.range_gets()
    );
    assert!(
        store.range_bytes() * 3 < sst_file_size,
        "Cold SCOL should skip large rationale text: fetched {} vs total .tsst {}",
        store.range_bytes(),
        sst_file_size
    );

    // 2. KMS KeyRing AEAD encryption round-trip over 0xB4 SCOL!
    let enc_dir = temp_dir("p4_scol_aead");
    let kr = KeyRing::new(1, [0x5Au8; 32]);
    let mut enc_lsm =
        EvalLsmStore::open_with_keyring(&enc_dir, 4 * 1024 * 1024, Some(kr.clone())).unwrap();
    for i in 0..500u64 {
        let sc = EvalScore {
            score_id: format!("enc_{i:06}"),
            trace_id: target_tid,
            span_id: None,
            name: eval_names[(i as usize) % 4].to_string(),
            value_num: Some(0.75),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v2".into(),
            rationale: format!("{{\"note\":\"{}\"}}", big_rationale_pad),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: base_ts + i,
            version_ns: base_ts + i,
        };
        enc_lsm.put_score(&sc).unwrap();
    }
    enc_lsm.compact_all().unwrap();
    drop(enc_lsm);

    let enc_reopened =
        EvalLsmStore::open_with_keyring(&enc_dir, 4 * 1024 * 1024, Some(kr)).unwrap();
    assert!(enc_reopened.has_scol_index());
    let enc_res = enc_reopened
        .aggregate_scores_filtered(
            &EvalScoreFilter {
                trace_id: Some(target_tid),
                ..Default::default()
            },
            EvalScoreGroupBy::Name,
        )
        .unwrap();
    assert_eq!(enc_res.iter().map(|g| g.count).sum::<u64>(), 500);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&obj_dir);
    let _ = fs::remove_dir_all(&cold_dir);
    let _ = fs::remove_dir_all(&enc_dir);
}

#[test]
fn test_5_tenant_partitioned_compaction_sa02_footer_granules_and_zero_fp_pruning() {
    let dir = temp_dir("p5_tenant_compact");
    let obj_dir = temp_dir("p5_tenant_obj");

    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Ingest 8 fragmented segments with ALL 4 projects interleaved!
    let projects = ["proj_alpha", "proj_beta", "proj_gamma", "proj_elephant"];
    let mut expected_counts: HashMap<&str, u64> = HashMap::new();
    for seg_i in 0..8u64 {
        let mut batch = Vec::new();
        for (p_idx, &pid) in projects.iter().enumerate() {
            let reps = if pid == "proj_elephant" { 80 } else { 30 };
            for r in 0..reps {
                let tid = TraceId::new_random();
                let mut sp = make_span(
                    tid,
                    SpanId::new_random(),
                    None,
                    SpanKind::Llm,
                    1_700_000_000_000_000_000 + seg_i * 10_000 + r,
                    2_000_000,
                    0.05,
                    &format!("u_{p_idx}_{r}"),
                    vec![
                        ("project_id", JsonValue::String(pid.into())),
                        ("org_id", JsonValue::String(format!("org_{p_idx}"))),
                        ("workspace_id", JsonValue::String(format!("ws_{p_idx}"))),
                        ("customer_id", JsonValue::String(format!("cust_{p_idx}"))),
                        ("metric.val", JsonValue::Float((r as f64) * 1.5)),
                        ("extra.pad", JsonValue::String("X".repeat(250))),
                    ],
                );
                sp.output_text = format!("output_seg{seg_i}_proj{p_idx}_{r}");
                batch.push(sp);
                *expected_counts.entry(pid).or_insert(0) += 1;
            }
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Before tenant compaction, `proj_elephant` is smeared across all 8 segments!
    let before = db
        .query("SELECT count() FROM spans WHERE project_id = 'proj_elephant'")
        .unwrap();
    assert_eq!(before.rows[0][0], JsonValue::Int(640));
    assert_eq!(before.segments_scanned, 8);

    // Run tenant-partitioned compaction!
    let (segs_in, _) = db.compact_tenant_partitioned(16_384).unwrap();
    assert_eq!(segs_in, 8);

    // Verify 100% exact counts for EVERY project AND exact zero-FP pruning!
    for &pid in &projects {
        let r = db
            .query(&format!("SELECT count() FROM spans WHERE project_id = '{pid}'"))
            .unwrap();
        assert_eq!(r.rows[0][0], JsonValue::Int(expected_counts[pid] as i64));
    }

    // Check newly written compacted `.tseg` carries `sa02_dir`, `granule_marks`, and `exact_projects`!
    let mut seg_paths = Vec::new();
    for entry in fs::read_dir(dir.join("segments")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|s| s.to_str()) == Some("tseg") {
            seg_paths.push(p);
        }
    }
    assert!(!seg_paths.is_empty());
    let first_seg = ColumnarSegment::open(&seg_paths[0]).unwrap();
    assert!(first_seg.has_sa02_dir(), "compacted .tseg must carry sa02_dir");
    assert!(
        first_seg.has_granule_marks(),
        "compacted .tseg must carry granule_marks"
    );
    let marks = first_seg.read_granule_marks().unwrap().unwrap();
    assert!(!marks.is_empty());
    assert!(first_seg.zonemap.exact_projects.is_some());

    // Upload segment to CountingObjectStore and verify remote open coalesces `zonemap + sa02_dir`
    // into ONE GET (3 total GETs: tail + footer + coalesced zonemap+sa02_dir) and loads `sa02_dir`!
    let store = Arc::new(CountingObjectStore::new(&obj_dir));
    let raw_bytes = fs::read(&seg_paths[0]).unwrap();
    let rkey = "segments/seg_test.tseg".to_string();
    store.put(&rkey, &raw_bytes).unwrap();
    store.reset();
    let remote_seg = ColumnarSegment::open_remote(
        dir.join("segments/nonexistent_placeholder.tseg"),
        rkey,
        raw_bytes.len() as u64,
        store.clone(),
        None,
    )
    .unwrap();
    assert!(remote_seg.has_sa02_dir());
    assert_eq!(
        store.range_gets(),
        3,
        "remote open must coalesce zonemap + sa02_dir into 1 GET (tail + footer + zm+sa02_dir = 3)"
    );

    // Integrity scrub must pass with 0 corruptions!
    drop(db);
    let scrub = scrub_directory_with_keyring(&dir, None);
    assert!(
        scrub.corruptions_found.is_empty(),
        "scrub found corruptions: {:?}",
        scrub.corruptions_found
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&obj_dir);
}

#[test]
fn test_6_spill_to_disk_external_sort_end_to_end() {
    let dir = temp_dir("p6_spill_e2e");

    // Ingest 600 distinct users so `GROUP BY end_user_id ORDER BY total_cost DESC` triggers spill!
    let mut base_cfg = DbConfig::new(&dir);
    base_cfg.enable_query_cache = false;
    {
        let db = TrajectDb::open(base_cfg.clone()).unwrap();
        let mut batch = Vec::new();
        for i in 0..1_200u64 {
            let uid = format!("user_{:04}", i % 600);
            batch.push(make_span(
                TraceId::new_random(),
                SpanId::new_random(),
                None,
                SpanKind::Llm,
                1_700_000_000_000_000_000 + i,
                1_000_000,
                ((i * 37) % 1_000) as f64 / 100.0,
                &uid,
                vec![("project_id", JsonValue::String("proj_spill".into()))],
            ));
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    let sql = "SELECT end_user_id, count() AS cnt, sum(cost) AS total_cost \
               FROM spans WHERE project_id = 'proj_spill' \
               GROUP BY end_user_id ORDER BY total_cost DESC, end_user_id ASC LIMIT 25 OFFSET 5";

    let db_ram = TrajectDb::open(base_cfg.clone()).unwrap();
    let ram_res = db_ram.query(sql).unwrap();
    drop(db_ram);

    let mut spill_cfg = base_cfg;
    spill_cfg.query_spill_threshold_bytes = Some(16 * 1024); // Force external merge sort spill!
    let db_spill = TrajectDb::open(spill_cfg).unwrap();
    let spill_res = db_spill.query(sql).unwrap();

    assert_eq!(spill_res.rows.len(), 25);
    assert_eq!(
        spill_res.rows, ram_res.rows,
        "Spill-to-disk external ORDER BY must match in-RAM sort 100% identically!"
    );

    // Verify RAII cleanup removed per-query `.spill/q_*` temp directories cleanly!
    let spill_root = dir.join(".spill");
    if spill_root.exists() {
        let remaining: Vec<_> = fs::read_dir(&spill_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(
            remaining.is_empty(),
            "RAII Drop must clean all spill dirs, found {:?}",
            remaining
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_7_automatic_transparent_mv_query_rewrite_rollups_and_freshness_guards() {
    use trajectdb::storage::materialized_views::{
        MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
        TimeBucketGranularity,
    };

    let dir = temp_dir("p7_transparent_mv_rewrite");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Register an hourly incremental MV BEFORE ingesting spans (0 existing spans -> exact coverage!)
    let mv_def = MaterializedViewDef::new(
        "mv_hourly_kpis",
        MvSourceTable::Spans,
        Some("hourly_kpis_tbl".into()),
        vec![
            MvGroupKey::Column("project_id".into()),
            MvGroupKey::TimeBucket {
                column: "start_time".into(),
                granularity: TimeBucketGranularity::Hour,
                alias: "hr".into(),
            },
        ],
        None,
        vec![
            MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
            MvAggregateSpec::new("sum_cost", MvAggregateFunc::Sum, "cost"),
            MvAggregateSpec::new("avg_lat", MvAggregateFunc::Avg, "latency_ms"),
            MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost"),
            MvAggregateSpec::new("u_traces", MvAggregateFunc::Uniq, "trace_id"),
        ],
    );
    db.mv_catalog().create_mv(mv_def, false).unwrap();

    // Ingest 400 spans across 2 projects, 2 days, 4 hours per day, 40 unique traces!
    let day0_ns = 1_762_041_600_000_000_000u64; // 2025-11-02 00:00:00 UTC (exact day & hour boundary!)
    let mut batch = Vec::new();
    for day in 0..2u64 {
        for hr in 0..4u64 {
            for p_idx in 0..2u64 {
                let proj = if p_idx == 0 { "proj_alpha" } else { "proj_beta" };
                for t in 0..5u64 {
                    let tid = TraceId::new_random();
                    for s in 0..5u64 {
                        let ts = day0_ns + day * 86_400_000_000_000 + hr * 3_600_000_000_000 + s * 1_000_000;
                        let cost = 0.25 * ((t + s + p_idx + 1) as f64);
                        batch.push(make_span(
                            tid,
                            SpanId::new_random(),
                            None,
                            SpanKind::Llm,
                            ts,
                            (10 + s * 5) * 1_000_000,
                            cost,
                            "u1",
                            vec![("project_id", JsonValue::String(proj.into()))],
                        ));
                    }
                }
            }
        }
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    // 1. Exact hourly MV rewrite on standard `FROM spans` SQL (ZERO SQL changes!)
    let q_exact = "SELECT toStartOfHour(start_time) AS bucket, count() AS cnt, \
                   sum(cost) AS total_cost, avg(latency_ms) AS avg_l, uniq(trace_id) AS ut \
                   FROM spans WHERE project_id = 'proj_alpha' \
                   GROUP BY bucket ORDER BY bucket ASC";
    let mv_exact = db.query(q_exact).unwrap();
    assert_eq!(mv_exact.segments_scanned, 0, "MV rewrite must scan 0 segments!");
    assert_eq!(
        mv_exact
            .extra_json
            .as_ref()
            .and_then(|j| j.get("mv_rewrite"))
            .and_then(|v| v.as_str()),
        Some("mv_hourly_kpis")
    );
    assert_eq!(mv_exact.rows.len(), 8);

    // 2. Coarser key + coarser time-bucket roll-up (`toStartOfDay` rolled up from hourly MV!)
    let q_day = "SELECT toStartOfDay(start_time) AS day_b, count() AS cnt, \
                 sum(cost) AS total_cost, max(cost) AS mx, uniq(trace_id) AS ut \
                 FROM spans WHERE project_id = 'proj_alpha' \
                 GROUP BY day_b ORDER BY day_b ASC";
    let mv_day = db.query(q_day).unwrap();
    assert_eq!(mv_day.segments_scanned, 0);
    assert_eq!(mv_day.rows.len(), 2);

    // 3. Global coarser roll-up across projects (`GROUP BY project_id`)
    let q_proj = "SELECT project_id, count() AS cnt, sum(cost) AS total_cost, avg(cost) AS avg_c \
                  FROM spans GROUP BY project_id ORDER BY project_id ASC";
    let mv_proj = db.query(q_proj).unwrap();
    assert_eq!(mv_proj.segments_scanned, 0);
    assert_eq!(mv_proj.rows.len(), 2);

    // 4. Boundary-aligned time-range pushdown hits MV; unaligned time circumvention MV safely!
    let q_aligned = format!(
        "SELECT count() AS cnt, sum(cost) AS tc FROM spans \
         WHERE project_id = 'proj_alpha' AND start_time >= {} AND start_time < {}",
        day0_ns,
        day0_ns + 2 * 3_600_000_000_000
    );
    let mv_aligned = db.query(&q_aligned).unwrap();
    assert_eq!(mv_aligned.segments_scanned, 0);
    assert_eq!(mv_aligned.rows[0][0], JsonValue::Int(50));

    let q_unaligned = format!(
        "SELECT count() AS cnt FROM spans WHERE project_id = 'proj_alpha' AND start_time >= {}",
        day0_ns + 123_000_000_000
    );
    let raw_unaligned = db.query(&q_unaligned).unwrap();
    assert!(
        raw_unaligned.segments_scanned > 0,
        "Unaligned time bound must safely bypass MV rewrite!"
    );

    // 5. Drop MV and verify 100% bit-for-bit parity against raw columnar scan!
    db.mv_catalog().drop_mv("mv_hourly_kpis").unwrap();
    let raw_exact = db.query(q_exact).unwrap();
    let raw_day = db.query(q_day).unwrap();
    let raw_proj = db.query(q_proj).unwrap();
    let raw_aligned = db.query(&q_aligned).unwrap();
    assert!(raw_exact.segments_scanned > 0);
    assert_eq!(mv_exact.rows.len(), raw_exact.rows.len());
    for (mr, rr) in mv_exact.rows.iter().zip(raw_exact.rows.iter()) {
        assert_eq!(mr[0], rr[0]);
        assert_eq!(mr[1], rr[1]);
        assert!((mr[2].as_f64().unwrap() - rr[2].as_f64().unwrap()).abs() < 1e-6);
        assert!((mr[3].as_f64().unwrap() - rr[3].as_f64().unwrap()).abs() < 1e-6);
        assert_eq!(mr[4], rr[4]);
    }
    for (mr, rr) in mv_day.rows.iter().zip(raw_day.rows.iter()) {
        assert_eq!(mr[0], rr[0]);
        assert_eq!(mr[1], rr[1]);
        assert!((mr[2].as_f64().unwrap() - rr[2].as_f64().unwrap()).abs() < 1e-6);
        assert!((mr[3].as_f64().unwrap() - rr[3].as_f64().unwrap()).abs() < 1e-6);
        assert_eq!(mr[4], rr[4]);
    }
    for (mr, rr) in mv_proj.rows.iter().zip(raw_proj.rows.iter()) {
        assert_eq!(mr[0], rr[0]);
        assert_eq!(mr[1], rr[1]);
        assert!((mr[2].as_f64().unwrap() - rr[2].as_f64().unwrap()).abs() < 1e-6);
        assert!((mr[3].as_f64().unwrap() - rr[3].as_f64().unwrap()).abs() < 1e-6);
    }
    assert_eq!(mv_aligned.rows[0][0], raw_aligned.rows[0][0]);
    assert!(
        (mv_aligned.rows[0][1].as_f64().unwrap() - raw_aligned.rows[0][1].as_f64().unwrap()).abs()
            < 1e-6
    );

    // 6. Safety guard: MV created AFTER existing spans WITHOUT POPULATE must NOT unauthorized override queries!
    let unpop_def = MaterializedViewDef::new(
        "mv_unpopulated",
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("project_id".into())],
        None,
        vec![MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*")],
    );
    db.mv_catalog().create_mv(unpop_def, false).unwrap();
    let res_unpop = db
        .query("SELECT project_id, count() FROM spans GROUP BY project_id")
        .unwrap();
    assert!(
        res_unpop.segments_scanned > 0,
        "Unpopulated MV (0 rows != 400 live spans) must safely fall back to raw spans!"
    );

    // 7. Safety guard: DELETE FROM spans invalidates span MV coverage so deleted rows never leak!
    db.query("CREATE MATERIALIZED VIEW mv_pop_guard POPULATE AS SELECT project_id, count() AS cnt FROM spans GROUP BY project_id")
        .unwrap();
    let hit_before_del = db
        .query("SELECT project_id, count() FROM spans GROUP BY project_id")
        .unwrap();
    assert_eq!(
        hit_before_del.segments_scanned, 0,
        "POPULATEd MV must activate transparent rewrite immediately!"
    );
    db.query("DELETE FROM spans WHERE project_id = 'proj_beta'")
        .unwrap();
    let after_del = db
        .query("SELECT project_id, count() FROM spans GROUP BY project_id")
        .unwrap();
    assert!(
        after_del.segments_scanned > 0,
        "DELETE must invalidate span MV coverage so deleted rows never ghost-appear!"
    );
    assert_eq!(after_del.rows.len(), 1);
    assert_eq!(after_del.rows[0][0], JsonValue::String("proj_alpha".into()));
    assert_eq!(after_del.rows[0][1], JsonValue::Int(200));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_8_fsst_dfa_alp_fastlanes_and_merkle_credit_e2e() {
    use trajectdb::codec::compress::CompressionProfile;
    use trajectdb::codec::columnar::{
        decode_f64_column_compressed, encode_f64_column_with_profile, DecodedF64Col,
    };
    use trajectdb::model::span::ChatMessage;
    use trajectdb::query::simd::SimdCmpOp;
    use trajectdb::rl::MerkleRolloutForest;
    use trajectdb::storage::merkle_dag::MerkleDagStore;

    // 1. End-to-end DaMoN '26 FSST Symbol-DFA LIKE/ILIKE over core & shredded FSST columns
    let dir = temp_dir("p8_e2e_innovations");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    let mut batch = Vec::with_capacity(600);
    let mut expected_like_core = 0i64;
    let mut expected_ilike_attr = 0i64;
    let mut expected_not_ilike = 0i64;
    for i in 0..600u64 {
        let user = format!("org_tenant_alpha_user_{:04}_session_suffix_{:02}", i, i % 17);
        let msg_attr = if i % 7 == 0 {
            format!("Pipeline_Stage_{i}_ERR_CODE_42_Retry_Trace_{i}")
        } else if i % 5 == 0 {
            format!("Pipeline_Stage_{i}_SAFE_PASS_Trace_{i}")
        } else {
            format!("Pipeline_Stage_{i}_WARN_TIMEOUT_Trace_{i}")
        };
        if user.contains("user_00") && user.ends_with("suffix_05") {
            expected_like_core += 1;
        }
        if msg_attr.to_ascii_lowercase().contains("err_code_42") {
            expected_ilike_attr += 1;
        }
        if !msg_attr.to_ascii_lowercase().contains("safe_pass") {
            expected_not_ilike += 1;
        }
        batch.push(make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            None,
            SpanKind::Llm,
            1_700_000_000_000_000_000 + i * 1_000_000,
            10_000_000,
            0.00125 * ((i % 40) + 1) as f64,
            &user,
            vec![
                ("project_id", JsonValue::String("proj_dfa".into())),
                ("diag.summary", JsonValue::String(msg_attr)),
            ],
        ));
    }
    db.ingest_spans(batch).unwrap();
    db.flush().unwrap();

    let r1 = db
        .query("SELECT count() FROM spans WHERE project_id = 'proj_dfa' AND end_user_id LIKE '%user_00%suffix_05'")
        .unwrap();
    assert_eq!(r1.rows[0][0], JsonValue::Int(expected_like_core));

    let r2 = db
        .query("SELECT count() FROM spans WHERE project_id = 'proj_dfa' AND attributes->'diag.summary' ILIKE '%err_code_42%'")
        .unwrap();
    assert_eq!(r2.rows[0][0], JsonValue::Int(expected_ilike_attr));

    let r3 = db
        .query("SELECT count() FROM spans WHERE project_id = 'proj_dfa' AND attributes->'diag.summary' NOT ILIKE '%safe_pass%'")
        .unwrap();
    assert_eq!(r3.rows[0][0], JsonValue::Int(expected_not_ilike));

    // 2. SIGMOD '24 ALP Compressed-Domain f64 predicate + drift-free i128 aggregation parity
    let mut decimals: Vec<f64> = (0..1024u64)
        .map(|i| (1000 + (i.wrapping_mul(37) % 1000)) as f64 / 100.0)
        .collect();
    decimals[17] = f64::NAN;
    decimals[99] = -0.0;
    let enc = encode_f64_column_with_profile(&decimals, CompressionProfile::Fast);
    let col = decode_f64_column_compressed(&enc).unwrap();
    assert!(matches!(col, DecodedF64Col::Alp(_)), "decimal telemetry must stay ALP-compressed");
    let mut gt_mask = vec![0u64; decimals.len().div_ceil(64)];
    col.eval_cmp_mask(SimdCmpOp::Gt, 15.05, &mut gt_mask);
    let mut expected_gt = 0u64;
    let mut expected_sum = 0.0f64;
    for (i, &v) in decimals.iter().enumerate() {
        let bit = (gt_mask[i >> 6] >> (i & 63)) & 1 == 1;
        assert_eq!(bit, v > 15.05, "ALP compressed cmp mismatch at row {i}");
        if bit {
            expected_gt += 1;
            expected_sum += v;
        }
    }
    let (acnt, asum, amin, amax) = col.agg_masked(Some(&gt_mask));
    assert_eq!(acnt, expected_gt);
    assert!((asum - expected_sum).abs() < 1e-6);
    assert!(amin > 15.05 && amax >= amin);

    // 3. Production #3A: Zero-Decompression MerkleRolloutForest + DAG-Memoized Fleet Search
    let mdir = temp_dir("p8_merkle_forest");
    let mut merkle = MerkleDagStore::open(&mdir).unwrap();
    let shared_sys = ChatMessage::new("system", "You are a production robotics safety planner with shared prompt schema v9.");
    let shared_usr = ChatMessage::new("user", "Inspect joint torque telemetry and plan safe trajectory.");
    let win_step = ChatMessage::new("assistant", "Tool call: apply_torque_clamp(limit=45.0) -> SAFE_CONVERGED");
    let lose_step = ChatMessage::new("assistant", "Tool call: ignore_torque_warning() -> EMERGENCY_FAULT_99");

    let mut rollouts = Vec::new();
    let mut dag_heads = Vec::new();
    for i in 0..40u64 {
        let tid = TraceId::new_random();
        let is_win = i < 20;
        let leaf = ChatMessage::new(
            "assistant",
            if is_win {
                format!("final_success_rollout_{i}")
            } else {
                format!("final_failure_rollout_{i}")
            },
        );
        let msgs = vec![
            shared_sys.clone(),
            shared_usr.clone(),
            if is_win { win_step.clone() } else { lose_step.clone() },
            leaf,
        ];
        let head = merkle.intern_messages(&msgs).unwrap().0.unwrap();
        rollouts.push((tid, head, if is_win { 1.0 } else { 0.0 }));
        dag_heads.push((tid, head));
    }
    let handle = merkle.read_handle();
    let reads_before = handle.chunk_reads();
    let forest = MerkleRolloutForest::build(&rollouts, &handle).unwrap();
    assert_eq!(
        handle.chunk_reads(),
        reads_before,
        "MerkleRolloutForest::build must perform ZERO payload chunk decompressions!"
    );
    assert!(forest.kv_cache.cache_hit_ratio > 0.50);
    assert!(forest.estimated_savings_usd(3.0, 0.30) > 0.0);
    let top_divs = forest.top_divergence_nodes(3);
    assert!(!top_divs.is_empty());
    assert!(
        top_divs[0].delta_v.abs() >= 0.45,
        "Top fork advantage should clearly pinpoint win/fail split: {:?}",
        top_divs[0]
    );
    let hydrated = forest
        .hydrate_divergence_step(&handle, top_divs[0].node_hash)
        .unwrap()
        .unwrap();
    assert!(
        hydrated.contains("apply_torque_clamp") || hydrated.contains("ignore_torque_warning")
    );

    let (hits, stats) = handle
        .search_dag_heads_ascii_ci(&dag_heads, b"emergency_fault_99")
        .unwrap();
    assert_eq!(hits.len(), 20);
    assert!(
        stats.duplicate_chunks_skipped > stats.unique_chunks_scanned,
        "DAG-memoized fleet search must skip duplicate shared prefix chunks: {stats:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&mdir);
}

#[test]
fn test_9_adversarial_security_aead_rls_mv_retraction_fst_and_spill_guards() {
    use trajectdb::storage::materialized_views::{
        MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
    };

    let dir = temp_dir("p9_adversarial_guards");
    let kr = KeyRing::new(1, [0xA7u8; 32]);
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.key_ring = Some(kr.clone());
    cfg.query_spill_threshold_bytes = Some(16 * 1024);

    // 1. KMS AEAD over GranuleMarks + sa02_dir + exact_projects `""` + FstVerifiedCache soundness + Spill LIMIT 0
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        let mut batch = Vec::new();
        for i in 0..300u64 {
            let pid = if i == 0 { "" } else { "proj_sec" };
            let mut sp = make_span(
                TraceId::new_random(),
                SpanId::new_random(),
                None,
                SpanKind::Llm,
                1_700_000_000_000_000_000 + i * 1_000_000,
                5_000_000,
                0.25 * (i % 10 + 1) as f64,
                &format!("u_{:03}", i),
                vec![("project_id", JsonValue::String(pid.into()))],
            );
            // Only i == 5 has "alpha" in `output_text`; i == 6 has "alpha" ONLY in `name` (must NOT match positionCaseInsensitive(output, 'alpha')!)
            if i == 5 {
                sp.output_text = "matched alpha xy token in output".into();
            } else if i == 6 {
                sp.name = "alpha_span_name".into();
                sp.output_text = "no match in output".into();
            } else if i == 7 {
                sp.output_text = "alpha without second needle".into();
            }
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();

        // exact_projects `""` must NEVER false-prune!
        let empty_p = db
            .query("SELECT count() FROM spans WHERE project_id = ''")
            .unwrap();
        assert_eq!(empty_p.rows[0][0], JsonValue::Int(1));

        // P0 #1 FstVerifiedCache soundness: PositionCiOr(output, 'alpha') must NOT return row 6 (`name` only)!
        let pos_out = db
            .query("SELECT count() FROM spans WHERE positionCaseInsensitive(output, 'alpha') > 0")
            .unwrap();
        assert_eq!(pos_out.rows[0][0], JsonValue::Int(2)); // rows 5 and 7 ONLY!

        // P0 #1 multi-needle SEARCH_TEXT('alpha') AND SEARCH_TEXT('xy') must check BOTH needles!
        let multi_st = db
            .query("SELECT count() FROM spans WHERE SEARCH_TEXT('alpha') AND SEARCH_TEXT('xy')")
            .unwrap();
        assert_eq!(multi_st.rows[0][0], JsonValue::Int(1)); // row 5 ONLY!

        // P0 #2 Spill LIMIT 0 under KMS AEAD must return exactly 0 rows (never 1!)
        let lim0 = db
            .query("SELECT end_user_id, sum(cost) AS tc FROM spans GROUP BY end_user_id ORDER BY tc DESC LIMIT 0")
            .unwrap();
        assert_eq!(lim0.rows.len(), 0);

        // Dashed-UUID 0xB4 SCOL + compact_scores_only()
        let dashed_tid_str = "ab07f52c-1a4a-41c6-a2fe-57e1ba2c3fce";
        let (parsed_tid, raw_tid) = TraceId::parse_lossless(dashed_tid_str);
        assert_eq!(raw_tid.as_deref(), Some(dashed_tid_str));
        let mut scores = Vec::new();
        for s in 0..40u64 {
            let mut sc = EvalScore {
                score_id: format!("sc_{s:03}"),
                trace_id: parsed_tid,
                span_id: None,
                name: if s % 2 == 0 { "hallucination".into() } else { "faithfulness".into() },
                value_num: Some(0.5),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v2".into(),
                rationale: "{\"project_id\":\"proj_sec\"}".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_000_000_000 + s,
                version_ns: 1_700_000_000_000_000_000 + s,
            };
            sc.set_raw_ids(Some(dashed_tid_str), None);
            scores.push(sc);
        }
        db.ingest_scores_as_role(scores, None).unwrap();
        let compacted_ssts = db.compact_scores_only().unwrap();
        assert!(compacted_ssts >= 1);
        let sc_res = db
            .query(&format!(
                "SELECT name, count() AS cnt FROM scores WHERE trace_id = '{dashed_tid_str}' GROUP BY name ORDER BY name ASC"
            ))
            .unwrap();
        assert_eq!(sc_res.rows.len(), 2);
        assert_eq!(sc_res.rows[0][1], JsonValue::Int(20));
        assert_eq!(sc_res.rows[1][1], JsonValue::Int(20));
    }

    // 2. MV retraction persistence across DB restart (has_retraction must stay true after reopen!)
    let mv_dir = temp_dir("p9_mv_retract_restart");
    let mut mv_cfg = DbConfig::new(&mv_dir);
    mv_cfg.enable_query_cache = false;
    let tid_upd = TraceId::new_random();
    let sid_upd = SpanId::new_random();
    {
        let db = TrajectDb::open(mv_cfg.clone()).unwrap();
        let mv_def = MaterializedViewDef::new(
            "mv_retract_test",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("project_id".into())],
            None,
            vec![
                MvAggregateSpec::new("cnt", MvAggregateFunc::Count, "*"),
                MvAggregateSpec::new("sc", MvAggregateFunc::Sum, "cost"),
                MvAggregateSpec::new("mx", MvAggregateFunc::Max, "cost"),
            ],
        );
        db.mv_catalog().create_mv(mv_def, false).unwrap();

        let mut sp1 = make_span(
            tid_upd,
            sid_upd,
            None,
            SpanKind::Llm,
            1_700_000_000_000_000_000,
            1_000_000,
            100.0,
            "u1",
            vec![("project_id", JsonValue::String("p1".into()))],
        );
        sp1.attributes.insert("_version".into(), JsonValue::Int(1));
        db.ingest_spans(vec![sp1]).unwrap();

        // Higher-version LWW update lowers cost from 100.0 -> 5.0 (triggers retraction!)
        let mut sp2 = make_span(
            tid_upd,
            sid_upd,
            None,
            SpanKind::Llm,
            1_700_000_000_000_000_000,
            1_000_000,
            5.0,
            "u1",
            vec![("project_id", JsonValue::String("p1".into()))],
        );
        sp2.attributes.insert("_version".into(), JsonValue::Int(2));
        db.ingest_spans(vec![sp2]).unwrap();
        db.flush().unwrap();
    }
    // Reopen DB from disk: MAX(cost) MUST return 5.0 (NOT stale retracted 100.0 from MV!)
    {
        let db = TrajectDb::open(mv_cfg).unwrap();
        let res = db
            .query("SELECT project_id, max(cost) AS mx FROM spans GROUP BY project_id")
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert!(
            (res.rows[0][1].as_f64().unwrap() - 5.0).abs() < 1e-6,
            "After restart, persisted has_retraction must prevent serving stale MAX=100.0, got {:?}",
            res.rows
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&mv_dir);
}
