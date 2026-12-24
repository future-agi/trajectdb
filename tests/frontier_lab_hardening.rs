use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::raft::{AppendEntriesReq, RaftNode, RequestVoteResp};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::parquet::verify_parquet_envelope;
use trajectdb::crypto::aead;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::eval::diff::{collect_experiment_traces, diff_experiments, diff_trajectories};
use trajectdb::eval::stats::{holm_bonferroni_adjust, paired_t_test};
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::eval::{DatasetItem, DatasetSnapshot, EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::{PolicyGeneration, RlSignal};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::multimodal::{MediaTrack, VoiceSession};
use trajectdb::security::{bind_prepared_params, hash_api_key, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let payload = body.unwrap_or("");
    let auth = api_key
        .map(|k| format!("X-API-Key: {k}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    let hdr = String::from_utf8_lossy(&resp[..split]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = if split + 4 <= resp.len() {
        &resp[split + 4..]
    } else {
        &[]
    };
    let b = if hdr
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut rest = raw_body;
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap_or("0").trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 || sz > rest.len() {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = if rest.len() >= sz + 2 {
                &rest[sz + 2..]
            } else {
                &[]
            };
        }
        out
    } else {
        raw_body.to_vec()
    };
    (status, b)
}

#[test]
fn test_frontier_rlvr_parquet_contamination_and_eval_integrity() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_frontier_rlvr_{}",
        SpanId::new_random().to_hex()
    ));
    let db = TrajectDb::open_path(&base).unwrap();
    let now = now_unix_nanos();

    // 1. Register benchmark dataset with a held-out math item
    let bench_item = DatasetItem {
        item_id: "aime_2026_q1".into(),
        input: Some(JsonValue::String(
            "Find the sum of all positive integers n such that n squared plus twelve n minus two hundred is prime".into(),
        )),
        expected: Some(JsonValue::String("42".into())),
        source_trace_id: None,
        source_span_id: None,
        metadata: BTreeMap::new(),
        tags: vec!["held_out".into()],
    };
    db.put_dataset(DatasetSnapshot {
        name: "aime_heldout".into(),
        version: 1,
        parent_version: None,
        description: "Held-out math benchmark".into(),
        items: vec![bench_item],
        created_ns: now,
    })
    .unwrap();

    db.put_generation(PolicyGeneration {
        generation_id: "gen_rlvr_1".into(),
        parent_generation_id: None,
        model_name: "frontier-reasoner-v1".into(),
        policy_weights_sha: "sha_v1".into(),
        training_method: "GRPO".into(),
        training_dataset_ref: "ds_rlvr".into(),
        notes: "frontier rlvr run".into(),
        created_ns: now,
    })
    .unwrap();

    let shared_prompt = vec![
        ChatMessage::new("system", "You are a rigorous verifier-backed math solver."),
        ChatMessage::new("user", "Prove that the square root of 2 is irrational."),
    ];

    // Trace A (verified winner, policy_version = 10)
    let tid_win = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid_win,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "frontier-reasoner-v1".into(),
        generation_id: "gen_rlvr_1".into(),
        rollout_group_id: "math_grp_1".into(),
        input_messages: shared_prompt.clone(),
        output_text: "Assume sqrt(2) = p/q in lowest terms; then 2q^2 = p^2, contradiction.".into(),
        cost_usd: 0.01,
        start_ns: now,
        end_ns: now + 50_000_000,
        status: SpanStatus::Ok,
        ..Span::default()
    })
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_win".into(),
        trace_id: tid_win,
        rollout_group_id: "math_grp_1".into(),
        generation_id: "gen_rlvr_1".into(),
        policy_version: 10,
        outcome_reward: Some(1.0),
        verifier: "lean4_checker".into(),
        verifier_passed: Some(true),
        logprob_sum: Some(-18.4),
        ref_logprob_sum: Some(-18.1),
        token_ids: vec![101, 202, 303, 404, 505],
        sampler_logprobs: vec![-0.1, -0.2, -0.15, -0.05, -0.1],
        ref_logprobs: vec![-0.12, -0.19, -0.16, -0.06, -0.11],
        loss_mask: vec![0, 0, 1, 1, 1],
        prm_token_scores: vec![0.9, 0.95, 1.0],
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    // Trace B (verified loser, SAME policy_version = 10 & SAME prompt prefix -> valid DPO + GRPO!)
    let tid_lose = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid_lose,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "frontier-reasoner-v1".into(),
        generation_id: "gen_rlvr_1".into(),
        rollout_group_id: "math_grp_1".into(),
        input_messages: shared_prompt.clone(),
        output_text: "It is rational because 1.414 is a decimal.".into(),
        cost_usd: 0.01,
        start_ns: now,
        end_ns: now + 50_000_000,
        status: SpanStatus::Ok,
        ..Span::default()
    })
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_lose".into(),
        trace_id: tid_lose,
        rollout_group_id: "math_grp_1".into(),
        generation_id: "gen_rlvr_1".into(),
        policy_version: 10,
        outcome_reward: Some(0.0),
        verifier: "lean4_checker".into(),
        verifier_passed: Some(false),
        logprob_sum: Some(-21.0),
        ref_logprob_sum: Some(-20.2),
        token_ids: vec![101, 202, 888, 999],
        sampler_logprobs: vec![-0.1, -0.2, -1.5, -2.0],
        ref_logprobs: vec![-0.12, -0.19, -1.4, -1.9],
        loss_mask: vec![0, 0, 1, 1],
        prm_token_scores: vec![0.1, 0.0],
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    // Trace C (UNLABELLED OK trace -> MUST NOT fabricate reward = 1.0!)
    let tid_unlabelled = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid_unlabelled,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "frontier-reasoner-v1".into(),
        generation_id: "gen_rlvr_1".into(),
        rollout_group_id: "math_grp_1".into(),
        input_messages: shared_prompt.clone(),
        output_text: "Unverified rollout output.".into(),
        start_ns: now,
        end_ns: now + 50_000_000,
        status: SpanStatus::Ok,
        ..Span::default()
    })
    .unwrap();

    // Trace D (STALE policy_version = 5 -> MUST stay isolated from policy_version = 10!)
    let tid_stale = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid_stale,
        span_id: SpanId::new_random(),
        name: "solve".into(),
        kind: SpanKind::Llm,
        model: "frontier-reasoner-v1".into(),
        generation_id: "gen_rlvr_1".into(),
        rollout_group_id: "math_grp_1".into(),
        input_messages: shared_prompt,
        output_text: "Old policy rollout.".into(),
        start_ns: now,
        end_ns: now + 50_000_000,
        status: SpanStatus::Ok,
        ..Span::default()
    })
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_stale".into(),
        trace_id: tid_stale,
        rollout_group_id: "math_grp_1".into(),
        generation_id: "gen_rlvr_1".into(),
        policy_version: 5,
        outcome_reward: Some(1.0),
        verifier: "lean4_checker".into(),
        verifier_passed: Some(true),
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    // Trace E (CONTAMINATED trace leaking held-out benchmark question + canary!)
    let tid_contam = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: tid_contam,
        span_id: SpanId::new_random(),
        name: "solve_leaked".into(),
        kind: SpanKind::Llm,
        model: "frontier-reasoner-v1".into(),
        generation_id: "gen_rlvr_1".into(),
        rollout_group_id: "contam_grp".into(),
        input_messages: vec![ChatMessage::new(
            "user",
            "Find the sum of all positive integers n such that n squared plus twelve n minus two hundred is prime CANARY_BIGLAB_991",
        )],
        output_text: "42".into(),
        start_ns: now,
        end_ns: now + 50_000_000,
        status: SpanStatus::Ok,
        ..Span::default()
    })
    .unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_contam".into(),
        trace_id: tid_contam,
        rollout_group_id: "contam_grp".into(),
        generation_id: "gen_rlvr_1".into(),
        policy_version: 10,
        outcome_reward: Some(1.0),
        verifier: "exact_match".into(),
        verifier_passed: Some(true),
        created_ns: now,
        ..RlSignal::default()
    })
    .unwrap();

    // Verify GRPO isolates policy_version and excludes unlabelled trace!
    let grpo = db.mine_grpo_groups(0.05).unwrap();
    assert_eq!(grpo.len(), 1, "only policy_version=10 has >= 2 verified rollouts");
    assert_eq!(grpo[0].policy_version, 10);
    assert_eq!(grpo[0].rollouts.len(), 2);
    assert!(grpo[0]
        .rollouts
        .iter()
        .all(|r| r.trace_id != tid_unlabelled && r.trace_id != tid_stale));

    // Verify DPO mines verified shared-prefix pair with full token_ids & un-truncated output
    let dpo = db.mine_dpo_pairs(0.5).unwrap();
    assert_eq!(dpo.len(), 1);
    assert!(dpo[0].shared_prefix_hash.is_some());
    assert_eq!(dpo[0].chosen_token_ids, vec![101, 202, 303, 404, 505]);
    assert_eq!(dpo[0].rejected_token_ids, vec![101, 202, 888, 999]);

    // Verify contamination check catches Trace E and NOT Trace A
    let hits = db
        .check_dataset_contamination("aime_heldout", 0.35, &["CANARY_BIGLAB_991".into()])
        .unwrap();
    assert!(
        hits.iter().any(|h| h.candidate_id == tid_contam.to_hex()),
        "must detect contaminated benchmark trace"
    );
    assert!(
        !hits.iter().any(|h| h.candidate_id == tid_win.to_hex()),
        "clean trace must not be falsely flagged"
    );

    // Export clean SFT Parquet with min_policy_version=10 + contamination exclusion enabled!
    let pq_path = base.join("sft_clean.parquet");
    let pq_rep = db
        .export_rl_to_parquet(
            "sft",
            &pq_path,
            Some(10),
            Some("aime_heldout"),
            0.35,
            &["CANARY_BIGLAB_991".into()],
        )
        .unwrap();
    // Trace E contaminated -> excluded; Trace C unlabelled -> excluded; Trace D stale (v5 < 10) -> excluded; ONLY Trace A survives!
    assert_eq!(pq_rep.num_rows, 1);
    let raw_pq = fs::read(&pq_path).unwrap();
    let footer_len = verify_parquet_envelope(&raw_pq).unwrap();
    assert!(footer_len > 40);

    // 2. Verify multi-sample pass@k Experiment Diff + paired t-test + Holm-Bonferroni + CI gate
    db.put_experiment(Experiment {
        experiment_id: "exp_base".into(),
        name: "Baseline".into(),
        dataset_name: "aime_heldout".into(),
        dataset_version: 1,
        agent_name: "math_agent".into(),
        agent_version: "v1".into(),
        model: "m1".into(),
        prompt_hash: "p1".into(),
        config: BTreeMap::new(),
        created_ns: now,
    })
    .unwrap();
    db.put_experiment(Experiment {
        experiment_id: "exp_cand".into(),
        name: "Candidate".into(),
        dataset_name: "aime_heldout".into(),
        dataset_version: 1,
        agent_name: "math_agent".into(),
        agent_version: "v2".into(),
        model: "m2".into(),
        prompt_hash: "p2".into(),
        config: BTreeMap::new(),
        created_ns: now,
    })
    .unwrap();

    // 8 dataset items x 3 samples each per experiment (candidate regresses from 0.93 -> 0.17)
    let mut all_spans = Vec::new();
    let mut all_scores = Vec::new();
    for item_i in 0..8 {
        for sample_k in 0..3 {
            let tb = TraceId::new_random();
            all_spans.push(Span {
                trace_id: tb,
                span_id: SpanId::new_random(),
                name: "eval".into(),
                kind: SpanKind::Llm,
                model: "m1".into(),
                experiment_id: "exp_base".into(),
                dataset_item_id: format!("item_{item_i}"),
                start_ns: now,
                end_ns: now + 10_000_000,
                status: SpanStatus::Ok,
                ..Span::default()
            });
            all_scores.push(EvalScore {
                score_id: format!("sb_{item_i}_{sample_k}"),
                trace_id: tb,
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(if sample_k < 2 {
                    1.0 - (item_i as f64) * 0.01
                } else {
                    0.8 - (item_i as f64) * 0.01
                }),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: "exp_base".into(),
                dataset_item_id: format!("item_{item_i}"),
                created_ns: now,
                version_ns: now,
            });

            let tc = TraceId::new_random();
            all_spans.push(Span {
                trace_id: tc,
                span_id: SpanId::new_random(),
                name: "eval".into(),
                kind: SpanKind::Llm,
                model: "m2".into(),
                experiment_id: "exp_cand".into(),
                dataset_item_id: format!("item_{item_i}"),
                start_ns: now,
                end_ns: now + 10_000_000,
                status: SpanStatus::Ok,
                ..Span::default()
            });
            all_scores.push(EvalScore {
                score_id: format!("sc_{item_i}_{sample_k}"),
                trace_id: tc,
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(if sample_k == 0 {
                    0.3 + (item_i as f64) * 0.01
                } else {
                    0.1 + (item_i as f64) * 0.01
                }),
                value_bool: Some(false),
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: "exp_cand".into(),
                dataset_item_id: format!("item_{item_i}"),
                created_ns: now,
                version_ns: now,
            });
        }
    }
    let traces_a = collect_experiment_traces("exp_base", "accuracy", &all_spans, &all_scores);
    let traces_b = collect_experiment_traces("exp_cand", "accuracy", &all_spans, &all_scores);
    let diff = diff_experiments("exp_base", "exp_cand", "accuracy", &traces_a, &traces_b);
    assert_eq!(diff.paired_items, 8);
    assert_eq!(
        diff.exp_a.trace_count, 24,
        "must preserve all k=3 samples x 8 items!"
    );
    assert_eq!(diff.exp_b.trace_count, 24);
    assert!(diff.paired_t.p_value < 0.001);
    assert!(
        diff.ci_regression_gate(0.05, 0.05).is_err(),
        "statistically significant drop MUST fail CI regression gate!"
    );

    let pt = paired_t_test(
        &[0.9, 0.85, 0.92, 0.88, 0.91],
        &[0.4, 0.35, 0.45, 0.38, 0.42],
    );
    assert!(pt.p_value < 0.001);
    let holm = holm_bonferroni_adjust(&[0.01, 0.04, 0.03]);
    assert!((holm[0] - 0.03).abs() < 1e-9);
    assert!((holm[2] - 0.06).abs() < 1e-9);

    // 3. Verify large-trace linear-memory trajectory diff fallback (600 x 600 = 360k > 200k)
    let ta = TraceId::new_random();
    let tb = TraceId::new_random();
    let mut sa_vec = Vec::with_capacity(600);
    let mut sb_vec = Vec::with_capacity(600);
    for i in 0..600u32 {
        sa_vec.push(Span {
            trace_id: ta,
            span_id: SpanId::new_random(),
            name: format!("step_{i}"),
            kind: SpanKind::Tool,
            tool_name: format!("tool_{}", i % 10),
            step_index: i,
            start_ns: now + (i as u64) * 1000,
            end_ns: now + (i as u64) * 1000 + 500,
            status: SpanStatus::Ok,
            ..Span::default()
        });
        sb_vec.push(Span {
            trace_id: tb,
            span_id: SpanId::new_random(),
            name: format!("step_{i}"),
            kind: SpanKind::Tool,
            tool_name: if i == 300 {
                "diverged_tool".into()
            } else {
                format!("tool_{}", i % 10)
            },
            step_index: i,
            start_ns: now + (i as u64) * 1000,
            end_ns: now + (i as u64) * 1000 + 500,
            status: SpanStatus::Ok,
            ..Span::default()
        });
    }
    let tdiff = diff_trajectories(ta, sa_vec, tb, sb_vec);
    assert_eq!(tdiff.first_divergence_step, Some(300));
    assert!(tdiff.lcs_similarity > 0.99);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_frontier_raft_safety_security_auth_aead_and_pgwire() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_frontier_sec_{}",
        SpanId::new_random().to_hex()
    ));

    // 1. Raft safety invariants (same-term step_down preserves voted_for, duplicate vote dedup, stale-tail commit cap)
    let raft_dir = base.join("raft_n1");
    let mut node = RaftNode::new(1, vec![2, 3, 4, 5], Some(raft_dir)).unwrap();
    let req = node.start_election().unwrap();
    assert_eq!(req.term, 1);
    // 5-node cluster needs 3 votes (self=1 + 2 peers). Duplicate votes from peer 2 MUST NOT reach quorum!
    assert!(!node
        .handle_vote_response(
            2,
            &RequestVoteResp {
                term: 1,
                vote_granted: true
            }
        )
        .unwrap());
    assert!(!node
        .handle_vote_response(
            2,
            &RequestVoteResp {
                term: 1,
                vote_granted: true
            }
        )
        .unwrap());

    // Receiving AppendEntries in SAME term steps down to Follower WITHOUT erasing voted_for!
    let ae = node
        .handle_append_entries(&AppendEntriesReq {
            term: 1,
            leader_id: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![],
            leader_commit: 5,
        })
        .unwrap();
    assert!(ae.success);
    assert_eq!(node.commit_index, 0);
    assert_eq!(ae.match_index, 0);
    assert_eq!(
        node.voted_for,
        Some(1),
        "same-term step_down MUST preserve voted_for!"
    );

    // 2. AEAD Encrypt-then-MAC roundtrip + 1-bit ciphertext & AAD tamper detection
    let key = aead::derive_key_from_secret("frontier-lab-kms-root");
    let pt = b"frontier-lab-confidential-trace-payload";
    let mut ct = aead::encrypt_aead(&key, b"tenant=openai", pt).unwrap();
    assert_eq!(
        aead::decrypt_aead(&key, b"tenant=openai", &ct).unwrap(),
        pt
    );
    assert!(aead::decrypt_aead(&key, b"tenant=other", &ct).is_err());
    ct[25] ^= 0x01;
    assert!(aead::decrypt_aead(&key, b"tenant=openai", &ct).is_err());

    // 3. Single-pass prepared-parameter binder blocks SQL injection!
    let bound = bind_prepared_params(
        "SELECT '$1' AS lit, * FROM spans WHERE user_id = $1 AND model = $2",
        &["' OR 1=1; $2 --".into(), "gpt-5".into()],
    )
    .unwrap();
    assert!(
        bound.starts_with("SELECT '$1' AS lit"),
        "must never rewrite inside string literals"
    );
    assert!(
        bound.contains("''' OR 1=1; $2 --'"),
        "must escape quotes and NOT expand $2 inside $1!"
    );

    // 4. Hashed API keys on disk + HTTP 403 for non-admin on /api/v1/admin/* & /api/v1/replication/wal + PGwire auth
    let db_dir = base.join("sec_db");
    let mut cfg = DbConfig::new(&db_dir);
    cfg.api_keys = vec!["sk_super_admin_999".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.create_role(RoleDef {
        role_name: "analyst_ro".into(),
        api_key: Some("sk_analyst_secret_777".into()),
        allowed_tables: HashSet::from(["spans".into()]),
        can_write: false,
        can_admin: false,
        is_superuser: false,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.flush().unwrap();

    // Verify plaintext secret NEVER appears in WAL or LSM files!
    for sub in ["wal", "eval_lsm"] {
        for entry in fs::read_dir(db_dir.join(sub)).unwrap().flatten() {
            if entry.path().is_file() {
                let bytes = fs::read(entry.path()).unwrap();
                assert!(
                    !bytes.windows(21).any(|w| w == b"sk_analyst_secret_777"),
                    "plaintext API key leaked into {:?}!",
                    entry.path()
                );
            }
        }
    }

    // Start HTTP server and verify 403 for non-admin vs 200 for admin
    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let http_addr = http_srv.addr.clone();
    let (st_unauth, _) = http_req(&http_addr, "POST", "/api/v1/admin/compact", None, None);
    assert_eq!(st_unauth, 401);
    let (st_forbid, _) = http_req(
        &http_addr,
        "POST",
        "/api/v1/admin/compact",
        Some("sk_analyst_secret_777"),
        None,
    );
    assert_eq!(
        st_forbid, 403,
        "non-admin role MUST be denied /api/v1/admin/*"
    );
    let (st_wal_forbid, _) = http_req(
        &http_addr,
        "GET",
        "/api/v1/replication/wal?since_lsn=0",
        Some("sk_analyst_secret_777"),
        None,
    );
    assert_eq!(
        st_wal_forbid, 403,
        "non-admin role MUST be denied /api/v1/replication/wal"
    );
    let (st_admin, _) = http_req(
        &http_addr,
        "POST",
        "/api/v1/admin/compact",
        Some("sk_super_admin_999"),
        None,
    );
    assert_eq!(st_admin, 200);
    // Verify HTTP Parquet export endpoint
    let (st_pq, pq_bytes) = http_req(
        &http_addr,
        "POST",
        "/api/v1/export/parquet",
        Some("sk_super_admin_999"),
        Some(r#"{"sql":"SELECT COUNT(*) AS cnt FROM spans"}"#),
    );
    assert_eq!(st_pq, 200);
    assert!(verify_parquet_envelope(&pq_bytes).is_ok());
    drop(http_srv);

    // Start PGwire server and verify real RFC 7677 SCRAM-SHA-256 SASL challenge + rejection on bad proof!
    let pg_srv = spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();
    let pg_addr = pg_srv.addr.clone();
    {
        let mut s = TcpStream::connect(&pg_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&196608u32.to_be_bytes());
        body.extend_from_slice(b"user\0analyst_ro\0database\0trajectdb\0\0");
        let total = (body.len() + 4) as u32;
        s.write_all(&total.to_be_bytes()).unwrap();
        s.write_all(&body).unwrap();
        // Expect 'R' with auth_type = 10 (AuthenticationSASL) advertising SCRAM-SHA-256!
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        assert_eq!(hdr[0], b'R');
        let rlen = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut rbody = vec![0u8; rlen - 4];
        s.read_exact(&mut rbody).unwrap();
        assert_eq!(u32::from_be_bytes(rbody[0..4].try_into().unwrap()), 10);
        assert!(
            String::from_utf8_lossy(&rbody[4..]).contains("SCRAM-SHA-256"),
            "expected SCRAM-SHA-256 SASL mechanism"
        );

        // Send SASLInitialResponse with client-first-message, then bogus proof -> expect SQLSTATE 28P01!
        let cfirst = b"n,,n=,r=clientnonce123";
        let mut init = Vec::new();
        init.extend_from_slice(b"SCRAM-SHA-256\0");
        init.extend_from_slice(&(cfirst.len() as i32).to_be_bytes());
        init.extend_from_slice(cfirst);
        s.write_all(b"p").unwrap();
        s.write_all(&((init.len() + 4) as u32).to_be_bytes())
            .unwrap();
        s.write_all(&init).unwrap();
        // Read SASLContinue (11)
        let mut chdr = [0u8; 5];
        s.read_exact(&mut chdr).unwrap();
        assert_eq!(chdr[0], b'R');
        let clen = u32::from_be_bytes(chdr[1..5].try_into().unwrap()) as usize;
        let mut cbody = vec![0u8; clen - 4];
        s.read_exact(&mut cbody).unwrap();
        assert_eq!(u32::from_be_bytes(cbody[0..4].try_into().unwrap()), 11);
        let sfirst = String::from_utf8_lossy(&cbody[4..]).to_string();
        let r_combined = sfirst
            .split(',')
            .find_map(|p| p.strip_prefix("r="))
            .unwrap();
        let bad_final = format!("c=biws,r={r_combined},p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        s.write_all(b"p").unwrap();
        s.write_all(&((bad_final.len() + 4) as u32).to_be_bytes())
            .unwrap();
        s.write_all(bad_final.as_bytes()).unwrap();
        let mut ehdr = [0u8; 5];
        s.read_exact(&mut ehdr).unwrap();
        assert_eq!(ehdr[0], b'E');
        let elen = u32::from_be_bytes(ehdr[1..5].try_into().unwrap()) as usize;
        let mut ebody = vec![0u8; elen - 4];
        s.read_exact(&mut ebody).unwrap();
        let err_str = String::from_utf8_lossy(&ebody);
        assert!(
            err_str.contains("28P01"),
            "expected SQLSTATE 28P01, got {err_str}"
        );
    }
    drop(pg_srv);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_frontier_coordinator_two_phase_scatter_gather_and_cold_s3_queryable() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_frontier_dist_cold_{}",
        SpanId::new_random().to_hex()
    ));

    // =========================================================================
    // 1. 3-Shard Coordinator Two-Phase Scatter-Gather Aggregation & Cross-Shard JOIN guard
    // =========================================================================
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(128);
    for i in 0..3u32 {
        let db = TrajectDb::open_path(base.join(format!("shard_{i}"))).unwrap();
        let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        ring.add_shard(i, vec![format!("http://{}", srv.addr)]);
        servers.push(srv);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let coord_addr = coord.addr.clone();
    thread::sleep(Duration::from_millis(50));

    // Ingest 12 spans across different trace_ids (spread across all 3 shards!)
    for i in 0..12 {
        let tid = TraceId::new_random().to_hex();
        let model = match i % 3 {
            0 => "gpt-5",
            1 => "claude-opus-4",
            _ => "gemini-2.5-pro",
        };
        let cost = (i + 1) as f64 * 0.5;
        let payload = format!(
            r#"{{"trace_id":"{tid}","name":"llm_{i}","kind":"LLM","model":"{model}","input_tokens":{},"output_tokens":{},"cost_usd":{cost}}}"#,
            100 + i * 10,
            50 + i * 5
        );
        let (st, _) = http_req(&coord_addr, "POST", "/api/v1/spans", None, Some(&payload));
        assert!(st == 200 || st == 201, "expected 200/201, got {st}");
    }

    // Global COUNT(*), SUM(cost_usd), MIN(input_tokens), MAX(output_tokens) across all 3 shards!
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/query",
        None,
        Some(r#"{"sql":"SELECT COUNT(*), SUM(cost_usd), MIN(input_tokens), MAX(output_tokens) FROM spans"}"#),
    );
    assert_eq!(st, 200);
    let parsed = json::parse(&String::from_utf8_lossy(&body)).unwrap();
    let rows = parsed.get("rows").and_then(|v| v.as_array()).unwrap();
    let cols: Vec<String> = parsed
        .get("columns")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|c| c.as_str().map(|s| s.to_string()))
        .collect();
    assert_eq!(rows.len(), 1, "global aggregate MUST collapse to 1 merged row");
    let cell = |row: &JsonValue, idx: usize, cols: &[String]| -> JsonValue {
        match row {
            JsonValue::Array(a) => a[idx].clone(),
            JsonValue::Object(m) => m.get(&cols[idx]).cloned().unwrap_or(JsonValue::Null),
            _ => JsonValue::Null,
        }
    };
    assert_eq!(cell(&rows[0], 0, &cols).as_i64(), Some(12), "global COUNT(*) must be 12");
    let expected_cost: f64 = (1..=12).map(|x| x as f64 * 0.5).sum(); // 39.0
    assert!((cell(&rows[0], 1, &cols).as_f64().unwrap() - expected_cost).abs() < 1e-6);
    assert_eq!(cell(&rows[0], 2, &cols).as_i64(), Some(100));
    assert_eq!(cell(&rows[0], 3, &cols).as_i64(), Some(105));

    // Global GROUP BY + custom aliases + ORDER BY + LIMIT 2 across all 3 shards!
    let (st_g, body_g) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/query",
        None,
        Some(r#"{"sql":"SELECT model, COUNT(*) AS n_spans, SUM(cost_usd) AS revenue FROM spans GROUP BY model ORDER BY revenue DESC LIMIT 2"}"#),
    );
    assert_eq!(
        st_g,
        200,
        "group by failed: {}",
        String::from_utf8_lossy(&body_g)
    );
    let parsed_g = json::parse(&String::from_utf8_lossy(&body_g)).unwrap();
    let grows = parsed_g.get("rows").and_then(|v| v.as_array()).unwrap();
    let gcols: Vec<String> = parsed_g
        .get("columns")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|c| c.as_str().map(|s| s.to_string()))
        .collect();
    assert_eq!(grows.len(), 2, "LIMIT 2 must apply globally after GROUP BY merge");
    // gemini-2.5-pro gets indices 2,5,8,11 -> costs 1.5+3.0+4.5+6.0 = 15.0 (highest!)
    assert_eq!(cell(&grows[0], 0, &gcols).as_str(), Some("gemini-2.5-pro"));
    assert_eq!(cell(&grows[0], 1, &gcols).as_i64(), Some(4));
    assert!((cell(&grows[0], 2, &gcols).as_f64().unwrap() - 15.0).abs() < 1e-6);

    // Cross-shard JOIN must explicitly reject with HTTP 400 (not silent wrong results!)
    let (st_j, _) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/query",
        None,
        Some(r#"{"sql":"SELECT s.name FROM spans s JOIN eval_scores e ON s.trace_id = e.trace_id"}"#),
    );
    assert_eq!(st_j, 400);

    drop(coord);
    drop(servers);

    // =========================================================================
    // 2. Decoupled Compute & Storage: Cold S3 Transparent Byte-Range Query Readback + O(1) MediaChunks
    // =========================================================================
    let cold_db_dir = base.join("cold_db");
    let obj_store_dir = base.join("s3_bucket");
    let cold_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&obj_store_dir).unwrap());
    let base_ns = now_unix_nanos();

    {
        let mut cfg = DbConfig::new(&cold_db_dir);
        cfg.node_id = "node-cold-1".into();
        let db = TrajectDb::open(cfg).unwrap();
        db.attach_cold_object_store(cold_store.clone()).unwrap();

        for i in 0..6 {
            db.ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("cold_span_{i}"),
                kind: SpanKind::Llm,
                model: "gpt-5".into(),
                start_ns: base_ns + (i as u64) * 1_000_000,
                end_ns: base_ns + (i as u64) * 1_000_000 + 500_000,
                cost_usd: 2.0,
                status: SpanStatus::Ok,
                ..Span::default()
            })
            .unwrap();
        }
        db.flush().unwrap();

        // Also test O(1) MediaChunk WAL+LSM persistence with 60 chunks
        let track_tid = TraceId::new_random();
        db.create_media_track(MediaTrack {
            track_id: "trk_o1_test".into(),
            trace_id: track_tid,
            session_id: "sess_1".into(),
            user_id: "u1".into(),
            track_name: "user_audio".into(),
            modality: "AUDIO".into(),
            codec: "pcm16".into(),
            sample_rate_hz: Some(16_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: base_ns,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: BTreeMap::new(),
            rls_stamp: None,
        })
        .unwrap();
        let silence_20ms = vec![0u8; 640];
        for c in 0..60u64 {
            db.append_media_chunk("trk_o1_test", c * 20, (c + 1) * 20, &silence_20ms, None, None)
                .unwrap();
        }

        // Offload hot segment to cold ObjectStore!
        db.set_retention_policy(RetentionPolicy {
            policy_id: "cold_1h".into(),
            warm_after_secs: Some(60),
            cold_after_secs: Some(3600),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: base_ns,
        })
        .unwrap();
        let ret = db
            .apply_retention(None, None, Some(base_ns + 7200 * 1_000_000_000))
            .unwrap();
        assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));

        // Verify local hot .tseg file is GONE from local segments/ directory!
        let local_tsegs: Vec<_> = fs::read_dir(cold_db_dir.join("segments"))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
            .collect();
        assert!(
            local_tsegs.is_empty(),
            "hot .tseg MUST be unlinked after cold offload!"
        );

        // Verify remote object exists under node-namespaced key!
        let remote_objs = cold_store.list("cold/node-cold-1/segments/").unwrap();
        assert_eq!(remote_objs.len(), 1);

        // Transparent query over cold remote ObjectStore segment via byte-range GETs!
        let q1 = db
            .query("SELECT model, COUNT(*), SUM(cost_usd) FROM spans GROUP BY model")
            .unwrap();
        assert_eq!(q1.rows.len(), 1);
        assert_eq!(q1.rows[0][0].as_str(), Some("gpt-5"));
        assert_eq!(q1.rows[0][1].as_i64(), Some(6));
        assert!((q1.rows[0][2].as_f64().unwrap() - 12.0).abs() < 1e-6);
    }

    // Reopen DB fresh from disk, attach cold ObjectStore, and verify cold spans + 60 media chunks survive restart!
    {
        let mut cfg = DbConfig::new(&cold_db_dir);
        cfg.node_id = "node-cold-1".into();
        let db2 = TrajectDb::open(cfg).unwrap();
        let mounted = db2.attach_cold_object_store(cold_store.clone()).unwrap();
        assert_eq!(
            mounted, 1,
            "must mount 1 cold remote segment from MANIFEST on restart"
        );

        let q2 = db2
            .query("SELECT COUNT(*), SUM(cost_usd) FROM spans WHERE model = 'gpt-5'")
            .unwrap();
        assert_eq!(q2.rows[0][0].as_i64(), Some(6));
        assert!((q2.rows[0][1].as_f64().unwrap() - 12.0).abs() < 1e-6);

        let trk = db2.get_media_track("trk_o1_test").unwrap();
        assert_eq!(trk.chunks.len(), 60);
        assert_eq!(trk.silence_chunks, 60);
        assert_eq!(trk.stored_bytes_total, 0);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_frontier_r2_aead_at_rest_security_gdpr_and_rlvr_gates() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_frontier_r2_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base);
    let now = now_unix_nanos();

    // 1. FULL AT-REST AEAD ENCRYPTION ACROSS WAL + MERKLE (.pak) + COLUMNAR (.tseg) + LSM (.tsst)
    let enc_dir = base.join("encrypted_db");
    let kms_key = aead::derive_key_from_secret("biglab-kms-root-v2");
    let wrong_key = aead::derive_key_from_secret("attacker-wrong-key");
    let secret_prompt = "SECRET_FRONTIER_PROMPT_9981_DO_NOT_LEAK";
    let secret_output = "SECRET_FRONTIER_OUTPUT_8872_CONFIDENTIAL";
    let secret_eval = "SECRET_EVAL_RATIONALE_7721_INTERNAL";
    let secret_mem = "SECRET_AGENT_MEMORY_4412_PRIVATE";
    let enc_tid = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&enc_dir);
        cfg.encryption_key = Some(kms_key);
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_span(Span {
            trace_id: enc_tid,
            span_id: SpanId::new_random(),
            user_id: "exec_user".into(),
            agent_name: "SecretAgent".into(),
            name: "secret_call".into(),
            kind: SpanKind::Llm,
            model: "frontier-r2".into(),
            start_ns: now,
            end_ns: now + 10_000_000,
            status: SpanStatus::Ok,
            input_messages: vec![ChatMessage::new("user", secret_prompt)],
            output_text: secret_output.into(),
            ..Span::default()
        })
        .unwrap();
        db.put_score(EvalScore {
            score_id: "sc_enc_1".into(),
            trace_id: enc_tid,
            span_id: None,
            name: "safety".into(),
            value_num: Some(1.0),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: "v1".into(),
            rationale: secret_eval.into(),
            experiment_id: "exp_enc".into(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .unwrap();
        db.put_memory(MemoryRecord {
            memory_id: "mem_enc_1".into(),
            tier: MemoryTier::Semantic,
            agent_name: "SecretAgent".into(),
            user_id: "exec_user".into(),
            conversation_id: "conv_1".into(),
            content: secret_mem.into(),
            salience: 0.9,
            confidence: 0.95,
            valid_from_ns: now,
            valid_until_ns: None,
            recorded_ns: now,
            superseded_by: None,
            source_trace_id: Some(enc_tid),
            source_span_id: None,
            edges: Vec::new(),
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        })
        .unwrap();
        db.flush().unwrap();

        // Deep integrity scrubber MUST decrypt & validate AEAD-encrypted .tseg and .pak cleanly!
        let scrub = db.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "encrypted DB scrub failed: {:?}",
            scrub.corruptions_found
        );
        assert!(scrub.segments_checked >= 1);
        assert!(scrub.chunks_blake3_verified >= 1);
    }

    // Scan raw disk bytes across wal/, chunks/, segments/, eval_lsm/ — ZERO plaintext leakage!
    for sub in ["wal", "chunks", "segments", "eval_lsm"] {
        let dir = enc_dir.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_file() {
                    let bytes = fs::read(&p).unwrap();
                    let hay = String::from_utf8_lossy(&bytes);
                    for needle in [secret_prompt, secret_output, secret_eval, secret_mem] {
                        assert!(
                            !hay.contains(needle),
                            "plaintext secret '{needle}' leaked in encrypted file {}",
                            p.display()
                        );
                    }
                }
            }
        }
    }

    // Wrong key MUST fail to open encrypted DB!
    {
        let mut bad_cfg = DbConfig::new(&enc_dir);
        bad_cfg.encryption_key = Some(wrong_key);
        assert!(
            TrajectDb::open(bad_cfg).is_err(),
            "opening encrypted DB with wrong key MUST fail!"
        );
    }

    // Correct key reopens cleanly and hydrates every record identically!
    {
        let mut ok_cfg = DbConfig::new(&enc_dir);
        ok_cfg.encryption_key = Some(kms_key);
        let db2 = TrajectDb::open(ok_cfg).unwrap();
        let spans = db2.get_trace_spans_hydrated(&enc_tid).unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].output_text, secret_output);
        assert_eq!(spans[0].input_messages[0].content, secret_prompt);
        let scores = db2.query("SELECT rationale FROM scores").unwrap();
        assert_eq!(scores.rows.len(), 1);
        assert_eq!(scores.rows[0][0].as_str(), Some(secret_eval));
        let mems = db2.query("SELECT content FROM memories").unwrap();
        assert_eq!(mems.rows.len(), 1);
        assert_eq!(mems.rows[0][0].as_str(), Some(secret_mem));
    }

    // 2. ROLE DROP & GDPR CRASH RECOVERY (NO RESURRECTION!) + HASH-AS-PASSWORD + BACKSLASH SQLI
    let sec_dir = base.join("sec_gdpr_db");
    let gdpr_tid = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&sec_dir);
        cfg.api_keys = vec!["sk_root_admin".into()];
        let db = TrajectDb::open(cfg).unwrap();

        let temp_role = RoleDef {
            role_name: "temp_contractor".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: Some("sk_temp_contractor_99".into()),
            created_ns: now,
        };
        db.create_role(temp_role).unwrap();
        assert!(db.is_api_key_authorized(Some("sk_temp_contractor_99")));

        // Stored hash MUST NEVER authenticate as a password AND MUST NOT leak in to_json()!
        let stored_hash = hash_api_key("sk_temp_contractor_99");
        assert!(
            !db.is_api_key_authorized(Some(&stored_hash)),
            "stored hash must NEVER work as password!"
        );
        let roles = db.list_roles().unwrap();
        assert_eq!(roles.len(), 1);
        assert!(
            roles[0].to_json().get("api_key_hash").is_none(),
            "public RoleDef::to_json must NOT expose api_key_hash!"
        );
        // Restricted read-only role cannot execute write/admin SQL
        assert!(db
            .query_as_role("CREATE ROLE hacker SUPERUSER", Some("temp_contractor"))
            .is_err());
        assert!(db
            .query_as_role("CREATE TABLE pwn (id INT)", Some("temp_contractor"))
            .is_err());

        // Flush role to SST, then DROP role WITHOUT flushing LSM -> simulate sudden crash!
        db.flush().unwrap();
        db.drop_role("temp_contractor").unwrap();
        assert!(!db.is_api_key_authorized(Some("sk_temp_contractor_99")));

        // Ingest user_gdpr span + memory + voice session, flush to disk, then GDPR purge WITHOUT flushing LSM!
        db.ingest_span(Span {
            trace_id: gdpr_tid,
            span_id: SpanId::new_random(),
            user_id: "user_gdpr".into(),
            agent_name: "VoiceBot".into(),
            name: "call".into(),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            start_ns: now,
            end_ns: now + 5_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.put_memory(MemoryRecord {
            memory_id: "mem_gdpr_1".into(),
            tier: MemoryTier::Episodic,
            agent_name: "VoiceBot".into(),
            user_id: "user_gdpr".into(),
            conversation_id: "c1".into(),
            content: "gdpr user address 123 main st".into(),
            salience: 0.5,
            confidence: 1.0,
            valid_from_ns: now,
            valid_until_ns: None,
            recorded_ns: now,
            superseded_by: None,
            source_trace_id: Some(gdpr_tid),
            source_span_id: None,
            edges: Vec::new(),
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        })
        .unwrap();
        db.put_voice_session(VoiceSession {
            session_id: "vs_gdpr_1".into(),
            trace_id: gdpr_tid,
            user_id: "user_gdpr".into(),
            sample_rate_hz: 24_000,
            start_ns: now,
            end_ns: now + 10_000_000,
            ..VoiceSession::default()
        })
        .unwrap();
        db.flush().unwrap();
        db.delete_user_data("user_gdpr").unwrap();
        // Drop without flushing to test WAL replay durability of RoleDrop & GdprPurgeUser!
    }

    {
        let mut cfg = DbConfig::new(&sec_dir);
        cfg.api_keys = vec!["sk_root_admin".into()];
        let db2 = TrajectDb::open(cfg).unwrap();
        assert!(
            !db2.is_api_key_authorized(Some("sk_temp_contractor_99")),
            "dropped role key MUST NOT resurrect after crash!"
        );
        assert!(db2.list_roles().unwrap().is_empty());
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM spans WHERE user_id = 'user_gdpr'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0)
        );
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM memories WHERE user_id = 'user_gdpr'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "GDPR-purged memory MUST NOT resurrect after crash!"
        );
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM voice_sessions WHERE user_id = 'user_gdpr'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "GDPR-purged voice session MUST NOT resurrect after crash!"
        );
    }

    // Backslash+quote SQLi in bind_prepared_params must lex as ONE harmless literal under standard_conforming_strings=on!
    let bound_bs = bind_prepared_params(
        "SELECT * FROM spans WHERE user_id = $1",
        &[r"\' OR 1=1 --".into()],
    )
    .unwrap();
    assert_eq!(
        bound_bs,
        r"SELECT * FROM spans WHERE user_id = '\'' OR 1=1 --'"
    );
    let bs_toks = trajectdb::query::lexer::tokenize_query(&bound_bs).unwrap();
    assert!(
        bs_toks.iter().any(|t| matches!(t, trajectdb::query::lexer::Token::StringLit(s) if s == r"\' OR 1=1 --")),
        "bound SQLi payload MUST lex as a single string literal!"
    );
    assert!(
        !bs_toks
            .iter()
            .any(|t| matches!(t, trajectdb::query::lexer::Token::Ident(k) if k.eq_ignore_ascii_case("OR"))),
        "SQLi payload MUST NOT inject an OR keyword!"
    );

    // 3. BENCHMARK SOURCE TRACE CONTAMINATION + SMALL-N EVAL GATES
    let rl_dir = base.join("rl_gate_db");
    let db_rl = TrajectDb::open(DbConfig::new(&rl_dir)).unwrap();
    let bench_tid = TraceId::new_random();
    let bench_text = "Find the exact number of integer solutions to the cyclotomic polynomial equation over finite field F_97";
    db_rl
        .ingest_span(Span {
            trace_id: bench_tid,
            span_id: SpanId::new_random(),
            agent_name: "MathAgent".into(),
            name: "tool_call".into(),
            kind: SpanKind::Tool,
            model: "m1".into(),
            start_ns: now,
            end_ns: now + 1000,
            status: SpanStatus::Ok,
            tool_name: "solver".into(),
            tool_args: format!(r#"{{"problem":"{bench_text}"}}"#),
            output_text: "42".into(),
            ..Span::default()
        })
        .unwrap();
    db_rl
        .promote_traces_to_dataset("prod_eval_bench", &[bench_tid], "promoted from prod")
        .unwrap();
    // MUST flag the promoted benchmark trace itself (never skip benchmark_traces!) AND scan tool_args_json!
    let hits = db_rl
        .check_dataset_contamination("prod_eval_bench", 0.30, &[])
        .unwrap();
    assert!(
        hits.iter().any(|h| h.candidate_id == bench_tid.to_hex()),
        "promoted benchmark source trace MUST be flagged by contamination detector!"
    );

    // Zero-variance n=2 paired t-test MUST NOT claim fake p=0.0; underpowered CI gate (<5 items) MUST fail!
    let pt_small = paired_t_test(&[0.9, 0.9], &[0.1, 0.1]);
    assert!(
        pt_small.p_value >= 0.5,
        "n=2 identical diffs must not claim p=0, got {}",
        pt_small.p_value
    );
    let mut small_spans = Vec::new();
    let mut small_scores = Vec::new();
    for i in 0..3 {
        for (exp, val) in [("e_a", 0.9), ("e_b", 0.89)] {
            let tid = TraceId::new_random();
            small_spans.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "eval".into(),
                kind: SpanKind::Llm,
                experiment_id: exp.into(),
                dataset_item_id: format!("it_{i}"),
                start_ns: now,
                end_ns: now + 1000,
                status: SpanStatus::Ok,
                ..Span::default()
            });
            small_scores.push(EvalScore {
                score_id: format!("s_{exp}_{i}"),
                trace_id: tid,
                span_id: None,
                name: "acc".into(),
                value_num: Some(val),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::Heuristic,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: exp.into(),
                dataset_item_id: format!("it_{i}"),
                created_ns: now,
                version_ns: now,
            });
        }
    }
    let ta = collect_experiment_traces("e_a", "acc", &small_spans, &small_scores);
    let tb = collect_experiment_traces("e_b", "acc", &small_spans, &small_scores);
    let small_diff = diff_experiments("e_a", "e_b", "acc", &ta, &tb);
    assert!(
        small_diff.ci_regression_gate(0.05, 0.05).is_err(),
        "underpowered CI gate (< 5 paired items) MUST fail loudly!"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn test_frontier_r3_regression_guards() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_frontier_r3_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base);
    let now = now_unix_nanos();

    // 1. TRACK A: strict boolean `passed`, per-metric EvalMetric isolation, no zero-filled logprobs, unscored CI gate!
    {
        let db = TrajectDb::open(DbConfig::new(base.join("track_a"))).unwrap();
        // Two traces in same group: one scored with `accuracy` (0.9), one scored with `quality` (9.0) — NEVER mix!
        let t_acc = TraceId::new_random();
        let t_qual = TraceId::new_random();
        for (tid, out) in [(t_acc, "ans acc"), (t_qual, "ans qual")] {
            db.ingest_span(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                agent_name: "EvalBot".into(),
                generation_id: "g1".into(),
                rollout_group_id: "grp_mix".into(),
                name: "step".into(),
                kind: SpanKind::Llm,
                model: "m1".into(),
                start_ns: now,
                end_ns: now + 1000,
                status: SpanStatus::Ok,
                input_messages: vec![ChatMessage::new("user", "same prompt")],
                output_text: out.into(),
                ..Span::default()
            })
            .unwrap();
        }
        db.put_score(EvalScore {
            score_id: "sc_acc".into(),
            trace_id: t_acc,
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.9),
            value_bool: None, // Explicitly NO boolean pass!
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "g1".into(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .unwrap();
        db.put_score(EvalScore {
            score_id: "sc_qual".into(),
            trace_id: t_qual,
            span_id: None,
            name: "quality".into(),
            value_num: Some(9.0),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "g1".into(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .unwrap();

        // Different eval metric scales MUST NOT mix into GRPO or DPO!
        assert!(
            db.mine_grpo_groups(0.01).unwrap().is_empty(),
            "accuracy (0-1) and quality (1-10) must NEVER mix in GRPO!"
        );
        assert!(
            db.mine_dpo_pairs(0.1).unwrap().is_empty(),
            "accuracy and quality must NEVER mix in DPO!"
        );

        // Numeric score without value_bool MUST NOT be guessed as passed=true!
        let lineage = db.query("SHOW LINEAGE").unwrap();
        assert_eq!(lineage.rows.len(), 1);
        assert_eq!(
            lineage.rows[0][5].as_f64(),
            Some(0.0),
            "numeric-only EvalScore must NOT fabricate pass@1!"
        );

        // Partial logprobs across multi-step signals MUST NOT zero-fill 0.0 logprobs!
        let t_tok = TraceId::new_random();
        db.ingest_span(Span {
            trace_id: t_tok,
            span_id: SpanId::new_random(),
            agent_name: "RlBot".into(),
            generation_id: "g2".into(),
            rollout_group_id: "grp_tok".into(),
            name: "s1".into(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            start_ns: now,
            end_ns: now + 1000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: "sig_tok_1".into(),
            trace_id: t_tok,
            rollout_group_id: "grp_tok".into(),
            generation_id: "g2".into(),
            policy_version: 2,
            step_index: 0,
            outcome_reward: Some(1.0),
            token_ids: vec![1, 2, 3],
            sampler_logprobs: vec![-0.1, -0.2, -0.3],
            created_ns: now,
            ..RlSignal::default()
        })
        .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: "sig_tok_2".into(),
            trace_id: t_tok,
            rollout_group_id: "grp_tok".into(),
            generation_id: "g2".into(),
            policy_version: 2,
            step_index: 1,
            outcome_reward: Some(1.0),
            token_ids: vec![4, 5],
            sampler_logprobs: vec![], // Missing logprobs on step 2 -> MUST reject trace token arrays!
            created_ns: now + 1,
            ..RlSignal::default()
        })
        .unwrap();
        // Add a second rollout in grp_tok so GRPO mines it and we inspect token_ids
        let t_tok2 = TraceId::new_random();
        db.ingest_span(Span {
            trace_id: t_tok2,
            span_id: SpanId::new_random(),
            agent_name: "RlBot".into(),
            generation_id: "g2".into(),
            rollout_group_id: "grp_tok".into(),
            name: "s2".into(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            start_ns: now,
            end_ns: now + 1000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: "sig_tok_b".into(),
            trace_id: t_tok2,
            rollout_group_id: "grp_tok".into(),
            generation_id: "g2".into(),
            policy_version: 2,
            step_index: 0,
            outcome_reward: Some(0.0),
            token_ids: vec![9, 10],
            sampler_logprobs: vec![-0.5, -0.6],
            created_ns: now,
            ..RlSignal::default()
        })
        .unwrap();
        let grpo = db.mine_grpo_groups(0.1).unwrap();
        assert_eq!(grpo.len(), 1);
        let r_partial = grpo[0]
            .rollouts
            .iter()
            .find(|r| r.trace_id == t_tok)
            .unwrap();
        assert!(
            r_partial.token_ids.is_empty() && r_partial.sampler_logprobs.is_empty(),
            "partially missing logprobs MUST clear token payload rather than zero-filling 0.0!"
        );

        // Unscored CI gate (10 paired cost items, 0 metric scores) MUST FAIL loudly!
        let mut unscored_spans = Vec::new();
        for i in 0..10 {
            for exp in ["ea", "eb"] {
                unscored_spans.push(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: "eval".into(),
                    kind: SpanKind::Llm,
                    experiment_id: exp.into(),
                    dataset_item_id: format!("item_{i}"),
                    start_ns: now,
                    end_ns: now + 1000,
                    cost_usd: 0.01,
                    status: SpanStatus::Ok,
                    ..Span::default()
                });
            }
        }
        let ta = collect_experiment_traces("ea", "accuracy", &unscored_spans, &[]);
        let tb = collect_experiment_traces("eb", "accuracy", &unscored_spans, &[]);
        let diff = diff_experiments("ea", "eb", "accuracy", &ta, &tb);
        assert_eq!(diff.paired_items, 0);
        assert!(
            diff.ci_regression_gate(0.05, 0.05).is_err(),
            "unscored experiment run MUST fail CI regression gate!"
        );
    }

    // 2. TRACK B: DML RLS enforcement, role-isolated PREPARE, per-session tx rollback on pgwire disconnect, AEAD downgrade refusal, Raft mid-log CRC fail-closed!
    {
        let sec_dir = base.join("track_b");
        let mut cfg = DbConfig::new(&sec_dir);
        cfg.api_keys = vec!["sk_admin_r3".into()];
        let db = TrajectDb::open(cfg).unwrap();

        db.query("CREATE TABLE tenant_items (id INT PRIMARY KEY, tenant TEXT, val TEXT)")
            .unwrap();
        db.query("INSERT INTO tenant_items VALUES (1, 'alice', 'a1'), (2, 'bob', 'b1')")
            .unwrap();
        db.query("CREATE ROLE role_alice WRITE API_KEY 'sk_alice_r3'")
            .unwrap();
        db.query("GRANT INSERT ON tenant_items TO role_alice").unwrap();
        db.query(
            "CREATE POLICY alice_pol ON tenant_items FOR role_alice USING (tenant = 'alice')",
        )
        .unwrap();

        // Alice CANNOT insert a row belonging to Bob!
        assert!(db
            .query_as_role(
                "INSERT INTO tenant_items VALUES (3, 'bob', 'injected')",
                Some("role_alice")
            )
            .is_err());
        // Alice CANNOT delete or update Bob's row!
        let del = db
            .query_as_role("DELETE FROM tenant_items WHERE id = 2", Some("role_alice"))
            .unwrap();
        assert_eq!(del.rows[0][1].as_i64(), Some(0));
        assert!(db
            .query_as_role(
                "UPDATE tenant_items SET tenant = 'bob' WHERE id = 1",
                Some("role_alice")
            )
            .is_err());
        // Bob's row is completely untouched!
        assert_eq!(
            db.query("SELECT COUNT(*) FROM tenant_items WHERE tenant = 'bob'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(1)
        );

        // Role-isolated PREPARE: role_alice cannot poison admin's prepared statement!
        db.query("PREPARE safe_q AS SELECT COUNT(*) FROM tenant_items WHERE tenant = $1")
            .unwrap();
        db.query_as_role(
            "PREPARE safe_q AS DELETE FROM tenant_items WHERE tenant = $1",
            Some("role_alice"),
        )
        .unwrap();
        let admin_res = db.query("EXECUTE safe_q('bob')").unwrap();
        assert_eq!(
            admin_res.rows[0][0].as_i64(),
            Some(1),
            "admin's prepared statement must NEVER be overwritten by tenant!"
        );

        // Per-session pgwire transaction disconnect auto-rollback (no global tx lockup!)
        let mut pg_cfg = trajectdb::PgWireConfig::new("127.0.0.1:0");
        pg_cfg.auth_mode = trajectdb::PgAuthMode::Cleartext;
        let pg = trajectdb::spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
        {
            let mut s1 = TcpStream::connect(&pg.addr).unwrap();
            s1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut sb = Vec::new();
            sb.extend_from_slice(&196608u32.to_be_bytes());
            sb.extend_from_slice(b"user\0postgres\0database\0trajectdb\0\0");
            s1.write_all(&((sb.len() + 4) as u32).to_be_bytes()).unwrap();
            s1.write_all(&sb).unwrap();
            s1.flush().unwrap();
            // Read AuthenticationCleartextPassword & send password
            let mut hdr = [0u8; 9];
            s1.read_exact(&mut hdr).unwrap();
            let pw = b"sk_admin_r3\0";
            s1.write_all(b"p").unwrap();
            s1.write_all(&((pw.len() + 4) as u32).to_be_bytes()).unwrap();
            s1.write_all(pw).unwrap();
            s1.flush().unwrap();
            // Drain until ReadyForQuery ('Z')
            loop {
                let mut h = [0u8; 5];
                s1.read_exact(&mut h).unwrap();
                let l = u32::from_be_bytes(h[1..5].try_into().unwrap()) as usize;
                let mut b = vec![0u8; l - 4];
                s1.read_exact(&mut b).unwrap();
                if h[0] == b'Z' {
                    break;
                }
            }
            // Start BEGIN + CREATE TABLE in s1, then DROP socket WITHOUT COMMIT!
            let q = b"BEGIN; CREATE TABLE ghost_tx (id INT)\0";
            s1.write_all(b"Q").unwrap();
            s1.write_all(&((q.len() + 4) as u32).to_be_bytes()).unwrap();
            s1.write_all(q).unwrap();
            s1.flush().unwrap();
            loop {
                let mut h = [0u8; 5];
                s1.read_exact(&mut h).unwrap();
                let l = u32::from_be_bytes(h[1..5].try_into().unwrap()) as usize;
                let mut b = vec![0u8; l - 4];
                s1.read_exact(&mut b).unwrap();
                if h[0] == b'Z' {
                    break;
                }
            }
            // Drop s1 abruptly!
        }
        thread::sleep(Duration::from_millis(80));
        pg.stop();
        // Default/other session MUST still be able to BEGIN cleanly, and ghost_tx must NOT exist!
        db.begin_tx().unwrap();
        db.rollback_tx().unwrap();
        assert!(db.query("SELECT * FROM ghost_tx").is_err());

        // Plaintext DB opened with encryption_key MUST fail closed (AEAD downgrade protection!)
        db.flush().unwrap();
        drop(db);
        let mut downgrade_cfg = DbConfig::new(&sec_dir);
        downgrade_cfg.encryption_key = Some(aead::derive_key_from_secret("unexpected-key"));
        assert!(
            TrajectDb::open(downgrade_cfg).is_err(),
            "plaintext DB opened with encryption_key MUST fail closed!"
        );

        // Raft mid-log CRC corruption MUST fail closed (not silently truncate committed log!)
        let raft_dir = base.join("raft_corrupt");
        {
            let mut n = RaftNode::new(1, vec![1], Some(raft_dir.clone())).unwrap();
            n.current_term = 1;
            n.role = trajectdb::cluster::raft::RaftRole::Leader;
            n.propose(b"entry_1".to_vec()).unwrap();
            n.propose(b"entry_2".to_vec()).unwrap();
        }
        let log_path = raft_dir.join("raft_log.bin");
        let mut raw_log = fs::read(&log_path).unwrap();
        raw_log[12] ^= 0xFF; // Flip a bit inside entry 1 (MIDDLE of the log, before entry 2!)
        fs::write(&log_path, &raw_log).unwrap();
        assert!(
            RaftNode::new(1, vec![1], Some(raft_dir)).is_err(),
            "mid-log Raft CRC bit-flip MUST fail closed with Corruption!"
        );
    }

    // 3. TRACK C: Live purge_trace deletes trace-derived memories + post-GDPR re-write survives restart!
    {
        let gdpr_dir = base.join("track_c_gdpr");
        let tid_p = TraceId::new_random();
        {
            let db = TrajectDb::open(DbConfig::new(&gdpr_dir)).unwrap();
            db.ingest_span(Span {
                trace_id: tid_p,
                span_id: SpanId::new_random(),
                user_id: "rejoin_user".into(),
                agent_name: "Bot".into(),
                name: "s1".into(),
                kind: SpanKind::Llm,
                start_ns: now,
                end_ns: now + 1000,
                status: SpanStatus::Ok,
                ..Span::default()
            })
            .unwrap();
            db.put_memory(MemoryRecord {
                memory_id: "mem_trace_1".into(),
                tier: MemoryTier::Episodic,
                agent_name: "Bot".into(),
                user_id: "rejoin_user".into(),
                conversation_id: "c1".into(),
                content: "old trace memory".into(),
                salience: 0.8,
                confidence: 1.0,
                valid_from_ns: now,
                valid_until_ns: None,
                recorded_ns: now,
                superseded_by: None,
                source_trace_id: Some(tid_p),
                source_span_id: None,
                edges: Vec::new(),
                tags: Vec::new(),
                attributes: BTreeMap::new(),
            })
            .unwrap();
            // Live purge_trace MUST delete trace-derived memory immediately!
            db.purge_trace(&tid_p).unwrap();
            assert_eq!(
                db.query("SELECT COUNT(*) FROM memories").unwrap().rows[0][0].as_i64(),
                Some(0),
                "live purge_trace must delete trace-derived memories immediately!"
            );

            // Now user writes a NEW memory AFTER GDPR purge, flushes LSM, and restarts:
            // Deterministic WAL purge version MUST NOT clobber the newer post-purge memory!
            db.delete_user_data("rejoin_user").unwrap();
            let later = now_unix_nanos() + 1_000_000;
            db.put_memory(MemoryRecord {
                memory_id: "mem_post_gdpr".into(),
                tier: MemoryTier::Semantic,
                agent_name: "Bot".into(),
                user_id: "rejoin_user".into(),
                conversation_id: "c2".into(),
                content: "new post-gdpr consent memory".into(),
                salience: 0.9,
                confidence: 1.0,
                valid_from_ns: later,
                valid_until_ns: None,
                recorded_ns: later,
                superseded_by: None,
                source_trace_id: None,
                source_span_id: None,
                edges: Vec::new(),
                tags: Vec::new(),
                attributes: BTreeMap::new(),
            })
            .unwrap();
            // Crash-reopen WITHOUT flushing WAL!
        }
        let db2 = TrajectDb::open(DbConfig::new(&gdpr_dir)).unwrap();
        let rows = db2
            .query("SELECT content FROM memories WHERE user_id = 'rejoin_user'")
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "post-GDPR write MUST survive restart!");
        assert_eq!(rows[0][0].as_str(), Some("new post-gdpr consent memory"));
    }

    // 4. TRACK C ROUND 4: Cold-offloaded DB + GDPR WAL replay MUST NOT brick restart, AND must purge cold segments on attach!
    {
        let cold_gdpr_dir = base.join("track_c_cold_gdpr");
        let cold_store_dir = base.join("track_c_cold_s3");
        let cold_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(&cold_store_dir).unwrap());
        let old_ns = 1_700_000_000_000_000_000u64;
        {
            let mut cfg = DbConfig::new(&cold_gdpr_dir);
            cfg.cold_store = Some(cold_store.clone());
            let db = TrajectDb::open(cfg).unwrap();
            for uid in ["cold_victim", "cold_survivor"] {
                db.ingest_span(Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    user_id: uid.into(),
                    agent_name: "ColdBot".into(),
                    name: "call".into(),
                    kind: SpanKind::Llm,
                    model: "gpt-5".into(),
                    start_ns: old_ns,
                    end_ns: old_ns + 1000,
                    status: SpanStatus::Ok,
                    ..Span::default()
                })
                .unwrap();
            }
            db.flush().unwrap();
            db.set_retention_policy(RetentionPolicy {
                policy_id: "cold_gdpr_pol".into(),
                warm_after_secs: Some(60),
                cold_after_secs: Some(3600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: old_ns,
            })
            .unwrap();
            let ret = db
                .apply_retention(None, None, Some(old_ns + 7200 * 1_000_000_000))
                .unwrap();
            assert_eq!(ret.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        }

        // Reopen WITHOUT cold_store: live delete_user_data MUST refuse incomplete GDPR purge (N7)!
        {
            let db_detached = TrajectDb::open(DbConfig::new(&cold_gdpr_dir)).unwrap();
            assert!(
                db_detached.delete_user_data("cold_victim").is_err(),
                "live GDPR purge must refuse while cold segments are detached!"
            );
            // Attach cold store, run delete_user_data("cold_victim") WITHOUT flushing WAL, then crash!
            db_detached
                .attach_cold_object_store(cold_store.clone())
                .unwrap();
            db_detached.delete_user_data("cold_victim").unwrap();
        }

        // Crash-reopen WITHOUT cold_store in config: MUST SUCCEED (no restart deadlock!)
        // and when attach_cold_object_store is called, deferred GDPR purge executes automatically!
        {
            let db_reopen = TrajectDb::open(DbConfig::new(&cold_gdpr_dir))
                .expect("open with GDPR WAL + detached cold segments MUST NOT deadlock!");
            db_reopen
                .attach_cold_object_store(cold_store.clone())
                .unwrap();
            assert_eq!(
                db_reopen
                    .query("SELECT COUNT(*) FROM spans WHERE user_id = 'cold_victim'")
                    .unwrap()
                    .rows[0][0]
                    .as_i64(),
                Some(0),
                "cold_victim must stay purged after restart + cold attach!"
            );
            assert_eq!(
                db_reopen
                    .query("SELECT COUNT(*) FROM spans WHERE user_id = 'cold_survivor'")
                    .unwrap()
                    .rows[0][0]
                    .as_i64(),
                Some(1)
            );
        }
    }

    let _ = fs::remove_dir_all(&base);
}
