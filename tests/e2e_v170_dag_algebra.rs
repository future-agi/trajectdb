//! End-to-End Parity, Scale, Determinism, and Adversarial Security Tests for
//! TrajectDB v1.7.0 Factorized Homomorphic Merkle-DAG Query Algebra (`src/query/dag_algebra.rs`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::query::dag_algebra::{
    compute_prefix_hash, count_tokens_and_query_tf, detect_pii_secrets, luhn_valid,
    match_patterns_bytes, normalize_dynamic_prompt_tokens, parse_bm25_query_terms, Bm25Config,
    CausalForkConfig, FactorizedMerkleDag, KvCounterfactualConfig, MerkleDagQueryEngine,
    PiiSecretKind, RawDagNode, RawTrajectoryEndpoint, TrajectoryMeta, TurnInput,
    MAX_PATTERN_SLOTS, PII_KIND_COUNT,
};
use trajectdb::{
    ChatMessage, DbConfig, EvalScore, RlSignal, RlsPolicy, RoleDef, ScoreSource, Span, SpanKind,
    SpanStatus, TrajectDb,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

fn temp_db_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "trajectdb_e2e_v170_dag_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ))
}

fn make_meta(id: usize, failed: bool, reward: f64, cost_usd: f64, tenant: &str) -> TrajectoryMeta {
    TrajectoryMeta {
        span_id: format!("sp-{id:06}"),
        trace_id: format!("tr-{id:06}"),
        failed,
        reward,
        latency_ms: 150.0 + (id % 50) as f64,
        cost_usd,
        model: "claude-sonnet-4".into(),
        tenant_id: tenant.into(),
    }
}

type FlatTurn = (String, Vec<u8>, u32);

/// Helper to build a rich branching DAG (~2,500+ unique nodes so parallel thread paths execute!)
/// along with materialized flat per-trajectory turn vectors for brute-force oracle verification.
fn build_branching_dag_and_flat_turns() -> (FactorizedMerkleDag, Vec<Vec<FlatTurn>>) {
    let mut dag = FactorizedMerkleDag::new();
    let mut rng = SplitMix64::new(0x1700_BEEF_CAFE_0001);
    let mut flat_trajs: Vec<Vec<(String, Vec<u8>, u32)>> = Vec::new();

    // 40 trees x ~70 unique nodes each = ~2,800 unique nodes (> PARALLEL_NODE_THRESHOLD = 2048).
    for tree in 0..40usize {
        let mut prefix_turns: Vec<(String, Vec<u8>, u32)> = Vec::new();
        let root_text = format!(
            "System workflow={tree} timestamp=2026-12-05T14:{:02}:00Z request_id=550e8400-e29b-41d4-a716-44665544{:04x} base_template={} merkle_engine",
            tree % 60,
            tree,
            tree % 4
        );
        let mut p = dag
            .intern_node(None, "system", root_text.as_bytes().to_vec(), Some(200))
            .unwrap();
        prefix_turns.push(("system".into(), root_text.into_bytes(), 200));

        for d in 1..6usize {
            let mut text = format!(
                "tree={tree} shared_turn={d} query_planner compaction_window token_stream"
            );
            if tree % 8 == 1 && d == 2 {
                text.push_str(" aws_key=AKIAIOSFODNN7EXAMPLE");
            }
            if tree % 7 == 0 && d == 4 {
                text.push_str(" alert_email=ops.team@trajectdb.io");
            }
            let tok = 80u32;
            p = dag
                .intern_node(Some(p), "tool", text.as_bytes().to_vec(), Some(tok))
                .unwrap();
            prefix_turns.push(("tool".into(), text.into_bytes(), tok));
        }

        // 4 branches x 4 turns + 2 sub-branches x 4 turns -> 16 + 32 = 48 + 6 = 54+ nodes/tree
        for b1 in 0..4usize {
            let mut b1_node = p;
            let mut b1_turns = prefix_turns.clone();
            for step in 0..5usize {
                let mut text = format!(
                    "tree={tree} branch={b1} step={step} scheduler worker_pool latency_spike"
                );
                if b1 == 2 && step == 1 && tree % 5 == 0 {
                    text.push_str(" card=4532-0151-1283-0366 retry_exhausted");
                }
                if b1 == 3 && step == 2 && tree % 6 == 0 {
                    text.push_str(" ssn=123-45-6789 escalation_required");
                }
                if b1 == 1 && step == 3 && tree % 9 == 0 {
                    text.push_str(" api=sk-proj-abcdefghijklmnopqrstuvwxyz012345");
                }
                if b1 == 0 && step == 2 && tree % 4 == 0 {
                    text.push_str(" café_résumé_token quorum_commit");
                }
                let tok = 50u32;
                b1_node = dag
                    .intern_node(Some(b1_node), "assistant", text.as_bytes().to_vec(), Some(tok))
                    .unwrap();
                b1_turns.push(("assistant".into(), text.into_bytes(), tok));
            }

            for b2 in 0..2usize {
                let mut b2_node = b1_node;
                let mut b2_turns = b1_turns.clone();
                for step in 0..5usize {
                    let mut text = format!(
                        "tree={tree} b1={b1} b2={b2} leaf_step={step} verifier_check"
                    );
                    if b2 == 1 && step == 2 && tree % 10 == 3 {
                        text.push_str(" bearer=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
                    }
                    if b2 == 0 && step == 4 && tree % 13 == 2 {
                        text.push_str(" -----BEGIN EC PRIVATE KEY----- MIGHAgEAMBMG");
                    }
                    let tok = 30u32;
                    b2_node = dag
                        .intern_node(Some(b2_node), "tool", text.as_bytes().to_vec(), Some(tok))
                        .unwrap();
                    b2_turns.push(("tool".into(), text.into_bytes(), tok));
                }

                // 5 trajectories per leaf -> 40 * 8 * 5 = 1,600 trajectories
                for rep in 0..5usize {
                    let traj_id = flat_trajs.len();
                    let faulty = tree == 3 && b1 == 3;
                    let failed = rng.next_f64() < if faulty { 0.90 } else { 0.05 };
                    let reward = if failed { 0.0 } else { 1.0 };
                    dag.add_trajectory_with_head(
                        b2_node,
                        make_meta(traj_id, failed, reward, 0.04 + (rep as f64) * 0.001, "acme"),
                    )
                    .unwrap();
                    flat_trajs.push(b2_turns.clone());
                }
            }
        }
    }

    assert!(
        dag.node_count() >= 2048,
        "test DAG should cross PARALLEL_NODE_THRESHOLD, got {}",
        dag.node_count()
    );
    (dag, flat_trajs)
}

#[test]
fn e2e_semiring_pattern_and_pii_exact_parity_against_flat_oracle() {
    let (dag, flat_trajs) = build_branching_dag_and_flat_turns();

    // 1. Multi-pattern case-insensitive & case-sensitive parity across 1T, MT, and flat oracle.
    let patterns = [
        "RETRY_EXHAUSTED",
        "escalation_required",
        "café_résumé_token",
        "quorum_commit",
        "AKIAIOSFODNN7EXAMPLE",
        "never_matches_anywhere",
    ];
    for case_insensitive in [true, false] {
        let res_1t = dag
            .scan_patterns_semiring_with_threads(&patterns, case_insensitive, 1)
            .unwrap();
        let res_mt = dag
            .scan_patterns_semiring_with_threads(&patterns, case_insensitive, 4)
            .unwrap();
        assert_eq!(res_1t, res_mt, "1T and MT pattern scan must be bit-identical");

        let mut oracle_matches = Vec::new();
        let mut oracle_per_pat = vec![0usize; patterns.len()];
        for (idx, turns) in flat_trajs.iter().enumerate() {
            let mut mask = 0u64;
            let mut first_depth = 0u32;
            for (d, (_, payload, _)) in turns.iter().enumerate() {
                let m = match_patterns_bytes(payload, &patterns, case_insensitive);
                if m != 0 && first_depth == 0 {
                    first_depth = (d + 1) as u32;
                }
                mask |= m;
            }
            if mask != 0 {
                for (p_idx, cnt) in oracle_per_pat.iter_mut().enumerate() {
                    if (mask & (1u64 << p_idx)) != 0 {
                        *cnt += 1;
                    }
                }
                oracle_matches.push((idx, mask, first_depth));
            }
        }

        assert_eq!(res_mt.matched_trajectories.len(), oracle_matches.len());
        assert_eq!(res_mt.per_pattern_trajectory_counts, oracle_per_pat);
        for (rec, &(exp_idx, exp_mask, exp_depth)) in
            res_mt.matched_trajectories.iter().zip(oracle_matches.iter())
        {
            assert_eq!(rec.trajectory_idx, exp_idx);
            assert_eq!(rec.match_mask, exp_mask);
            assert_eq!(rec.first_intro_depth, exp_depth);
        }
    }

    // Reject > 64 patterns cleanly.
    let too_many_owned: Vec<String> = (0..=MAX_PATTERN_SLOTS).map(|i| format!("p{i}")).collect();
    let too_many_refs: Vec<&str> = too_many_owned.iter().map(String::as_str).collect();
    assert!(matches!(
        dag.scan_patterns_semiring(&too_many_refs, false),
        Err(DbError::InvalidArgument(_))
    ));
    // Exactly 64 patterns succeeds!
    assert!(dag
        .scan_patterns_semiring(&too_many_refs[..MAX_PATTERN_SLOTS], false)
        .is_ok());

    // 2. PII & Secret scan exact parity across 1T, MT, and flat oracle (including per-kind intro depths).
    let pii_1t = dag.scan_pii_secrets_semiring_with_threads(1).unwrap();
    let pii_mt = dag.scan_pii_secrets_semiring_with_threads(4).unwrap();
    assert_eq!(pii_1t, pii_mt, "1T and MT PII scan must be bit-identical");

    let mut oracle_pii = Vec::new();
    let mut oracle_by_kind = [0usize; PII_KIND_COUNT];
    for (idx, turns) in flat_trajs.iter().enumerate() {
        let mut mask = 0u64;
        let mut first_any_depth = 0u32;
        let mut first_kind_depth = [0u32; PII_KIND_COUNT];
        for (d, (_, payload, _)) in turns.iter().enumerate() {
            let m = detect_pii_secrets(payload);
            if m != 0 {
                if first_any_depth == 0 {
                    first_any_depth = (d + 1) as u32;
                }
                for (k, slot) in first_kind_depth.iter_mut().enumerate() {
                    if *slot == 0 && (m & (1u64 << k)) != 0 {
                        *slot = (d + 1) as u32;
                    }
                }
            }
            mask |= m;
        }
        if mask != 0 {
            for (k, cnt) in oracle_by_kind.iter_mut().enumerate() {
                if (mask & (1u64 << k)) != 0 {
                    *cnt += 1;
                }
            }
            oracle_pii.push((idx, mask, first_any_depth, first_kind_depth));
        }
    }

    assert_eq!(pii_mt.matched_trajectories.len(), oracle_pii.len());
    assert_eq!(pii_mt.per_kind_trajectory_counts, oracle_by_kind);
    for (rec, &(exp_idx, exp_mask, exp_depth, exp_kind_depths)) in
        pii_mt.matched_trajectories.iter().zip(oracle_pii.iter())
    {
        assert_eq!(rec.trajectory_idx, exp_idx);
        assert_eq!(rec.pii_mask, exp_mask);
        assert_eq!(rec.first_intro_depth, exp_depth);
        for (k, &exp_kd) in exp_kind_depths.iter().enumerate() {
            match rec.first_intro_by_kind[k] {
                Some(nid) => assert_eq!(dag.get_node(nid).unwrap().depth, exp_kd),
                None => assert_eq!(exp_kd, 0),
            }
        }
    }
    // All 6 PII classes should have been detected in this corpus.
    for kind in PiiSecretKind::ALL {
        assert!(
            pii_mt.per_kind_trajectory_counts[kind.bit_index()] > 0,
            "expected positive count for {}",
            kind.as_str()
        );
    }
}

#[test]
fn e2e_pii_luhn_and_adversarial_edge_cases() {
    // Valid Luhn credit cards across networks & formatting
    let valid_cards: &[&[u8]] = &[
        b"visa16=4532-0151-1283-0366",
        b"visa16_sp 4532 0151 1283 0366 ",
        b"visa16_raw 4111111111111111.",
        b"mc=5500-0000-0000-0004",
        b"amex=3782 822463 10005",
        b"discover=6011-1111-1111-1117",
    ];
    for c in valid_cards {
        assert_ne!(
            detect_pii_secrets(c) & PiiSecretKind::CreditCard.bit_mask(),
            0,
            "expected valid credit card detection for {:?}",
            String::from_utf8_lossy(c)
        );
    }

    // Invalid cards / false positives must NOT match CreditCard
    let invalid_cards: &[&[u8]] = &[
        b"bad_luhn=4532-0151-1283-0367",
        b"mixed_sep=4532-0151 1283-0366",
        b"hex_prefix=4532015112830366deadbeef",
        b"too_long=4111111111111111111111",
        b"bad_iin=1234-5678-9012-3452",
        b"ident_prefix=id4111111111111111",
    ];
    for c in invalid_cards {
        assert_eq!(
            detect_pii_secrets(c) & PiiSecretKind::CreditCard.bit_mask(),
            0,
            "unexpected credit card false positive for {:?}",
            String::from_utf8_lossy(c)
        );
    }

    // Direct Luhn helper sanity
    assert!(luhn_valid(&[3, 7, 8, 2, 8, 2, 2, 4, 6, 3, 1, 0, 0, 0, 5]));
    assert!(!luhn_valid(&[3, 7, 8, 2, 8, 2, 2, 4, 6, 3, 1, 0, 0, 0, 6]));
    assert!(!luhn_valid(&[10, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));

    // PEM public keys / certificates must NOT trigger PrivateKey
    assert_eq!(
        detect_pii_secrets(b"-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG"),
        0
    );
    assert_eq!(
        detect_pii_secrets(b"-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIB"),
        0
    );
    assert_ne!(
        detect_pii_secrets(b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1r"),
        0
    );

    // Combined multi-PII payload hits all 6 bits in a single pass
    let combined = concat!(
        "key=sk-proj-0123456789abcdefghijklm ",
        "email=sec@example.org ",
        "ssn=234-56-7890 ",
        "cc=4532-0151-1283-0366 ",
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c ",
        "-----BEGIN PRIVATE KEY-----"
    );
    let mask = detect_pii_secrets(combined.as_bytes());
    for kind in PiiSecretKind::ALL {
        assert_ne!(
            mask & kind.bit_mask(),
            0,
            "missing {} in combined payload",
            kind.as_str()
        );
    }
}

#[test]
fn e2e_bm25_factorized_exact_parity_against_flat_oracle() {
    let (dag, flat_trajs) = build_branching_dag_and_flat_turns();

    let queries = [
        "retry_exhausted quorum_commit merkle_engine",
        "escalation_required verifier_check",
        "café_résumé_token quorum_commit",
        "retry_exhausted RETRY_EXHAUSTED retry_exhausted",
        "totally_absent_term_xyz",
    ];
    let cfg = Bm25Config {
        k1: 1.2,
        b: 0.75,
        top_k: 25,
    };

    for query in queries {
        let res_1t = dag
            .search_bm25_factorized_with_config(query, &cfg, 1)
            .unwrap();
        let res_mt = dag
            .search_bm25_factorized_with_config(query, &cfg, 4)
            .unwrap();
        assert_eq!(res_1t.hits.len(), res_mt.hits.len());
        for (a, b) in res_1t.hits.iter().zip(res_mt.hits.iter()) {
            assert_eq!(a.trajectory_idx, b.trajectory_idx);
            assert!((a.score - b.score).abs() < 1e-14);
        }

        // Brute-force flat BM25 oracle
        let qterms = parse_bm25_query_terms(query);
        let m = qterms.len();
        let n = flat_trajs.len();
        let mut all_tf = vec![vec![0u32; m]; n];
        let mut doc_lens = vec![0u64; n];
        let mut df = vec![0u64; m];

        for (i, turns) in flat_trajs.iter().enumerate() {
            let mut full = Vec::new();
            for (_, payload, _) in turns {
                full.extend_from_slice(payload);
                full.push(b'\n');
            }
            doc_lens[i] = count_tokens_and_query_tf(&full, &qterms, &mut all_tf[i]);
            for t in 0..m {
                if all_tf[i][t] > 0 {
                    df[t] += 1;
                }
            }
        }
        let n_f = n as f64;
        let avgdl = (doc_lens.iter().sum::<u64>() as f64 / n_f).max(1.0);
        let idf: Vec<f64> = df
            .iter()
            .map(|&d| (((n_f - d as f64 + 0.5) / (d as f64 + 0.5)) + 1.0).ln())
            .collect();

        let mut oracle_hits: Vec<(usize, f64)> = Vec::new();
        for i in 0..n {
            let dl = doc_lens[i] as f64;
            let norm = cfg.k1 * (1.0 - cfg.b + cfg.b * dl / avgdl);
            let mut s = 0.0;
            let mut matched = false;
            for t in 0..m {
                if all_tf[i][t] > 0 {
                    matched = true;
                    let tf_f = all_tf[i][t] as f64;
                    s += idf[t] * (tf_f * (cfg.k1 + 1.0)) / (tf_f + norm);
                }
            }
            if matched && s > 0.0 {
                oracle_hits.push((i, s));
            }
        }
        oracle_hits.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let total_matched = oracle_hits.len();
        oracle_hits.truncate(cfg.top_k);

        assert_eq!(res_mt.doc_frequencies, df);
        assert_eq!(res_mt.matched_trajectories, total_matched);
        assert!((res_mt.avg_doc_len - avgdl).abs() < 1e-12);
        assert_eq!(res_mt.hits.len(), oracle_hits.len());

        for (hit, &(exp_idx, exp_score)) in res_mt.hits.iter().zip(oracle_hits.iter()) {
            assert_eq!(hit.trajectory_idx, exp_idx);
            assert!(
                (hit.score - exp_score).abs() < 1e-12,
                "BM25 mismatch on query '{query}': got {} vs expected {}",
                hit.score,
                exp_score
            );
            assert_eq!(hit.doc_len, doc_lens[exp_idx]);
            assert_eq!(hit.term_frequencies, all_tf[exp_idx]);
        }
    }

    // Invalid hyperparameters rejected cleanly
    assert!(matches!(
        dag.search_bm25_factorized_with_config(
            "merkle",
            &Bm25Config {
                k1: -0.5,
                b: 0.75,
                top_k: 5
            },
            1
        ),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        dag.search_bm25_factorized_with_config(
            "merkle",
            &Bm25Config {
                k1: 1.2,
                b: 1.5,
                top_k: 5
            },
            1
        ),
        Err(DbError::InvalidArgument(_))
    ));
}

#[test]
fn e2e_causal_failure_fork_discovery_exact_parity_and_downstream_suppression() {
    let mut dag = MerkleDagQueryEngine::new();
    let root = dag
        .intern_node(None, "system", b"Agent fleet root prompt".to_vec(), Some(100))
        .unwrap();
    let healthy = dag
        .intern_node(Some(root), "tool", b"tool_v2_safe".to_vec(), Some(20))
        .unwrap();
    let buggy = dag
        .intern_node(Some(root), "tool", b"tool_v1_buggy_parser".to_vec(), Some(20))
        .unwrap();
    // Downstream sub-fork UNDER `buggy`: both children inherit the SAME 80% failure rate,
    // so conditioned on `parent = buggy`, their lift and chi2 MUST be 0.0!
    let buggy_child_a = dag
        .intern_node(Some(buggy), "assistant", b"retry path A".to_vec(), Some(15))
        .unwrap();
    let buggy_child_b = dag
        .intern_node(Some(buggy), "assistant", b"retry path B".to_vec(), Some(15))
        .unwrap();

    // 100 healthy trajectories: 10% fail rate (10 failed, 90 ok), reward=0.9, cost=$0.10
    for i in 0..100 {
        let failed = i < 10;
        dag.add_trajectory_with_head(
            healthy,
            make_meta(i, failed, if failed { 0.0 } else { 1.0 }, 0.10, "t1"),
        )
        .unwrap();
    }
    // 50 trajectories on buggy_child_a: 80% fail rate (40 failed, 10 ok)
    for i in 0..50 {
        let failed = i < 40;
        dag.add_trajectory_with_head(
            buggy_child_a,
            make_meta(100 + i, failed, if failed { 0.0 } else { 1.0 }, 0.25, "t1"),
        )
        .unwrap();
    }
    // 50 trajectories on buggy_child_b: 80% fail rate (40 failed, 10 ok)
    for i in 0..50 {
        let failed = i < 40;
        dag.add_trajectory_with_head(
            buggy_child_b,
            make_meta(150 + i, failed, if failed { 0.0 } else { 1.0 }, 0.25, "t1"),
        )
        .unwrap();
    }

    let report = dag
        .discover_causal_failure_forks(&CausalForkConfig {
            min_support: 10,
            top_k: 10,
            ..CausalForkConfig::default()
        })
        .unwrap();

    // ONLY `root -> buggy` has positive lift; downstream `buggy_child_a` & `buggy_child_b` have 0 lift!
    assert_eq!(report.findings.len(), 1);
    let f = &report.findings[0];
    assert_eq!(f.parent_node, root);
    assert_eq!(f.child_node, buggy);
    assert_eq!(f.parent_total, 200);
    assert_eq!(f.parent_failed, 90);
    assert_eq!(f.child_total, 100);
    assert_eq!(f.child_failed, 80);
    assert!((f.parent_fail_rate - 0.45).abs() < 1e-12);
    assert!((f.child_fail_rate - 0.80).abs() < 1e-12);
    assert!((f.failure_rate_lift - 0.35).abs() < 1e-12);
    assert!((f.relative_risk - (0.80 / 0.45)).abs() < 1e-12);
    assert!((f.wasted_cost_usd - 20.0).abs() < 1e-12);
    assert!((f.reward_delta - (0.20 - 0.55)).abs() < 1e-12);

    // Exact Pearson Chi-Squared: 200 * (80*90 - 20*10)^2 / (100*100*90*110)
    let expected_chi2 =
        200.0 * (80.0 * 90.0 - 20.0 * 10.0_f64).powi(2) / (100.0 * 100.0 * 90.0 * 110.0);
    assert!((f.chi2 - expected_chi2).abs() < 1e-11);

    // Exact mutual information in bits for 2x2 table [[80, 20], [10, 90]]
    let p_cell = |c: f64, rx: f64, ry: f64| (c / 200.0) * ((c * 200.0) / (rx * ry)).log2();
    let expected_mi = p_cell(80.0, 100.0, 90.0)
        + p_cell(20.0, 100.0, 110.0)
        + p_cell(10.0, 100.0, 90.0)
        + p_cell(90.0, 100.0, 110.0);
    assert!((f.mutual_information_bits - expected_mi).abs() < 1e-12);
    assert!((f.fork_mutual_information_bits - expected_mi).abs() < 1e-12);
    let expected_g = 2.0 * 200.0 * std::f64::consts::LN_2 * expected_mi;
    assert!((f.g_statistic - expected_g).abs() < 1e-11);
}

#[test]
fn e2e_counterfactual_kv_cache_and_r_replica_routing_exact_parity() {
    let mut dag = FactorizedMerkleDag::new();

    // 48 disparate roots with dynamic timestamps/UUIDs/epoch/request_id sharing 4 base templates.
    for session in 0..48usize {
        let tpl = session % 4;
        let root_txt = format!(
            "Agent tpl={tpl} timestamp=2026-12-05T18:{:02}:{:02}Z request_id=req_{session:05} uuid=550e8400-e29b-41d4-a716-44665544{:04x} epoch=17334205{:02}\nStatic prompt instructions.",
            session / 60,
            session % 60,
            session,
            session
        );
        let r = dag
            .intern_node(None, "system", root_txt.into_bytes(), Some(800))
            .unwrap();
        let t2 = dag
            .intern_node(
                Some(r),
                "system",
                format!("Shared tools schema tpl={tpl}").into_bytes(),
                Some(400),
            )
            .unwrap();
        for branch in 0..4usize {
            let b = dag
                .intern_node(
                    Some(t2),
                    "user",
                    format!("workflow tpl={tpl} branch={branch}").into_bytes(),
                    Some(150),
                )
                .unwrap();
            for leaf_idx in 0..3usize {
                let l = dag
                    .intern_node(
                        Some(b),
                        "assistant",
                        format!("reply branch={branch} leaf={leaf_idx}").into_bytes(),
                        Some(100),
                    )
                    .unwrap();
                for dup in 0..2usize {
                    let tid = dag.trajectory_count();
                    dag.add_trajectory_with_head(
                        l,
                        make_meta(tid, false, 1.0, 0.05 + dup as f64 * 0.001, "acme"),
                    )
                    .unwrap();
                }
            }
        }
    }

    // Verify dynamic token normalizer collapses disparate headers identically.
    let norm0 = normalize_dynamic_prompt_tokens(&dag.nodes()[0].payload);
    let norm4 = normalize_dynamic_prompt_tokens(
        &dag.nodes()
            .iter()
            .filter(|n| n.parent.is_none())
            .nth(4)
            .unwrap()
            .payload,
    );
    assert_eq!(norm0, norm4);

    // 1. Test `R = 8` replicas with counterfactual dynamic-root stripping.
    let cfg = KvCounterfactualConfig {
        input_usd_per_1m: 3.0,
        cached_input_usd_per_1m: 0.30,
        strip_dynamic_root_prefix: true,
        max_context_turns: None,
        num_gpu_replicas: 8,
        max_load_imbalance: 0.15,
        monthly_scale_factor: 30.0,
    };
    let res = dag.simulate_kv_counterfactual_and_routing(&cfg).unwrap();
    assert_eq!(res.baseline.unique_roots, 48);
    assert_eq!(res.counterfactual.unique_roots, 4);
    assert!(res.counterfactual_collapsed_nodes > 0);
    assert!(res.counterfactual.kv_hit_ratio > res.baseline.kv_hit_ratio);
    assert!(res.counterfactual_snapshot_savings_usd > 0.0);
    assert!(res.monthly_counterfactual_savings_usd > 0.0);
    assert!(res.routing.merkle_routing_hit_ratio >= res.routing.random_routing_hit_ratio);
    assert!(
        res.routing.merkle_multiturn_hit_ratio > res.routing.stateless_l7_random_multiturn_hit_ratio
    );
    assert_eq!(res.routing.replica_token_loads.len(), 8);
    assert_eq!(
        res.routing.replica_trajectory_counts.iter().sum::<u64>() as usize,
        dag.trajectory_count()
    );

    // 2. Verify BIT-FOR-BIT parity of R-replica Merkle Prefix-Affinity Routing on baseline DAG
    //    against an independent flat `HashSet<(replica_id, node_hash)>` oracle!
    let base_cfg = KvCounterfactualConfig {
        strip_dynamic_root_prefix: false,
        max_context_turns: None,
        num_gpu_replicas: 8,
        ..cfg.clone()
    };
    let base_res = dag
        .simulate_kv_counterfactual_and_routing(&base_cfg)
        .unwrap();

    let rule_map: HashMap<[u8; 32], usize> = base_res
        .routing
        .rules
        .iter()
        .map(|r| (r.prefix_hash, r.replica_id))
        .collect();

    let mut seen_merkle: HashSet<(usize, [u8; 32])> = HashSet::new();
    let mut flat_merkle_cached = 0u64;
    let mut flat_merkle_uncached = 0u64;

    for traj_idx in 0..dag.trajectory_count() {
        let chain = dag.reconstruct_trajectory_nodes(traj_idx);
        // Find matching prefix rule along the trajectory chain (deepest matching rule).
        let assigned_replica = chain
            .iter()
            .rev()
            .find_map(|&nid| rule_map.get(&dag.get_node(nid).unwrap().hash).copied())
            .expect("every trajectory must match a routing rule");
        for &nid in &chain {
            let node = dag.get_node(nid).unwrap();
            if seen_merkle.insert((assigned_replica, node.hash)) {
                flat_merkle_uncached += node.token_count as u64;
            } else {
                flat_merkle_cached += node.token_count as u64;
            }
        }
    }
    assert_eq!(
        base_res.routing.merkle_routing_cached_tokens,
        flat_merkle_cached
    );
    assert_eq!(
        base_res.routing.merkle_routing_uncached_tokens,
        flat_merkle_uncached
    );

    // 3. Test `max_context_turns = Some(2)` truncation.
    let trunc_res = dag
        .simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
            strip_dynamic_root_prefix: true,
            max_context_turns: Some(2),
            num_gpu_replicas: 4,
            ..cfg.clone()
        })
        .unwrap();
    // Every trajectory truncated to 2 turns: 800 + 400 = 1200 tokens per trajectory.
    assert_eq!(
        trunc_res.counterfactual.total_prefill_tokens,
        (dag.trajectory_count() as u64) * 1200
    );

    // 4. Test `num_gpu_replicas = 72` (> 64 to exercise multi-word bitset path!).
    let wide_res = dag
        .simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
            num_gpu_replicas: 72,
            ..cfg.clone()
        })
        .unwrap();
    assert_eq!(wide_res.routing.replica_token_loads.len(), 72);
    assert!(
        wide_res.routing.merkle_routing_hit_ratio >= wide_res.routing.random_routing_hit_ratio
    );

    // 5. Invalid configurations rejected cleanly.
    assert!(matches!(
        dag.simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
            num_gpu_replicas: 0,
            ..cfg.clone()
        }),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        dag.simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
            input_usd_per_1m: -1.0,
            ..cfg.clone()
        }),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        dag.simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
            max_context_turns: Some(0),
            ..cfg
        }),
        Err(DbError::InvalidArgument(_))
    ));
}

#[test]
fn e2e_stack_safety_50000_deep_chain() {
    const DEPTH: usize = 50_000;
    let mut raw_nodes = Vec::with_capacity(DEPTH);
    let mut prev_hash: Option<[u8; 32]> = None;

    for i in 0..DEPTH {
        let payload = if i == 0 {
            b"deep_origin_token aws=AKIAIOSFODNN7EXAMPLE".to_vec()
        } else if i == DEPTH - 1 {
            b"deep_leaf_token".to_vec()
        } else {
            format!("turn_{i}").into_bytes()
        };
        let hash = compute_prefix_hash(prev_hash, "assistant", &payload);
        raw_nodes.push(RawDagNode {
            hash,
            parent_hash: prev_hash,
            role: "assistant".into(),
            payload,
            token_count: Some(4),
        });
        prev_hash = Some(hash);
    }

    let head_hash = prev_hash.unwrap();
    // Reverse input order to stress-test iterative Kahn's topological sort without recursion!
    raw_nodes.reverse();

    let dag = FactorizedMerkleDag::from_raw_nodes(
        raw_nodes,
        vec![RawTrajectoryEndpoint {
            span_id: "sp-deep".into(),
            trace_id: "tr-deep".into(),
            head_hash,
            failed: true,
            reward: 0.0,
            latency_ms: 999.0,
            cost_usd: 1.5,
            model: "claude-sonnet-4".into(),
            tenant_id: "stress".into(),
        }],
    )
    .expect("50,000-deep chain must build cleanly without stack overflow");

    assert_eq!(dag.node_count(), DEPTH);
    assert_eq!(dag.compression_stats().max_depth, DEPTH as u32);
    assert_eq!(dag.reconstruct_trajectory_nodes(0).len(), DEPTH);

    // Run all 4 operators on the 50,000-deep chain.
    let pat = dag
        .scan_patterns_semiring(&["deep_origin_token", "deep_leaf_token"], false)
        .unwrap();
    assert_eq!(pat.matched_trajectories.len(), 1);
    assert_eq!(pat.matched_trajectories[0].match_mask, 0b11);
    assert_eq!(pat.matched_trajectories[0].first_intro_depth, 1);

    let pii = dag.scan_pii_secrets_semiring().unwrap();
    assert_eq!(pii.matched_trajectories.len(), 1);
    assert!(pii.matched_trajectories[0].has_kind(PiiSecretKind::ApiKey));
    assert_eq!(pii.matched_trajectories[0].first_intro_depth, 1);

    let bm25 = dag
        .search_bm25_factorized("deep_origin_token deep_leaf_token", 5)
        .unwrap();
    assert_eq!(bm25.hits.len(), 1);
    assert_eq!(bm25.hits[0].term_frequencies, vec![1, 1]);

    let forks = dag
        .discover_causal_failure_forks(&CausalForkConfig::default())
        .unwrap();
    assert!(forks.findings.is_empty());

    let kv = dag
        .simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig::default())
        .unwrap();
    assert_eq!(kv.baseline.total_prefill_tokens, (DEPTH as u64) * 4);
}

#[test]
fn e2e_adversarial_cycle_and_corruption_rejection() {
    let h1 = compute_prefix_hash(None, "user", b"node-1");
    let h2 = compute_prefix_hash(Some(h1), "assistant", b"node-2");
    let h3 = compute_prefix_hash(Some(h2), "tool", b"node-3");

    // 1. Self-loop
    let self_loop = vec![RawDagNode {
        hash: h1,
        parent_hash: Some(h1),
        role: "user".into(),
        payload: b"node-1".to_vec(),
        token_count: Some(2),
    }];
    assert!(matches!(
        FactorizedMerkleDag::from_raw_nodes(self_loop, Vec::new()),
        Err(DbError::Corruption(_))
    ));

    // 2. 3-cycle (`h1 -> h2 -> h3 -> h1`)
    let cycle3 = vec![
        RawDagNode {
            hash: h1,
            parent_hash: Some(h3),
            role: "user".into(),
            payload: b"node-1".to_vec(),
            token_count: Some(2),
        },
        RawDagNode {
            hash: h2,
            parent_hash: Some(h1),
            role: "assistant".into(),
            payload: b"node-2".to_vec(),
            token_count: Some(2),
        },
        RawDagNode {
            hash: h3,
            parent_hash: Some(h2),
            role: "tool".into(),
            payload: b"node-3".to_vec(),
            token_count: Some(2),
        },
    ];
    assert!(matches!(
        FactorizedMerkleDag::from_raw_nodes(cycle3, Vec::new()),
        Err(DbError::Corruption(_))
    ));

    // 3. Valid root + disconnected 2-cycle
    let root_h = compute_prefix_hash(None, "system", b"valid-root");
    let mixed = vec![
        RawDagNode {
            hash: root_h,
            parent_hash: None,
            role: "system".into(),
            payload: b"valid-root".to_vec(),
            token_count: Some(2),
        },
        RawDagNode {
            hash: h1,
            parent_hash: Some(h2),
            role: "user".into(),
            payload: b"c1".to_vec(),
            token_count: Some(2),
        },
        RawDagNode {
            hash: h2,
            parent_hash: Some(h1),
            role: "assistant".into(),
            payload: b"c2".to_vec(),
            token_count: Some(2),
        },
    ];
    assert!(matches!(
        FactorizedMerkleDag::from_raw_nodes(mixed, Vec::new()),
        Err(DbError::Corruption(_))
    ));

    // 4. Dangling parent hash
    let dangling = vec![RawDagNode {
        hash: h2,
        parent_hash: Some(h1),
        role: "assistant".into(),
        payload: b"orphan".to_vec(),
        token_count: Some(2),
    }];
    assert!(matches!(
        FactorizedMerkleDag::from_raw_nodes(dangling, Vec::new()),
        Err(DbError::NotFound(_))
    ));

    // 5. Out-of-bounds parent & head_node
    let mut dag = FactorizedMerkleDag::new();
    assert!(matches!(
        dag.intern_node(Some(0), "user", b"bad".to_vec(), None),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        dag.add_trajectory_with_head(0, make_meta(0, false, 0.0, 0.0, "t")),
        Err(DbError::InvalidArgument(_))
    ));
}

#[test]
fn e2e_from_db_live_trajectdb_and_strict_tenant_isolation() {
    let dir = temp_db_dir("tenant_isolation");
    let _ = fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open TrajectDb");

    let shared_sys = ChatMessage::new(
        "system",
        "Shared enterprise agent system prompt timestamp=2026-12-05T10:00:00Z",
    );

    let mut spans = Vec::new();
    // Tenant Alpha: 10 healthy spans + 10 failing spans on a faulty tool fork (with AWS key leak).
    for i in 0..20usize {
        let is_faulty = i >= 10;
        let tid = TraceId::new_random();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("alpha-span-{i}"),
            kind: SpanKind::Llm,
            model: "claude-sonnet-4".into(),
            start_ns: 1_000_000,
            end_ns: 2_500_000,
            status: if is_faulty {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            },
            cost_usd: 0.12,
            input_messages: vec![
                shared_sys.clone(),
                ChatMessage::new(
                    "tool",
                    if is_faulty {
                        "alpha_faulty_tool aws_key=AKIAIOSFODNN7EXAMPLE alpha_unique_marker"
                    } else {
                        "alpha_healthy_tool alpha_unique_marker"
                    },
                ),
            ],
            ..Span::default()
        };
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("tenant-alpha".into()));
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant-alpha".into()));
        spans.push(sp);

        db.put_rl_signal(RlSignal {
            signal_id: format!("sig-alpha-{i}"),
            trace_id: tid,
            step_index: 1,
            outcome_reward: Some(if is_faulty { 0.0 } else { 1.0 }),
            ..RlSignal::default()
        })
        .unwrap();
    }

    // Tenant Alpha deleted tombstone span (must NEVER appear in `from_db`!).
    let mut deleted_sp = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "alpha-deleted".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        input_messages: vec![
            shared_sys.clone(),
            ChatMessage::new("user", "deleted_tombstone_secret_token"),
        ],
        ..Span::default()
    };
    deleted_sp
        .attributes
        .insert("tenant_id".into(), JsonValue::String("tenant-alpha".into()));
    deleted_sp
        .attributes
        .insert("is_deleted".into(), JsonValue::Int(1));
    spans.push(deleted_sp);

    // Tenant Beta: 12 spans with completely distinct secrets & BM25 marker (sharing `shared_sys`).
    for i in 0..12usize {
        let tid = TraceId::new_random();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("beta-span-{i}"),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000_000,
            end_ns: 3_000_000,
            status: SpanStatus::Error,
            cost_usd: 0.50,
            input_messages: vec![
                shared_sys.clone(),
                ChatMessage::new(
                    "tool",
                    "beta_only_secret_token ghp_1234567890abcdefghijklmnopqrstuvwxyz",
                ),
            ],
            ..Span::default()
        };
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("tenant-beta".into()));
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant-beta".into()));
        spans.push(sp);

        db.put_score(EvalScore {
            score_id: format!("sc-beta-{i}"),
            trace_id: tid,
            span_id: None,
            name: "reward".into(),
            value_num: Some(0.25),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::UnitTest,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    db.ingest_spans(spans).expect("ingest spans");
    db.flush().expect("flush db");

    // Build factorized DAG strictly for `tenant-alpha`.
    let alpha_dag = FactorizedMerkleDag::from_db(&db, Some("tenant-alpha"))
        .expect("from_db tenant-alpha");
    assert_eq!(alpha_dag.trajectory_count(), 20);
    assert!(alpha_dag
        .trajectories()
        .iter()
        .all(|t| t.tenant_id == "tenant-alpha"));

    // Tenant Beta's token & deleted tombstone token must NEVER leak into Tenant Alpha!
    let leak_bm25 = alpha_dag
        .search_bm25_factorized("beta_only_secret_token deleted_tombstone_secret_token", 10)
        .unwrap();
    assert_eq!(leak_bm25.hits.len(), 0);

    let alpha_bm25 = alpha_dag
        .search_bm25_factorized("alpha_unique_marker", 30)
        .unwrap();
    assert_eq!(alpha_bm25.hits.len(), 20);

    // PII scan in Tenant Alpha sees ONLY AWS key (10 spans), NOT Tenant Beta's GitHub PAT!
    let alpha_pii = alpha_dag.scan_pii_secrets_semiring().unwrap();
    assert_eq!(alpha_pii.matched_trajectories.len(), 10);
    assert_eq!(
        alpha_pii.per_kind_trajectory_counts[PiiSecretKind::ApiKey.bit_index()],
        10
    );
    let pat_gh = alpha_dag
        .scan_patterns_semiring(&["ghp_1234567890"], false)
        .unwrap();
    assert_eq!(pat_gh.matched_trajectories.len(), 0);

    // Causal failure fork in Tenant Alpha pinpoints `alpha_faulty_tool` with exact reward delta!
    let alpha_forks = alpha_dag
        .discover_causal_failure_forks(&CausalForkConfig {
            min_support: 5,
            ..CausalForkConfig::default()
        })
        .unwrap();
    assert_eq!(alpha_forks.findings.len(), 1);
    assert!(alpha_forks.findings[0]
        .payload_preview
        .contains("alpha_faulty_tool"));
    assert!((alpha_forks.findings[0].child_fail_rate - 1.0).abs() < 1e-12);
    assert!((alpha_forks.findings[0].parent_fail_rate - 0.5).abs() < 1e-12);
    assert!((alpha_forks.findings[0].reward_delta - (-0.5)).abs() < 1e-12);

    // Verify RBAC/RLS enforcement via `from_db_with_role`.
    db.create_role(RoleDef {
        role_name: "beta_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "beta_only_pol".into(),
        role_name: "beta_reader".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant-beta".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "no_spans_role".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["datasets".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // `beta_reader` asking for `tenant-alpha` gets 0 rows (RLS blocks tenant-alpha!).
    let rls_blocked = FactorizedMerkleDag::from_db_with_role(
        &db,
        Some("tenant-alpha"),
        Some("beta_reader"),
    )
    .unwrap();
    assert_eq!(rls_blocked.trajectory_count(), 0);

    // `beta_reader` with no extra filter sees ONLY Tenant Beta's 12 spans.
    let beta_dag =
        FactorizedMerkleDag::from_db_with_role(&db, None, Some("beta_reader")).unwrap();
    assert_eq!(beta_dag.trajectory_count(), 12);
    assert!(beta_dag
        .trajectories()
        .iter()
        .all(|t| t.tenant_id == "tenant-beta"));

    // Role lacking `spans` SELECT permission is rejected with `PermissionDenied`.
    assert!(matches!(
        FactorizedMerkleDag::from_db_with_role(&db, None, Some("no_spans_role")),
        Err(DbError::PermissionDenied(_))
    ));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_exact_determinism_across_unordered_inputs_and_thread_counts() {
    // Build raw nodes from a deterministic tree and permute input order 3 ways.
    let mut base_dag = FactorizedMerkleDag::new();
    for tree in 0..12usize {
        let r = base_dag
            .intern_node(
                None,
                "system",
                format!("root timestamp=2026-12-05T09:{tree:02}:00Z common_sys").into_bytes(),
                Some(500),
            )
            .unwrap();
        for b in 0..4usize {
            let n1 = base_dag
                .intern_node(
                    Some(r),
                    "tool",
                    format!("tree={tree} branch={b} token_alpha").into_bytes(),
                    Some(100),
                )
                .unwrap();
            let n2 = base_dag
                .intern_node(
                    Some(n1),
                    "assistant",
                    if b == 3 {
                        format!("faulty_path email=u{tree}@example.com").into_bytes()
                    } else {
                        format!("ok_path tree={tree} b={b}").into_bytes()
                    },
                    Some(80),
                )
                .unwrap();
            for j in 0..6usize {
                let tid = base_dag.trajectory_count();
                base_dag
                    .add_trajectory_with_head(
                        n2,
                        make_meta(tid, b == 3 && j < 5, if b == 3 { 0.1 } else { 0.9 }, 0.05, "det"),
                    )
                    .unwrap();
            }
        }
    }

    let raw_nodes_orig: Vec<RawDagNode> = base_dag
        .nodes()
        .iter()
        .map(|n| RawDagNode {
            hash: n.hash,
            parent_hash: n.parent.map(|p| base_dag.nodes()[p as usize].hash),
            role: n.role.clone(),
            payload: n.payload.clone(),
            token_count: Some(n.token_count),
        })
        .collect();
    let raw_trajs: Vec<RawTrajectoryEndpoint> = base_dag
        .trajectories()
        .iter()
        .map(|t| RawTrajectoryEndpoint {
            span_id: t.span_id.clone(),
            trace_id: t.trace_id.clone(),
            head_hash: base_dag.nodes()[t.head_node as usize].hash,
            failed: t.failed,
            reward: t.reward,
            latency_ms: t.latency_ms,
            cost_usd: t.cost_usd,
            model: t.model.clone(),
            tenant_id: t.tenant_id.clone(),
        })
        .collect();

    let mut rev_nodes = raw_nodes_orig.clone();
    rev_nodes.reverse();

    let mut shuffled_nodes = raw_nodes_orig.clone();
    let mut rng = SplitMix64::new(0xDE7E_0001);
    for i in (1..shuffled_nodes.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        shuffled_nodes.swap(i, j);
    }

    let d1 = FactorizedMerkleDag::from_raw_nodes(raw_nodes_orig, raw_trajs.clone()).unwrap();
    let d2 = FactorizedMerkleDag::from_raw_nodes(rev_nodes, raw_trajs.clone()).unwrap();
    let d3 = FactorizedMerkleDag::from_raw_nodes(shuffled_nodes, raw_trajs).unwrap();

    // Canonical deterministic Kahn ordering yields identical node arrays across all permutations!
    assert_eq!(d1.nodes(), d2.nodes());
    assert_eq!(d1.nodes(), d3.nodes());

    let kv_cfg = KvCounterfactualConfig::default();
    let fork_cfg = CausalForkConfig {
        min_support: 5,
        ..CausalForkConfig::default()
    };

    let sig = |d: &FactorizedMerkleDag, threads: usize| -> (String, String, String, String, String) {
        (
            d.scan_patterns_semiring_with_threads(&["faulty_path", "token_alpha"], true, threads)
                .unwrap()
                .to_json()
                .to_canonical_string(),
            d.scan_pii_secrets_semiring_with_threads(threads)
                .unwrap()
                .to_json()
                .to_canonical_string(),
            d.search_bm25_factorized_with_config(
                "faulty_path token_alpha",
                &Bm25Config::default(),
                threads,
            )
            .unwrap()
            .to_json()
            .to_canonical_string(),
            d.discover_causal_failure_forks(&fork_cfg)
                .unwrap()
                .to_json()
                .to_canonical_string(),
            d.simulate_kv_counterfactual_and_routing(&kv_cfg)
                .unwrap()
                .to_json()
                .to_canonical_string(),
        )
    };

    let ref_sig = sig(&d1, 1);
    assert_eq!(ref_sig, sig(&d1, 4));
    assert_eq!(ref_sig, sig(&d2, 1));
    assert_eq!(ref_sig, sig(&d3, 4));

    // Confirm standalone `add_trajectory` API also works seamlessly.
    let mut small = FactorizedMerkleDag::new();
    let turns = [
        TurnInput::with_tokens("system", b"hello world", 4),
        TurnInput::new("user", b"question about merkle"),
    ];
    let idx = small
        .add_trajectory(&turns, make_meta(0, false, 1.0, 0.01, "small"))
        .unwrap();
    assert_eq!(idx, 0);
    assert_eq!(small.node_count(), 2);
}
