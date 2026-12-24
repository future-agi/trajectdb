//! End-to-end integration tests for TrajectDB v1.9.0 Track 1:
//! Native AI Agent Context-Compaction Engine (`CompactionEdge`, iterative `O(|V|)` rehydration,
//! dropped-entity recall forensics, KV-cache cliff attribution, fleet failure causality,
//! KMS TDE persistence, fail-closed tenant isolation, cycle/depth DoS guards, and Edge/WASM sync).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::crypto::blake3;
use trajectdb::edge_compaction::{
    EdgeCompactionLedger, EdgeCompactionRecord, EdgeRehydrateMode, EntityKind,
};
use trajectdb::error::DbError;
use trajectdb::model::ids::{Hash256, SpanId};
use trajectdb::model::span::{ChatMessage, ToolCall};
use trajectdb::query::compaction::{
    analyze_compaction, analyze_compaction_with_turns, analyze_fleet_compaction_causality,
    rehydrate_trajectory, rehydrate_trajectory_with_handle, sha256_messages, CompactionFactorKind,
    FleetCausalityConfig, KvCliffAttribution, RehydrateMode, TraceOutcomeInput,
};
use trajectdb::storage::merkle_dag::{
    CompactionEdge, MerkleDagStore, EDGE_COMPACTION_SUMMARY, MAX_COMPACTION_CHAIN_DEPTH,
};

fn temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "trajectdb_v190_{prefix}_{}",
        SpanId::new_random().to_hex()
    ))
}

/// Helper building a realistic 3-level nested compacted trace with 14 original messages `[m0..m13]`:
/// - Round 1 (`seq=1`): compacts `[N1, N2, N3, N4]` -> `S1` (under `N0`)
/// - Round 2 (`seq=2`): compacts `[S1, N5, N6, N7]` -> `S2` (under `N0`)
/// - Round 3 (`seq=3`): compacts `[S2, N8, N9, N10]` -> `S3` (under `N0`)
/// - Live tail after Round 3: `[N0, S3, N11, N12, N13]`
struct ThreeLevelFixture {
    original_messages: Vec<ChatMessage>,
    s1_msg: ChatMessage,
    s2_msg: ChatMessage,
    s3_msg: ChatMessage,
    edges: Vec<CompactionEdge>,
    final_head: [u8; 32],
}

fn build_three_level_nested_trace(
    dag: &mut MerkleDagStore,
    trace_id: &str,
    tenant_id: &str,
) -> ThreeLevelFixture {
    let m0 = ChatMessage::new(
        "system",
        "You are a frontier Rust systems agent. NEVER modify Cargo.toml or Cargo.lock.",
    );
    let m1 = ChatMessage::new(
        "user",
        "Investigate E0597 lifetime error in src/storage/wal.rs with timeout 500ms.",
    );
    let m2 = ChatMessage {
        role: "assistant".into(),
        content: "Reading src/storage/wal.rs via fs_read.".into(),
        name: None,
        tool_call_id: None,
        parts: None,
        tool_calls: vec![ToolCall {
            id: "call_1".into(),
            name: "fs_read".into(),
            arguments: r#"{"path":"src/storage/wal.rs"}"#.into(),
        }],
    };
    let m3 = ChatMessage {
        role: "tool".into(),
        content: "Observed BorrowError inside wal_commit_frame at 0x8000_0000.".into(),
        name: Some("fs_read".into()),
        tool_call_id: Some("call_1".into()),
        parts: None,
        tool_calls: Vec::new(),
    };
    let m4 = ChatMessage::new(
        "assistant",
        "Identified mutable borrow overlap in wal_commit_frame in src/storage/wal.rs.",
    );
    let m5 = ChatMessage::new("user", "Check src/storage/merkle_dag.rs for replay hooks.");
    let m6 = ChatMessage::new(
        "assistant",
        "Inspected load_dag_nodes_from_offset in src/storage/merkle_dag.rs.",
    );
    let m7 = ChatMessage::new("user", "Verify endpoint https://api.trajectdb.internal/v1/health.");
    let m8 = ChatMessage::new(
        "assistant",
        "Checked health endpoint; encountered HTTP 503 under burst load.",
    );
    let m9 = ChatMessage::new("user", "Tune flush batch size to 64KiB.");
    let m10 = ChatMessage::new(
        "assistant",
        "Updated flush batch size to 64KiB and verified v1.9.0 invariants.",
    );
    let m11 = ChatMessage::new("user", "Run final regression checks.");
    let m12 = ChatMessage::new("assistant", "All unit tests pass with 0 warnings.");
    let m13 = ChatMessage::new("user", "Ready to ship!");

    // Pre-compaction 1: [m0, m1, m2, m3, m4]
    let (h4, _) = dag
        .intern_messages(&[m0.clone(), m1.clone(), m2.clone(), m3.clone(), m4.clone()])
        .unwrap();
    let c1 = dag.node_chain(h4.unwrap()).unwrap();
    let (n1, n2, n3, n4) = (
        c1[1].node_hash.0,
        c1[2].node_hash.0,
        c1[3].node_hash.0,
        c1[4].node_hash.0,
    );

    // Round 1 summary + turns 5..7: [m0, s1, m5, m6, m7]
    let s1_msg = ChatMessage::new(
        "system",
        "[Summary #1] Fixed E0597 BorrowError in wal_commit_frame (src/storage/wal.rs, 500ms, fs_read).",
    );
    let (h7, _) = dag
        .intern_messages(&[m0.clone(), s1_msg.clone(), m5.clone(), m6.clone(), m7.clone()])
        .unwrap();
    let c2 = dag.node_chain(h7.unwrap()).unwrap();
    let (s1, n5, n6, n7) = (
        c2[1].node_hash.0,
        c2[2].node_hash.0,
        c2[3].node_hash.0,
        c2[4].node_hash.0,
    );

    let mut meta1 = BTreeMap::new();
    meta1.insert("round".into(), "1".into());
    let edge1 = CompactionEdge::new(
        trace_id,
        tenant_id,
        1,
        n4,
        vec![n1, n2, n3, n4],
        s1,
        Some(n5),
        4000,
        500,
        1_700_000_001_000,
        "sliding_summary",
        meta1,
    );

    // Round 2 summary + turns 8..10: [m0, s2, m8, m9, m10]
    let s2_msg = ChatMessage::new(
        "system",
        "[Summary #2] src/storage/wal.rs E0597 fixed; checked src/storage/merkle_dag.rs and https://api.trajectdb.internal/v1/health.",
    );
    let (h10, _) = dag
        .intern_messages(&[m0.clone(), s2_msg.clone(), m8.clone(), m9.clone(), m10.clone()])
        .unwrap();
    let c3 = dag.node_chain(h10.unwrap()).unwrap();
    let (s2, n8, n9, n10) = (
        c3[1].node_hash.0,
        c3[2].node_hash.0,
        c3[3].node_hash.0,
        c3[4].node_hash.0,
    );
    let edge2 = CompactionEdge::new(
        trace_id,
        tenant_id,
        2,
        n7,
        vec![s1, n5, n6, n7],
        s2,
        Some(n8),
        3500,
        450,
        1_700_000_002_000,
        "hierarchical_rollup",
        BTreeMap::new(),
    );

    // Round 3 summary + turns 11..13: [m0, s3, m11, m12, m13]
    let s3_msg = ChatMessage::new(
        "system",
        "[Summary #3] Fixed E0597 in src/storage/wal.rs, tuned 64KiB flush for v1.9.0, handled HTTP 503.",
    );
    let (h13, _) = dag
        .intern_messages(&[
            m0.clone(),
            s3_msg.clone(),
            m11.clone(),
            m12.clone(),
            m13.clone(),
        ])
        .unwrap();
    let c4 = dag.node_chain(h13.unwrap()).unwrap();
    let (s3, n11, n13) = (c4[1].node_hash.0, c4[2].node_hash.0, c4[4].node_hash.0);
    let edge3 = CompactionEdge::new(
        trace_id,
        tenant_id,
        3,
        n10,
        vec![s2, n8, n9, n10],
        s3,
        Some(n11),
        3000,
        300,
        1_700_000_003_000,
        "hierarchical_rollup",
        BTreeMap::new(),
    );

    dag.record_compaction_edge(edge1.clone()).unwrap();
    dag.record_compaction_edge(edge2.clone()).unwrap();
    dag.record_compaction_edge(edge3.clone()).unwrap();
    dag.record_trace_head(trace_id, tenant_id, n13).unwrap();
    dag.sync().unwrap();

    ThreeLevelFixture {
        original_messages: vec![m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13],
        s1_msg,
        s2_msg,
        s3_msg,
        edges: vec![edge1, edge2, edge3],
        final_head: n13,
    }
}

// ================================================================================================
// Test 1: Multi-round (3-level nested) compaction persistence under plaintext AND KMS TDE
// ================================================================================================
#[test]
fn test_e2e_1_multi_round_persistence_plaintext_and_kms_tde() {
    let dir_plain = temp_dir("t1_plain");
    let dir_kms = temp_dir("t1_kms");

    // 1A. Plaintext persistence + torn tail crash recovery + JSON roundtrip.
    let expected_sha = {
        let mut dag = MerkleDagStore::open(&dir_plain).unwrap();
        let fx = build_three_level_nested_trace(&mut dag, "trace-nested-plain", "tenant-acme");
        assert_eq!(dag.compaction_edge_count(), 3);
        assert_eq!(
            dag.trace_head("trace-nested-plain", "tenant-acme").unwrap(),
            Some(fx.final_head)
        );
        // Verify CompactionEdge JSON roundtrip
        for e in &fx.edges {
            let j = e.to_json();
            assert_eq!(
                j.get("edge_type").and_then(|v| v.as_str()),
                Some(EDGE_COMPACTION_SUMMARY)
            );
            let parsed = CompactionEdge::from_json(&j).unwrap();
            assert_eq!(&parsed, e);
        }
        sha256_messages(&fx.original_messages)
    };

    // Simulate power-loss torn tail frame at end of compaction_edges.log
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(dir_plain.join("compaction_edges.log"))
            .unwrap();
        f.write_all(b"TCE1\x00\x00\x00\x00\x99\x00\x00\x00TRUNCATED_TAIL")
            .unwrap();
    }

    {
        let dag = MerkleDagStore::open(&dir_plain).unwrap();
        let loaded = dag
            .compaction_edges_for_trace("trace-nested-plain", "tenant-acme")
            .unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(
            loaded.iter().map(|e| e.compaction_seq).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let full = rehydrate_trajectory(
            &dag,
            "trace-nested-plain",
            "tenant-acme",
            RehydrateMode::FullLossless,
        )
        .unwrap();
        assert_eq!(full.turns.len(), 14);
        assert_eq!(full.compactions_traversed, 3);
        assert_eq!(full.sha256_digest, expected_sha);

        // Vault-only KeyRing (no master key) must cleanly open plaintext log!
        let vault_only = KeyRing::new_named_vault_only();
        assert!(!vault_only.has_master_key());
        let dag_vault = MerkleDagStore::open_with_keyring(&dir_plain, Some(vault_only)).unwrap();
        assert_eq!(
            dag_vault
                .compaction_edges_for_trace("trace-nested-plain", "tenant-acme")
                .unwrap()
                .len(),
            3
        );
    }

    // 1B. KMS AEAD TDE persistence + zero plaintext leakage + fail-closed key enforcement.
    let kr = KeyRing::new(1, [0x42u8; 32]).with_cipher_suite(CipherSuite::Aes256Gcm);
    let expected_kms_sha = {
        let mut dag = MerkleDagStore::open_with_keyring(&dir_kms, Some(kr.clone())).unwrap();
        let fx = build_three_level_nested_trace(&mut dag, "trace-classified-kms", "tenant-vault");
        sha256_messages(&fx.original_messages)
    };

    // Inspect raw bytes on disk: MUST NOT leak trace_id, tenant_id, or strategy in plaintext!
    let raw_log = fs::read(dir_kms.join("compaction_edges.log")).unwrap();
    assert!(!raw_log.is_empty());
    for secret in &[
        b"trace-classified-kms".as_slice(),
        b"tenant-vault".as_slice(),
        b"hierarchical_rollup".as_slice(),
        b"sliding_summary".as_slice(),
    ] {
        assert!(
            !raw_log.windows(secret.len()).any(|w| w == *secret),
            "KMS AEAD compaction_edges.log leaked plaintext bytes"
        );
    }

    // Opening encrypted store without KeyRing MUST fail closed
    assert!(MerkleDagStore::open(&dir_kms).is_err());
    // Opening encrypted store with wrong key MUST fail closed
    let wrong_kr = KeyRing::new(1, [0x99u8; 32]);
    assert!(MerkleDagStore::open_with_keyring(&dir_kms, Some(wrong_kr)).is_err());
    // Downgrade protection: opening plaintext store WITH a master KeyRing MUST fail closed
    assert!(MerkleDagStore::open_with_keyring(&dir_plain, Some(kr.clone())).is_err());

    // Reopening encrypted store with the right KeyRing restores 100% of edges & turns bit-exactly!
    let reopened = MerkleDagStore::open_with_keyring(&dir_kms, Some(kr)).unwrap();
    let full_kms = rehydrate_trajectory(
        &reopened,
        "trace-classified-kms",
        "tenant-vault",
        RehydrateMode::FullLossless,
    )
    .unwrap();
    assert_eq!(full_kms.turns.len(), 14);
    assert_eq!(full_kms.compactions_traversed, 3);
    assert_eq!(full_kms.sha256_digest, expected_kms_sha);
    assert!(full_kms.to_json().get("sha256_digest").is_some());

    let _ = fs::remove_dir_all(&dir_plain);
    let _ = fs::remove_dir_all(&dir_kms);
}

// ================================================================================================
// Test 2: ExactLlmView vs FullLossless vs AtTurn(N) bit-exact parity across 3-level nesting
// ================================================================================================
#[test]
fn test_e2e_2_rehydrate_modes_exact_bit_parity() {
    let dir = temp_dir("t2_modes");
    let mut dag = MerkleDagStore::open(&dir).unwrap();
    let fx = build_three_level_nested_trace(&mut dag, "trace-modes", "tenant-1");
    let m = &fx.original_messages;

    // ExactLlmView: [m0, s3, m11, m12, m13]
    let exact = rehydrate_trajectory(&dag, "trace-modes", "tenant-1", RehydrateMode::ExactLlmView)
        .unwrap();
    let expected_exact = vec![
        m[0].clone(),
        fx.s3_msg.clone(),
        m[11].clone(),
        m[12].clone(),
        m[13].clone(),
    ];
    assert_eq!(exact.messages(), expected_exact);
    assert_eq!(exact.sha256_digest, sha256_messages(&expected_exact));
    assert_eq!(exact.compactions_traversed, 1);
    assert_eq!(exact.boundaries.len(), 1);
    assert_eq!(exact.boundaries[0].compaction_seq, 3);
    assert_eq!(exact.boundaries[0].start_turn_index, 1);
    assert_eq!(exact.boundaries[0].end_turn_index, 2);

    // FullLossless: [m0, m1, ..., m13] (100% of original uncompacted turns!)
    let full = rehydrate_trajectory(&dag, "trace-modes", "tenant-1", RehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(full.messages(), fx.original_messages);
    assert_eq!(full.sha256_digest, sha256_messages(&fx.original_messages));
    assert_eq!(full.compactions_traversed, 3);
    assert_eq!(full.boundaries.len(), 3);
    assert_eq!(
        (
            full.boundaries[0].compaction_seq,
            full.boundaries[0].start_turn_index,
            full.boundaries[0].end_turn_index
        ),
        (1, 1, 5)
    );
    assert_eq!(
        (
            full.boundaries[1].compaction_seq,
            full.boundaries[1].start_turn_index,
            full.boundaries[1].end_turn_index
        ),
        (2, 1, 8)
    );
    assert_eq!(
        (
            full.boundaries[2].compaction_seq,
            full.boundaries[2].start_turn_index,
            full.boundaries[2].end_turn_index
        ),
        (3, 1, 11)
    );
    assert!(full.reconstructed_tokens == full.original_uncompacted_tokens);
    assert!(exact.reconstructed_tokens < full.original_uncompacted_tokens);

    // AtTurn(N) across EVERY compaction boundary transition!
    let check_at_turn = |turn_idx: usize, expected: &[ChatMessage]| {
        let got = rehydrate_trajectory(
            &dag,
            "trace-modes",
            "tenant-1",
            RehydrateMode::AtTurn(turn_idx),
        )
        .unwrap();
        assert_eq!(
            got.messages(),
            expected,
            "AtTurn({turn_idx}) message sequence mismatch"
        );
        assert_eq!(
            got.sha256_digest,
            sha256_messages(expected),
            "AtTurn({turn_idx}) SHA-256 digest mismatch"
        );
    };

    check_at_turn(0, &m[0..=0]);
    check_at_turn(3, &m[0..=3]);
    check_at_turn(4, &m[0..=4]); // right before Compaction #1
    check_at_turn(5, &[m[0].clone(), fx.s1_msg.clone(), m[5].clone()]); // right after Compaction #1
    check_at_turn(
        7,
        &[
            m[0].clone(),
            fx.s1_msg.clone(),
            m[5].clone(),
            m[6].clone(),
            m[7].clone(),
        ],
    ); // right before Compaction #2
    check_at_turn(8, &[m[0].clone(), fx.s2_msg.clone(), m[8].clone()]); // right after Compaction #2
    check_at_turn(
        10,
        &[
            m[0].clone(),
            fx.s2_msg.clone(),
            m[8].clone(),
            m[9].clone(),
            m[10].clone(),
        ],
    ); // right before Compaction #3
    check_at_turn(11, &[m[0].clone(), fx.s3_msg.clone(), m[11].clone()]); // right after Compaction #3
    check_at_turn(13, &expected_exact); // final turn == ExactLlmView!

    // Out-of-bounds AtTurn rejected cleanly
    assert!(matches!(
        rehydrate_trajectory(&dag, "trace-modes", "tenant-1", RehydrateMode::AtTurn(14)),
        Err(DbError::InvalidArgument(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

// ================================================================================================
// Test 3: Dropped-entity / fact recall forensics catching file paths, error codes, tool constraints
// ================================================================================================
#[test]
fn test_e2e_3_dropped_entity_fact_recall_forensics() {
    let dir = temp_dir("t3_entities");
    let mut dag = MerkleDagStore::open(&dir).unwrap();

    let sys = ChatMessage::new("system", "Engineering assistant.");
    let u1 = ChatMessage::new(
        "user",
        "HARD RULE: NEVER modify Cargo.toml or Cargo.lock. MUST preserve fail-closed tenant checks. \
         Fix E0597 and TimeoutError in src/storage/wal.rs and src/crypto/aead.rs. \
         See https://api.trajectdb.internal/v1/compaction (HTTP 503, threshold 64KiB, magic 0x8000_0000, version v1.9.0).",
    );
    let a1 = ChatMessage {
        role: "assistant".into(),
        content: "Calling fs_read and run_cargo_check on wal_commit_frame and MerkleDagStore.".into(),
        name: None,
        tool_call_id: None,
        parts: None,
        tool_calls: vec![
            ToolCall {
                id: "tc1".into(),
                name: "fs_read".into(),
                arguments: r#"{"path":"src/storage/wal.rs"}"#.into(),
            },
            ToolCall {
                id: "tc2".into(),
                name: "run_cargo_check".into(),
                arguments: r#"{"target":"wasm32-unknown-unknown"}"#.into(),
            },
        ],
    };

    let (h_pre, _) = dag
        .intern_messages(&[sys.clone(), u1.clone(), a1.clone()])
        .unwrap();
    let chain_pre = dag.node_chain(h_pre.unwrap()).unwrap();
    let (n1, n2) = (chain_pre[1].node_hash.0, chain_pre[2].node_hash.0);

    // Trace A: lossy summary that drops key paths, error codes, tool name, URL, hex const, and Cargo.toml constraint!
    let lossy_summary = ChatMessage::new(
        "system",
        "[Lossy Summary] Working on src/storage/wal.rs (wal_commit_frame, 64KiB). Must preserve fail-closed tenant checks.",
    );
    let (h_lossy, _) = dag
        .intern_messages(&[sys.clone(), lossy_summary])
        .unwrap();
    let s_lossy = dag.node_chain(h_lossy.unwrap()).unwrap()[1].node_hash.0;
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-lossy",
        "tenant-f",
        1,
        n2,
        vec![n1, n2],
        s_lossy,
        None,
        5000,
        400,
        1_700_000_010_000,
        "aggressive_truncate",
        BTreeMap::new(),
    ))
    .unwrap();

    let lossy = analyze_compaction(&dag, "trace-lossy", "tenant-f").unwrap();
    assert!((lossy.overall_compression_ratio - 12.5).abs() < 1e-9);
    assert_eq!(lossy.cumulative_tokens_saved, 4600);
    assert!(
        lossy.entity_retention_ratio < 0.50,
        "expected low retention on lossy summary, got {:.3}",
        lossy.entity_retention_ratio
    );
    assert!(
        (lossy.entity_retention_ratio + lossy.entity_drop_rate - 1.0).abs() < 1e-9
    );

    let has_dropped = |kind: EntityKind, substr: &str| {
        lossy
            .dropped_entities
            .iter()
            .any(|e| e.kind == kind && e.value.contains(substr))
    };
    let has_preserved = |kind: EntityKind, substr: &str| {
        lossy
            .preserved_entities
            .iter()
            .any(|e| e.kind == kind && e.value.contains(substr))
    };

    assert!(has_preserved(EntityKind::FilePath, "src/storage/wal.rs"));
    assert!(has_preserved(EntityKind::Identifier, "wal_commit_frame"));
    assert!(has_preserved(EntityKind::NumericConstant, "64KiB"));
    assert!(has_preserved(EntityKind::Constraint, "fail-closed tenant checks"));

    assert!(has_dropped(EntityKind::FilePath, "src/crypto/aead.rs"));
    assert!(has_dropped(EntityKind::ErrorCode, "E0597"));
    assert!(has_dropped(EntityKind::ErrorCode, "TimeoutError"));
    assert!(has_dropped(EntityKind::ErrorCode, "HTTP_503"));
    assert!(has_dropped(
        EntityKind::Url,
        "https://api.trajectdb.internal/v1/compaction"
    ));
    assert!(has_dropped(EntityKind::NumericConstant, "0x8000_0000"));
    assert!(has_dropped(EntityKind::ToolName, "run_cargo_check"));
    assert!(has_dropped(EntityKind::Constraint, "Cargo.toml"));

    // Trace B: high-fidelity summary retaining all critical entities & constraints
    let good_summary = ChatMessage::new(
        "system",
        "[Faithful Summary] NEVER modify Cargo.toml or Cargo.lock; MUST preserve fail-closed tenant checks. \
         Tracked E0597, TimeoutError, HTTP 503 in src/storage/wal.rs and src/crypto/aead.rs \
         (wal_commit_frame, MerkleDagStore, 64KiB, 0x8000_0000, v1.9.0, https://api.trajectdb.internal/v1/compaction). \
         Used tools fs_read and run_cargo_check.",
    );
    let (h_good, _) = dag.intern_messages(&[sys, good_summary]).unwrap();
    let s_good = dag.node_chain(h_good.unwrap()).unwrap()[1].node_hash.0;
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-good",
        "tenant-f",
        1,
        n2,
        vec![n1, n2],
        s_good,
        None,
        5000,
        900,
        1_700_000_020_000,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .unwrap();
    let good = analyze_compaction(&dag, "trace-good", "tenant-f").unwrap();
    assert!(
        good.entity_retention_ratio >= 0.90,
        "expected >=90% retention on faithful summary, got {:.3}; dropped={:?}",
        good.entity_retention_ratio,
        good.dropped_entities
    );

    let _ = fs::remove_dir_all(&dir);
}

// ================================================================================================
// Test 4: KV-cache cliff vs intentional compaction attribution
// ================================================================================================
#[test]
fn test_e2e_4_kv_cache_cliff_vs_intentional_compaction_attribution() {
    let dir = temp_dir("t4_kv");
    let mut dag = MerkleDagStore::open(&dir).unwrap();

    let sys = ChatMessage::new(
        "system",
        "Static cached system prompt instructions. ".repeat(40),
    );
    let mut turn_heads: Vec<Hash256> = Vec::new();
    let mut history = vec![sys.clone()];
    for i in 1..=4 {
        history.push(ChatMessage::new(
            "user",
            format!("Turn {i}: verbose context payload. {}", "token_word ".repeat(30)),
        ));
        let (h, _) = dag.intern_messages(&history).unwrap();
        turn_heads.push(h.unwrap());
    }
    let pre_chain = dag.node_chain(*turn_heads.last().unwrap()).unwrap();
    let pre_head = pre_chain.last().unwrap().node_hash.0;
    let compacted_range: Vec<[u8; 32]> = pre_chain[1..].iter().map(|n| n.node_hash.0).collect();
    let pre_tokens: u64 = pre_chain[1..].iter().map(|n| n.approx_tokens as u64).sum();

    // Step 4: Intentional compaction preserving `sys` intact!
    let summary_msg = ChatMessage::new("system", "[Compaction Summary] Condensed turns 1..4.");
    let mut post_history = vec![sys.clone(), summary_msg.clone()];
    let (h_sum, _) = dag.intern_messages(&post_history).unwrap();
    let sum_chain = dag.node_chain(h_sum.unwrap()).unwrap();
    let sum_node = sum_chain[1].node_hash.0;
    let sum_tokens = sum_chain[1].approx_tokens as u64;

    let mut first_post: Option<[u8; 32]> = None;
    for i in 5..=9 {
        post_history.push(ChatMessage::new("user", format!("Post-compaction turn {i}.")));
        let (h, _) = dag.intern_messages(&post_history).unwrap();
        if first_post.is_none() {
            first_post = Some(h.unwrap().0);
        }
        turn_heads.push(h.unwrap());
    }

    dag.record_compaction_edge(CompactionEdge::new(
        "trace-kv",
        "tenant-kv",
        1,
        pre_head,
        compacted_range,
        sum_node,
        first_post,
        pre_tokens,
        sum_tokens,
        1_700_000_050_000,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .unwrap();
    dag.record_trace_head("trace-kv", "tenant-kv", turn_heads.last().unwrap().0)
        .unwrap();

    // First verify CLEAN compaction trace (before any genuine prompt mutation):
    let clean = analyze_compaction_with_turns(&dag, "trace-kv", "tenant-kv", &turn_heads).unwrap();
    assert_eq!(clean.kv_attribution.intentional_compaction_breaks, 1);
    assert_eq!(clean.kv_attribution.genuine_prompt_mutation_cliffs, 0);
    assert_eq!(clean.kv_attribution.wasted_kv_cache_tokens, 0);
    assert!(clean.kv_attribution.compaction_reset_kv_tokens > 0);
    assert!(
        clean.kv_attribution.saved_kv_cache_tokens
            > clean.kv_attribution.compaction_reset_kv_tokens,
        "compaction should save more KV tokens over 5 post-turns than its 1-time reset"
    );
    assert!(clean.kv_attribution.net_kv_token_benefit > 0);

    // Now append a GENUINE prompt mutation cliff (system prompt mutated with live timestamp, NO CompactionEdge!)
    let mut mutated_history = post_history.clone();
    mutated_history[0] = ChatMessage::new(
        "system",
        format!(
            "Static cached system prompt instructions. {}",
            "now=2026-12-06T19:30:00Z ".repeat(40)
        ),
    );
    mutated_history.push(ChatMessage::new("user", "Turn 10 after bug injected timestamp."));
    let (h_mut, _) = dag.intern_messages(&mutated_history).unwrap();
    turn_heads.push(h_mut.unwrap());

    let mixed = analyze_compaction_with_turns(&dag, "trace-kv", "tenant-kv", &turn_heads).unwrap();
    assert_eq!(mixed.kv_attribution.intentional_compaction_breaks, 1);
    assert_eq!(mixed.kv_attribution.genuine_prompt_mutation_cliffs, 1);
    assert_eq!(mixed.kv_attribution.total_prefix_breaks, 2);
    assert!(mixed.kv_attribution.wasted_kv_cache_tokens > 0);
    assert!(mixed
        .kv_attribution
        .events
        .iter()
        .any(|e| matches!(e.attribution, KvCliffAttribution::IntentionalCompaction { compaction_seq: 1, .. })));
    assert!(mixed
        .kv_attribution
        .events
        .iter()
        .any(|e| e.attribution == KvCliffAttribution::GenuinePromptMutation));
    assert!(mixed.to_json().get("kv_attribution").is_some());

    let _ = fs::remove_dir_all(&dir);
}

// ================================================================================================
// Test 5: Fleet compaction-induced failure causality (MI + χ² + Lift)
// ================================================================================================
#[test]
fn test_e2e_5_fleet_compaction_induced_failure_causality() {
    let dir = temp_dir("t5_fleet");
    let mut dag = MerkleDagStore::open(&dir).unwrap();
    let mut outcomes: Vec<TraceOutcomeInput> = Vec::new();

    let sys = ChatMessage::new("system", "Agent system prompt. NEVER skip auth_check.");
    let pre1 = ChatMessage::new(
        "user",
        "Fix E0597 and PermissionDenied in src/security/auth.rs (timeout 250ms).",
    );
    let pre2 = ChatMessage {
        role: "assistant".into(),
        content: "Auditing validate_jwt_token in src/security/auth.rs.".into(),
        name: None,
        tool_call_id: None,
        parts: None,
        tool_calls: vec![ToolCall {
            id: "c1".into(),
            name: "run_security_audit".into(),
            arguments: r#"{"file":"src/security/auth.rs"}"#.into(),
        }],
    };
    let (h_pre, _) = dag
        .intern_messages(&[sys.clone(), pre1.clone(), pre2.clone()])
        .unwrap();
    let pre_chain = dag.node_chain(h_pre.unwrap()).unwrap();
    let (n1, n2) = (pre_chain[1].node_hash.0, pre_chain[2].node_hash.0);

    let good_sum_msg = ChatMessage::new(
        "system",
        "[Good Summary] NEVER skip auth_check. Fix E0597 and PermissionDenied in src/security/auth.rs (validate_jwt_token, 250ms, run_security_audit).",
    );
    let (h_good_sum, _) = dag.intern_messages(&[sys.clone(), good_sum_msg]).unwrap();
    let s_good = dag.node_chain(h_good_sum.unwrap()).unwrap()[1].node_hash.0;

    let bad_sum_msg = ChatMessage::new(
        "system",
        "[Truncated] Working on a code issue.",
    );
    let (h_bad_sum, _) = dag.intern_messages(&[sys.clone(), bad_sum_msg]).unwrap();
    let s_bad = dag.node_chain(h_bad_sum.unwrap()).unwrap()[1].node_hash.0;

    // Cohort A: 60 uncompacted control traces (5% failure rate)
    for i in 0..60usize {
        let tid = format!("fleet-ctrl-{i}");
        dag.record_trace_head(&tid, "tenant-fleet", n2).unwrap();
        outcomes.push(TraceOutcomeInput::new(tid, "tenant-fleet", i >= 3));
    }
    // Cohort B: 60 faithful `sliding_summary` traces (~8.3% failure rate)
    for i in 0..60usize {
        let tid = format!("fleet-good-{i}");
        dag.record_compaction_edge(CompactionEdge::new(
            &tid,
            "tenant-fleet",
            1,
            n2,
            vec![n1, n2],
            s_good,
            None,
            4000,
            1000,
            1_700_000_000 + i as i64,
            "sliding_summary",
            BTreeMap::new(),
        ))
        .unwrap();
        outcomes.push(TraceOutcomeInput::new(tid, "tenant-fleet", i >= 5));
    }
    // Cohort C: 60 lossy `aggressive_truncate` traces (85% failure rate -> 51 failed, 9 succeeded!)
    for i in 0..60usize {
        let tid = format!("fleet-bad-{i}");
        dag.record_compaction_edge(CompactionEdge::new(
            &tid,
            "tenant-fleet",
            1,
            n2,
            vec![n1, n2],
            s_bad,
            None,
            6000,
            300,
            1_700_001_000 + i as i64,
            "aggressive_truncate",
            BTreeMap::new(),
        ))
        .unwrap();
        outcomes.push(TraceOutcomeInput::new(tid, "tenant-fleet", i >= 51));
    }

    let report =
        analyze_fleet_compaction_causality(&dag, &outcomes, &FleetCausalityConfig::default())
            .unwrap();
    assert_eq!(report.traces_analyzed, 180);
    assert_eq!(report.compacted_traces, 120);
    assert_eq!(report.total_failed_traces, 59);
    // O(|V|) DAG memoization: only 4 unique chunks extracted across 240 compacted turn references!
    assert!(report.unique_chunks_extracted <= 6);
    assert_eq!(report.total_turn_references, 240);
    assert!(report.edge_recall_cache_hits >= 110);

    let bad_strat = report
        .findings
        .iter()
        .find(|f| f.factor == CompactionFactorKind::Strategy("aggressive_truncate".into()))
        .expect("missing aggressive_truncate strategy finding");
    assert!(bad_strat.statistically_significant_failure_driver);
    assert!(bad_strat.chi2 > 80.0, "expected huge chi2, got {}", bad_strat.chi2);
    assert!(
        bad_strat.mutual_information_bits > 0.25,
        "expected strong MI, got {}",
        bad_strat.mutual_information_bits
    );
    assert!(bad_strat.failure_rate_lift > 0.45);
    assert!(bad_strat.relative_risk > 8.0);

    let high_drop = report
        .findings
        .iter()
        .find(|f| f.factor == CompactionFactorKind::HighEntityDrop)
        .expect("missing HighEntityDrop finding");
    assert!(high_drop.statistically_significant_failure_driver);
    assert!((high_drop.chi2 - bad_strat.chi2).abs() < 1e-6);

    let good_strat = report
        .findings
        .iter()
        .find(|f| f.factor == CompactionFactorKind::Strategy("sliding_summary".into()))
        .expect("missing sliding_summary finding");
    assert!(!good_strat.statistically_significant_failure_driver);
    assert!(good_strat.failure_rate_lift < 0.0);

    assert!(report.to_json().get("findings").is_some());
    let _ = fs::remove_dir_all(&dir);
}

// ================================================================================================
// Test 6: Fail-closed cross-tenant isolation & cyclic / deep compaction DoS rejection
// ================================================================================================
#[test]
fn test_e2e_6_fail_closed_tenant_isolation_and_cycle_depth_dos_guards() {
    let dir = temp_dir("t6_security");
    let mut dag = MerkleDagStore::open(&dir).unwrap();
    let h = |seed: u32| -> [u8; 32] { blake3::hash(&seed.to_le_bytes()) };

    // 6A. Cross-tenant isolation (fail-closed on read, write, rehydrate, analyze, fleet).
    let (head_a, _) = dag
        .intern_messages(&[
            ChatMessage::new("system", "Tenant A confidential prompt."),
            ChatMessage::new("user", "Tenant A secret payload."),
        ])
        .unwrap();
    let chain_a = dag.node_chain(head_a.unwrap()).unwrap();
    let (s_head, _) = dag
        .intern_messages(&[
            ChatMessage::new("system", "Tenant A confidential prompt."),
            ChatMessage::new("system", "[Tenant A Summary]"),
        ])
        .unwrap();
    let sum_a = dag.node_chain(s_head.unwrap()).unwrap()[1].node_hash.0;
    let edge_a = dag
        .record_compaction_edge(CompactionEdge::new(
            "trace-tenant-secret",
            "tenant-a",
            1,
            chain_a[1].node_hash.0,
            vec![chain_a[1].node_hash.0],
            sum_a,
            None,
            500,
            100,
            1_700_000_000,
            "sliding_summary",
            BTreeMap::new(),
        ))
        .unwrap();

    // Tenant B attempts every read/write/query surface -> ALL fail closed with PermissionDenied!
    assert!(matches!(
        dag.compaction_edges_for_trace("trace-tenant-secret", "tenant-b"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        dag.get_compaction_edge(&edge_a.edge_id, "tenant-b"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        dag.record_trace_head("trace-tenant-secret", "tenant-b", sum_a),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        rehydrate_trajectory(
            &dag,
            "trace-tenant-secret",
            "tenant-b",
            RehydrateMode::FullLossless
        ),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        analyze_compaction(&dag, "trace-tenant-secret", "tenant-b"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(matches!(
        analyze_fleet_compaction_causality(
            &dag,
            &[TraceOutcomeInput::new("trace-tenant-secret", "tenant-b", true)],
            &FleetCausalityConfig::default()
        ),
        Err(DbError::PermissionDenied(_))
    ));
    // Empty tenant_id rejected fail-closed
    assert!(matches!(
        dag.compaction_edges_for_trace("trace-tenant-secret", ""),
        Err(DbError::PermissionDenied(_))
    ));
    assert_eq!(dag.all_compaction_edges(Some("tenant-a")).unwrap().len(), 1);
    assert_eq!(dag.all_compaction_edges(Some("tenant-b")).unwrap().len(), 0);

    // 6B. Multi-hop cycle rejection (3-hop cycle S1 -> [S2], S2 -> [S3], S3 -> [S1] + post-pointer cycle).
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-cyc",
        "tenant-cyc",
        1,
        h(200),
        vec![h(200)],
        h(100),
        None,
        100,
        50,
        1,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .unwrap();
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-cyc",
        "tenant-cyc",
        2,
        h(300),
        vec![h(300)],
        h(200),
        None,
        100,
        50,
        2,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .unwrap();
    // Completing the 3-hop cycle `h(300) -> [h(100)]` MUST fail!
    let cycle3 = CompactionEdge::new(
        "trace-cyc",
        "tenant-cyc",
        3,
        h(100),
        vec![h(100)],
        h(300),
        None,
        100,
        50,
        3,
        "sliding_summary",
        BTreeMap::new(),
    );
    assert!(
        dag.record_compaction_edge(cycle3).is_err(),
        "3-hop compaction cycle must be rejected"
    );

    // Post-pointer cycle: E1 has summary=h(500) -> [h(501)], post=Some(h(502)); E2 has summary=h(501) -> [h(502)]
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-pcyc",
        "tenant-cyc",
        1,
        h(501),
        vec![h(501)],
        h(500),
        Some(h(502)),
        100,
        50,
        1,
        "sliding_summary",
        BTreeMap::new(),
    ))
    .unwrap();
    assert!(
        dag.record_compaction_edge(CompactionEdge::new(
            "trace-pcyc",
            "tenant-cyc",
            2,
            h(502),
            vec![h(502)],
            h(501),
            None,
            100,
            50,
            2,
            "sliding_summary",
            BTreeMap::new(),
        ))
        .is_err(),
        "post_compaction_first_hash cycle must be rejected"
    );

    // 6C. Depth DoS guard: exactly MAX_COMPACTION_CHAIN_DEPTH (1024) succeeds; 1025 MUST be rejected!
    let mut prev_summary = h(10_000);
    for seq in 1..=(MAX_COMPACTION_CHAIN_DEPTH as u32) {
        let next_sum = h(20_000 + seq);
        let turn_h = h(40_000 + seq);
        dag.record_compaction_edge(CompactionEdge::new(
            "trace-dos",
            "tenant-dos",
            seq,
            turn_h,
            vec![prev_summary, turn_h],
            next_sum,
            None,
            200,
            50,
            seq as i64,
            "hierarchical_rollup",
            BTreeMap::new(),
        ))
        .unwrap();
        prev_summary = next_sum;
    }
    let overflow_edge = CompactionEdge::new(
        "trace-dos",
        "tenant-dos",
        (MAX_COMPACTION_CHAIN_DEPTH as u32) + 1,
        h(99_999),
        vec![prev_summary, h(99_999)],
        h(99_998),
        None,
        200,
        50,
        9999,
        "hierarchical_rollup",
        BTreeMap::new(),
    );
    assert!(
        dag.record_compaction_edge(overflow_edge).is_err(),
        "depth 1025 (> MAX_COMPACTION_CHAIN_DEPTH) must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ================================================================================================
// Test 7: EdgeCompactionLedger binary roundtrip + Prolly key determinism + delta sync + cloud parity
// ================================================================================================
#[test]
fn test_e2e_7_edge_compaction_ledger_binary_prolly_and_cloud_parity() {
    let mut peer_a = EdgeCompactionLedger::new();
    let t0 = peer_a
        .append_turn(
            "edge-t1",
            "tenant-edge",
            None,
            "system",
            "NEVER leak secrets. Target src/edge_compaction.rs.",
            None,
        )
        .unwrap();
    let t1 = peer_a
        .append_turn(
            "edge-t1",
            "tenant-edge",
            Some(t0),
            "user",
            "Debug E0382 in src/edge_compaction.rs with threshold 1024B.",
            None,
        )
        .unwrap();
    let s1 = peer_a
        .append_turn(
            "edge-t1",
            "tenant-edge",
            Some(t0),
            "system",
            "[Edge Summary 1] src/edge_compaction.rs (1024B).",
            None,
        )
        .unwrap();
    let t2 = peer_a
        .append_turn(
            "edge-t1",
            "tenant-edge",
            Some(s1),
            "assistant",
            "Patched cleanly.",
            None,
        )
        .unwrap();

    let mut meta = BTreeMap::new();
    meta.insert("device".into(), "ios-arm64".into());
    let edge_rec = EdgeCompactionRecord::new(
        "edge-t1",
        "tenant-edge",
        1,
        t1,
        vec![t1],
        s1,
        Some(t2),
        1000,
        150,
        1_700_000_000,
        "sliding_summary",
        meta.clone(),
    );
    peer_a.record_compaction(edge_rec.clone()).unwrap();

    // Verify bit-identical canonical BLAKE3 `edge_id` between EdgeCompactionRecord and cloud CompactionEdge!
    let cloud_edge = CompactionEdge::new(
        "edge-t1",
        "tenant-edge",
        1,
        t1,
        vec![t1],
        s1,
        Some(t2),
        1000,
        150,
        1_700_000_000,
        "sliding_summary",
        meta,
    );
    assert_eq!(
        edge_rec.edge_id, cloud_edge.edge_id,
        "EdgeCompactionRecord and CompactionEdge MUST derive identical canonical BLAKE3 edge_id"
    );

    // Peer B builds a second trace, then peer_a and peer_b merge deltas in opposite orders ->
    // MUST converge to BIT-IDENTICAL binary encoding, Prolly entries, and Prolly root hash!
    let mut peer_b = EdgeCompactionLedger::new();
    let b0 = peer_b
        .append_turn("edge-t2", "tenant-edge", None, "user", "Second trace turn 0.", None)
        .unwrap();
    let b1 = peer_b
        .append_turn("edge-t2", "tenant-edge", Some(b0), "assistant", "Turn 1.", None)
        .unwrap();
    let sb = peer_b
        .append_turn("edge-t2", "tenant-edge", None, "system", "[Summary B]", None)
        .unwrap();
    peer_b
        .record_compaction(EdgeCompactionRecord::new(
            "edge-t2",
            "tenant-edge",
            1,
            b1,
            vec![b0, b1],
            sb,
            None,
            800,
            100,
            1_700_000_050,
            "tool_prune",
            BTreeMap::new(),
        ))
        .unwrap();

    let mut merged_ab = peer_a.clone();
    assert!(merged_ab.merge_delta(&peer_b).unwrap() > 0);
    let mut merged_ba = peer_b.clone();
    assert!(merged_ba.merge_delta(&peer_a).unwrap() > 0);

    assert_eq!(merged_ab.prolly_entries(), merged_ba.prolly_entries());
    assert_eq!(merged_ab.prolly_root_hash(), merged_ba.prolly_root_hash());
    let bin_ab = merged_ab.encode_binary().unwrap();
    let bin_ba = merged_ba.encode_binary().unwrap();
    assert_eq!(
        bin_ab, bin_ba,
        "history-independent canonical binary encoding must be bit-identical"
    );

    // Roundtrip decode + CRC32C tamper detection
    let decoded = EdgeCompactionLedger::decode_binary(&bin_ab).unwrap();
    assert_eq!(decoded, merged_ab);
    let mut tampered = bin_ab.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(EdgeCompactionLedger::decode_binary(&tampered).is_err());

    // Verify rehydration & dropped entity recall on decoded edge ledger
    let full = decoded
        .rehydrate("edge-t1", "tenant-edge", EdgeRehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(full.turns.len(), 3); // t0, t1, t2
    let recall = decoded
        .entity_recall_for_edge(&edge_rec.edge_id, "tenant-edge")
        .unwrap();
    assert!(recall
        .dropped_entities
        .iter()
        .any(|e| e.kind == EntityKind::ErrorCode && e.value == "E0382"));
}

// ================================================================================================
// Test 8: 500-deep compaction chain stack-safety (run on small 512 KiB thread stack!)
// ================================================================================================
#[test]
fn test_e2e_8_deep_500_compaction_chain_stack_safety() {
    let handle = std::thread::Builder::new()
        .name("compaction-500-deep-stack-guard".into())
        .stack_size(512 * 1024)
        .spawn(|| {
            let dir = temp_dir("t8_500deep");
            let mut dag = MerkleDagStore::open(&dir).unwrap();
            let mut edge_ledger = EdgeCompactionLedger::new();

            let sys = ChatMessage::new("system", "Root system prompt for 500-deep chain.");
            let first_user = ChatMessage::new("user", "Original turn 1.");
            let (h_init, _) = dag
                .intern_messages(&[sys.clone(), first_user.clone()])
                .unwrap();
            let init_chain = dag.node_chain(h_init.unwrap()).unwrap();
            let n0_hash = init_chain[0].node_hash;
            let mut prev_summary_hash = init_chain[1].node_hash.0;

            let e_n0 = edge_ledger
                .append_turn(
                    "trace-500",
                    "tenant-500",
                    None,
                    "system",
                    "Root system prompt for 500-deep chain.",
                    None,
                )
                .unwrap();
            let mut e_prev_summary = edge_ledger
                .append_turn(
                    "trace-500",
                    "tenant-500",
                    Some(e_n0),
                    "user",
                    "Original turn 1.",
                    None,
                )
                .unwrap();

            let mut expected_messages = vec![sys.clone(), first_user];

            // Build 500 nested compactions: `S_k` compacts `[S_{k-1}, T_{k+1}]`!
            for seq in 1..=500u32 {
                let turn_text = format!("Original turn {}.", seq + 1);
                let turn_msg = ChatMessage::new("user", &turn_text);
                expected_messages.push(turn_msg.clone());

                let turn_chunk = dag.intern_blob(&turn_msg.canonical_bytes()).unwrap();
                let turn_node = dag
                    .put_dag_node(Some(Hash256(prev_summary_hash)), turn_chunk, 3, 12)
                    .unwrap();

                let sum_text = format!("[Summary depth={seq}]");
                let sum_msg = ChatMessage::new("system", &sum_text);
                let sum_chunk = dag.intern_blob(&sum_msg.canonical_bytes()).unwrap();
                let sum_node = dag.put_dag_node(Some(n0_hash), sum_chunk, 2, 10).unwrap();

                dag.record_compaction_edge(CompactionEdge::new(
                    "trace-500",
                    "tenant-500",
                    seq,
                    turn_node.node_hash.0,
                    vec![prev_summary_hash, turn_node.node_hash.0],
                    sum_node.node_hash.0,
                    None,
                    100 + seq as u64,
                    10,
                    seq as i64,
                    "hierarchical_rollup",
                    BTreeMap::new(),
                ))
                .unwrap();
                prev_summary_hash = sum_node.node_hash.0;

                // Mirror on EdgeCompactionLedger
                let e_turn = edge_ledger
                    .append_turn(
                        "trace-500",
                        "tenant-500",
                        Some(e_prev_summary),
                        "user",
                        &turn_text,
                        None,
                    )
                    .unwrap();
                let e_sum = edge_ledger
                    .append_turn(
                        "trace-500",
                        "tenant-500",
                        Some(e_n0),
                        "system",
                        &sum_text,
                        None,
                    )
                    .unwrap();
                edge_ledger
                    .record_compaction(EdgeCompactionRecord::new(
                        "trace-500",
                        "tenant-500",
                        seq,
                        e_turn,
                        vec![e_prev_summary, e_turn],
                        e_sum,
                        None,
                        100 + seq as u64,
                        10,
                        seq as i64,
                        "hierarchical_rollup",
                        BTreeMap::new(),
                    ))
                    .unwrap();
                e_prev_summary = e_sum;
            }

            // Final post-compaction turn 502
            let final_msg = ChatMessage::new("assistant", "Completed 500-deep chain cleanly.");
            expected_messages.push(final_msg.clone());
            let final_chunk = dag.intern_blob(&final_msg.canonical_bytes()).unwrap();
            let final_node = dag
                .put_dag_node(Some(Hash256(prev_summary_hash)), final_chunk, 3, 12)
                .unwrap();
            dag.record_trace_head("trace-500", "tenant-500", final_node.node_hash.0)
                .unwrap();
            let _ = edge_ledger
                .append_turn(
                    "trace-500",
                    "tenant-500",
                    Some(e_prev_summary),
                    "assistant",
                    "Completed 500-deep chain cleanly.",
                    None,
                )
                .unwrap();

            // Cloud FullLossless: 503 original turns (sys + first + 500 compacted + final), 500 compactions traversed, ZERO recursion!
            let full = rehydrate_trajectory(
                &dag,
                "trace-500",
                "tenant-500",
                RehydrateMode::FullLossless,
            )
            .unwrap();
            assert_eq!(full.turns.len(), 503);
            assert_eq!(full.turns.len(), expected_messages.len());
            assert_eq!(full.compactions_traversed, 500);
            assert_eq!(full.sha256_digest, sha256_messages(&expected_messages));

            // Cloud ExactLlmView: [sys, S_500, final_msg]
            let llm = rehydrate_trajectory(
                &dag,
                "trace-500",
                "tenant-500",
                RehydrateMode::ExactLlmView,
            )
            .unwrap();
            assert_eq!(llm.turns.len(), 3);

            // Cloud AtTurn(250): [sys, S_248, turn_250]
            let at250 = rehydrate_trajectory(
                &dag,
                "trace-500",
                "tenant-500",
                RehydrateMode::AtTurn(250),
            )
            .unwrap();
            assert_eq!(at250.turns.len(), 3);
            assert!(at250.turns[1].is_compaction_summary);
            assert_eq!(at250.turns[2].content, "Original turn 250.");

            // Cloud analyze_compaction computes exact max_nesting_depth == 500
            let analysis = analyze_compaction(&dag, "trace-500", "tenant-500").unwrap();
            assert_eq!(analysis.compaction_count, 500);
            assert_eq!(analysis.max_nesting_depth, 500);

            // EdgeCompactionLedger FullLossless & AtTurn(250) also stack-safe!
            let e_full = edge_ledger
                .rehydrate("trace-500", "tenant-500", EdgeRehydrateMode::FullLossless)
                .unwrap();
            assert_eq!(e_full.turns.len(), 503);
            assert_eq!(e_full.compactions_traversed, 500);

            let e_at250 = edge_ledger
                .rehydrate("trace-500", "tenant-500", EdgeRehydrateMode::AtTurn(250))
                .unwrap();
            assert_eq!(e_at250.turns.len(), 3);
            assert_eq!(e_at250.turns[2].content, "Original turn 250.");

            let _ = fs::remove_dir_all(&dir);
        })
        .expect("spawn 512KiB stack thread");

    handle
        .join()
        .expect("500-deep compaction chain must not overflow 512 KiB stack");
}

// ================================================================================================
// Test 9: Concurrent multi-threaded MerkleReadHandle compaction rehydration
// ================================================================================================
#[test]
fn test_e2e_9_concurrent_thread_safe_rehydration() {
    let dir = temp_dir("t9_concurrent");
    let mut dag = MerkleDagStore::open(&dir).unwrap();
    let fx = build_three_level_nested_trace(&mut dag, "trace-mt", "tenant-mt");
    let expected_sha = sha256_messages(&fx.original_messages);
    let read_handle = Arc::new(dag.read_handle());

    let mut threads = Vec::new();
    for _ in 0..8 {
        let rh = Arc::clone(&read_handle);
        threads.push(std::thread::spawn(move || {
            for _ in 0..25 {
                let full = rehydrate_trajectory_with_handle(
                    &rh,
                    "trace-mt",
                    "tenant-mt",
                    None,
                    RehydrateMode::FullLossless,
                )
                .unwrap();
                assert_eq!(full.turns.len(), 14);
                assert_eq!(full.sha256_digest, expected_sha);
            }
        }));
    }
    for t in threads {
        t.join().unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rehydrate_sees_turns_ingested_after_recorded_trace_head() {
    use trajectdb::{Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("rehydrate_after_recorded_head");
    let db = TrajectDb::open_path(&dir).unwrap();

    let tid_with_head = TraceId::new_random();
    let tid_without_head = TraceId::new_random();
    let tid_with_hex = tid_with_head.to_hex();
    let tid_without_hex = tid_without_head.to_hex();

    let m0 = ChatMessage::new("system", "You are a systems assistant.");
    let m1 = ChatMessage::new("user", "Inspect module alpha.");
    let m2 = ChatMessage::new("assistant", "Module alpha checked.");
    let summary = ChatMessage::new("system", "[Summary] Inspected module alpha.");
    let post_p = ChatMessage::new("user", "Proceed to phase two.");
    let user2 = ChatMessage::new("user", "Now check module beta.");
    let assistant2 = ChatMessage::new("assistant", "Module beta checked.");

    for (tid, tid_hex, record_head) in [
        (tid_with_head, &tid_with_hex, true),
        (tid_without_head, &tid_without_hex, false),
    ] {
        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            input_messages: vec![m0.clone(), m1.clone(), m2.clone()],
            ..Span::default()
        })
        .unwrap();
        let pre_spans = db.get_trace_spans(&tid).unwrap();
        let pre_head = pre_spans[0].context_dag_head.expect("pre_head");

        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 3_000,
            end_ns: 4_000,
            step_index: 2,
            input_messages: vec![summary.clone(), post_p.clone()],
            ..Span::default()
        })
        .unwrap();
        let spans_after_p = db.get_trace_spans(&tid).unwrap();
        let p_head = spans_after_p
            .iter()
            .find(|s| s.step_index == 2)
            .unwrap()
            .context_dag_head
            .expect("p_head");

        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 2_500,
            end_ns: 2_600,
            step_index: 2,
            input_messages: vec![summary.clone()],
            ..Span::default()
        })
        .unwrap();
        let spans_all = db.get_trace_spans(&tid).unwrap();
        let sum_head = spans_all
            .iter()
            .find(|s| s.start_ns == 2_500)
            .unwrap()
            .context_dag_head
            .expect("sum_head");

        let edge = CompactionEdge::new(
            tid_hex.clone(),
            "default",
            1,
            pre_head.0,
            vec![pre_head.0],
            sum_head.0,
            Some(p_head.0),
            2_900,
            100,
            20,
            "summary_v1",
            BTreeMap::new(),
        );
        db.record_compaction_edge(edge).unwrap();
        if record_head {
            db.record_compaction_trace_head(tid_hex, "default", p_head.0)
                .unwrap();
        }

        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 5_000,
            end_ns: 6_000,
            step_index: 3,
            input_messages: vec![
                summary.clone(),
                post_p.clone(),
                user2.clone(),
                assistant2.clone(),
            ],
            ..Span::default()
        })
        .unwrap();
    }

    // Positive control: trace without recorded head sees all 4 live turns.
    let ctrl_exact = db
        .rehydrate_trajectory(&tid_without_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap();
    assert_eq!(ctrl_exact.turns.len(), 4);
    let ctrl_full = db
        .rehydrate_trajectory(&tid_without_hex, "default", RehydrateMode::FullLossless)
        .unwrap();

    // Trigger: trace WITH recorded head must match the control in BOTH modes.
    let got_exact = db
        .rehydrate_trajectory(&tid_with_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap();
    assert_eq!(
        got_exact.turns.len(),
        ctrl_exact.turns.len(),
        "EXACT_LLM with recorded trace_head must see turns ingested after compaction"
    );
    let got_full = db
        .rehydrate_trajectory(&tid_with_hex, "default", RehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(
        got_full.turns.len(),
        ctrl_full.turns.len(),
        "FULL_LOSSLESS with recorded trace_head must see turns ingested after compaction"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_analyze_compaction_missing_trace_and_uuid_spelling_parity() {
    use trajectdb::{Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("analyze_compaction_spelling");
    let db = TrajectDb::open_path(&dir).unwrap();

    // (a) Missing trace must return NotFound (both engine API and SQL).
    let missing = db.analyze_compaction("ffffffffffffffffffffffffffffffff", "default");
    assert!(
        matches!(missing, Err(DbError::NotFound(_))),
        "analyze_compaction on unknown trace must return NotFound, got: {missing:?}"
    );
    let missing_sql = db.query("ANALYZE COMPACTION 'ffffffffffffffffffffffffffffffff'");
    assert!(
        missing_sql.is_err(),
        "SQL ANALYZE COMPACTION on unknown trace must return an error, got: {missing_sql:?}"
    );

    // (b) Trace ingested as plain hex, compaction recorded with dashed UUID spelling.
    let hex_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let dashed_tid = "4bf92f35-77b3-4da6-a3ce-929d0e0e4736";
    let tid = TraceId::from_hex(hex_tid).unwrap();

    let m0 = ChatMessage::new("user", "Initial question about src/engine.rs.");
    let m1 = ChatMessage::new("assistant", "Detailed inspection of src/engine.rs.");
    let summary = ChatMessage::new("system", "[Summary] Inspected src/engine.rs.");
    let next_u = ChatMessage::new("user", "Follow-up question.");

    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![m0.clone(), m1.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 2_500,
        end_ns: 2_600,
        step_index: 2,
        input_messages: vec![summary.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 3_000,
        end_ns: 4_000,
        step_index: 3,
        input_messages: vec![summary.clone(), next_u.clone()],
        ..Span::default()
    })
    .unwrap();

    let spans = db.get_trace_spans(&tid).unwrap();
    let pre_head = spans.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap();
    let sum_head = spans.iter().find(|s| s.step_index == 2).unwrap().context_dag_head.unwrap();
    let post_head = spans.iter().find(|s| s.step_index == 3).unwrap().context_dag_head.unwrap();

    let edge = CompactionEdge::new(
        dashed_tid,
        "default",
        1,
        pre_head.0,
        vec![pre_head.0],
        sum_head.0,
        Some(post_head.0),
        2_800,
        200,
        40,
        "summary_v1",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();

    // Positive control: dashed spelling sees the compaction edge.
    let dashed_report = db.analyze_compaction(dashed_tid, "default").unwrap();
    assert_eq!(dashed_report.compaction_count, 1);

    // Trigger: plain hex spelling must see the exact same compaction count and full-lossless turns.
    let hex_report = db.analyze_compaction(hex_tid, "default").unwrap();
    assert_eq!(
        hex_report.compaction_count, 1,
        "ANALYZE COMPACTION with plain hex spelling must match dashed UUID compaction record"
    );
    let dashed_full = db
        .rehydrate_trajectory(dashed_tid, "default", RehydrateMode::FullLossless)
        .unwrap();
    let hex_full = db
        .rehydrate_trajectory(hex_tid, "default", RehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(
        hex_full.turns.len(),
        dashed_full.turns.len(),
        "REHYDRATE FULL_LOSSLESS must return identical turns for hex vs dashed trace_id"
    );

    // (c) Cross-tenant lockout across spellings: a legacy dashed-UUID edge owned by tenant-a
    // must reject cross-tenant plain-hex writes and reads in CompactionEdgeIndex.
    {
        let dag_dir = temp_dir("compaction_xtenant_spelling");
        let mut dag = MerkleDagStore::open(&dag_dir).unwrap();
        let n1 = dag.intern_messages(std::slice::from_ref(&m0)).unwrap().0.unwrap();
        let n2 = dag.intern_messages(std::slice::from_ref(&summary)).unwrap().0.unwrap();
        let n3 = dag.intern_messages(std::slice::from_ref(&next_u)).unwrap().0.unwrap();
        let edge_a = CompactionEdge::new(
            dashed_tid,
            "tenant-a",
            1,
            n1.0,
            vec![n1.0],
            n2.0,
            None,
            1_000,
            100,
            20,
            "summary_v1",
            BTreeMap::new(),
        );
        dag.record_compaction_edge(edge_a).unwrap();

        // Cross-tenant write with plain-hex spelling must fail with PermissionDenied.
        let edge_b = CompactionEdge::new(
            hex_tid,
            "tenant-b",
            2,
            n3.0,
            vec![n3.0],
            n1.0,
            None,
            2_000,
            50,
            10,
            "summary_v1",
            BTreeMap::new(),
        );
        assert!(
            matches!(dag.record_compaction_edge(edge_b), Err(DbError::PermissionDenied(_))),
            "cross-tenant write under alternate UUID spelling must be denied"
        );
        assert!(
            matches!(dag.compaction_edges_for_trace(hex_tid, "tenant-b"), Err(DbError::PermissionDenied(_))),
            "cross-tenant read under alternate UUID spelling must be denied"
        );
        // Same-tenant read under plain-hex spelling sees the dashed edge directly from index.
        assert_eq!(dag.compaction_edges_for_trace(hex_tid, "tenant-a").unwrap().len(), 1);
        drop(dag);
        let _ = fs::remove_dir_all(&dag_dir);
    }

    // (d) HTTP POST /api/v1/compaction/record with dashed UUID returns matching top-level and
    // nested edge_id and trace_id.
    {
        use std::collections::HashMap;
        use trajectdb::codec::base64;
        use trajectdb::codec::json;
        use trajectdb::server::http::HttpRequest;
        use trajectdb::server::routes::handle_request;

        let hex_tid2 = "5bf92f3577b34da6a3ce929d0e0e4737";
        let dashed_tid2 = "5bf92f35-77b3-4da6-a3ce-929d0e0e4737";
        let body = format!(
            r#"{{"trace_id":"{dashed_tid2}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","strategy":"summary_v1","tokens_before":100,"tokens_after":20}}"#,
            base64::hex_encode(&pre_head.0),
            base64::hex_encode(&pre_head.0),
            base64::hex_encode(&sum_head.0),
        );
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/compaction/record".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.into_bytes(),
            },
        );
        assert_eq!(resp.status, 201, "expected 201: {}", String::from_utf8_lossy(&resp.body));
        let parsed = json::parse(std::str::from_utf8(&resp.body).unwrap()).unwrap();
        let top_eid = parsed.get("edge_id").and_then(|v| v.as_str()).unwrap();
        let nested_eid = parsed
            .get("edge")
            .and_then(|e| e.get("edge_id"))
            .and_then(|v| v.as_str())
            .unwrap();
        let top_tid = parsed.get("trace_id").and_then(|v| v.as_str()).unwrap();
        let nested_tid = parsed
            .get("edge")
            .and_then(|e| e.get("trace_id"))
            .and_then(|v| v.as_str())
            .unwrap();
        assert_eq!(top_eid, nested_eid, "HTTP 201 edge_id must match nested edge.edge_id");
        assert_eq!(top_tid, hex_tid2, "HTTP 201 trace_id must be canonical hex");
        assert_eq!(top_tid, nested_tid, "HTTP 201 trace_id must match nested edge.trace_id");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_branch_rehydrate_preserves_newer_compaction_head_over_stale_span() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};
    let dir = temp_dir("branch_rehydrate_newer_head");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::from_hex("7bf92f3577b34da6a3ce929d0e0e4739").unwrap();
    let tid_hex = tid.to_hex();

    let m0 = ChatMessage::new("user", "Initial pre-compaction user turn.");
    let m1 = ChatMessage::new("assistant", "Initial pre-compaction assistant turn.");
    let summary = ChatMessage::new("system", "[Summary] Compacted conversation.");
    let post_u = ChatMessage::new("user", "Post-compaction follow-up turn.");

    // Ingest only the pre-compaction span on main, then fork branch `rehydrate_br`.
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![m0.clone(), m1.clone()],
        ..Span::default()
    })
    .unwrap();
    let spans = db.get_trace_spans(&tid).unwrap();
    let pre_head = spans[0].context_dag_head.unwrap();

    // Intern a post-compaction summary + follow-up chain into the Merkle-DAG under the same
    // tenant (via a sibling helper trace) and record a compaction edge + newer post-compaction
    // trace head while `tid`'s only span on the branch still carries `pre_head`.
    let tid_helper = TraceId::from_hex("8bf92f3577b34da6a3ce929d0e0e4740").unwrap();
    db.ingest_span(Span {
        trace_id: tid_helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 2_000,
        end_ns: 2_500,
        step_index: 1,
        input_messages: vec![summary.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid_helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 3_000,
        end_ns: 3_500,
        step_index: 2,
        input_messages: vec![summary.clone(), post_u.clone()],
        ..Span::default()
    })
    .unwrap();
    let helper_spans = db.get_trace_spans(&tid_helper).unwrap();
    let sum_head = helper_spans
        .iter()
        .find(|s| s.step_index == 1)
        .unwrap()
        .context_dag_head
        .unwrap();
    let post_head = helper_spans
        .iter()
        .find(|s| s.step_index == 2)
        .unwrap()
        .context_dag_head
        .unwrap();
    let edge = CompactionEdge::new(
        &tid_hex,
        "default",
        1,
        pre_head.0,
        vec![pre_head.0],
        sum_head.0,
        Some(post_head.0),
        3_000,
        200,
        50,
        "summary_v1",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();
    db.record_compaction_trace_head(&tid_hex, "default", post_head.0)
        .unwrap();

    db.create_branch("rehydrate_br", Some("main"), "default", "branch compaction head test")
        .unwrap();

    // Branch rehydration must preserve the newer recorded `post_head` rather than reverting to
    // the stale pre-compaction `span_head`.
    let exact = db
        .rehydrate_trajectory_on_branch(&tid_hex, "rehydrate_br", "default", RehydrateMode::ExactLlmView)
        .unwrap();
    let exact_contents: Vec<&str> = exact.turns.iter().map(|t| t.content.as_str()).collect();
    assert!(
        exact_contents.iter().any(|c| c.contains("Post-compaction follow-up turn.")),
        "branch ExactLlmView must include post-compaction head turns, got: {exact_contents:?}"
    );
    assert!(
        exact_contents.iter().any(|c| c.contains("[Summary] Compacted conversation.")),
        "branch ExactLlmView must include compaction summary, got: {exact_contents:?}"
    );

    let full = db
        .rehydrate_trajectory_on_branch(&tid_hex, "rehydrate_br", "default", RehydrateMode::FullLossless)
        .unwrap();
    let full_contents: Vec<&str> = full.turns.iter().map(|t| t.content.as_str()).collect();
    assert!(
        full_contents.iter().any(|c| c.contains("Initial pre-compaction assistant turn.")),
        "branch FullLossless must preserve compacted pre-compaction turns, got: {full_contents:?}"
    );
    assert!(
        full_contents.iter().any(|c| c.contains("Post-compaction follow-up turn.")),
        "branch FullLossless must preserve post-compaction head turns, got: {full_contents:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_full_lossless_main_and_branch_when_summary_sent_outside_input_messages() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("detached_summary_outside_input_messages");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();

    let pre_u = ChatMessage::new("user", "Initial user question before compaction.");
    let pre_a = ChatMessage::new("assistant", "Initial assistant answer before compaction.");
    let summary = ChatMessage::new("system", "[Summary] Condensed initial exchange.");
    let post_u = ChatMessage::new("user", "Post-compaction prompt sent without summary.");
    let post_a = ChatMessage::new("assistant", "Second post-compaction follow-up turn.");

    // 1. Ingest two initial turns and compact them into a recorded summary.
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "pre_turns".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![pre_u.clone(), pre_a.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_head = db.get_trace_spans(&tid).unwrap()[0]
        .context_dag_head
        .expect("pre head");

    let helper_tid = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: helper_tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "helper_pre0".into(),
        start_ns: 1_100,
        end_ns: 1_200,
        step_index: 1,
        input_messages: vec![pre_u.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: helper_tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "helper_summary".into(),
        start_ns: 2_100,
        end_ns: 2_200,
        step_index: 2,
        input_messages: vec![summary.clone()],
        ..Span::default()
    })
    .unwrap();
    let helper_spans = db.get_trace_spans(&helper_tid).unwrap();
    let pre_turn0_hash = helper_spans
        .iter()
        .find(|s| s.step_index == 1)
        .unwrap()
        .context_dag_head
        .unwrap();
    let summary_hash = helper_spans
        .iter()
        .find(|s| s.step_index == 2)
        .unwrap()
        .context_dag_head
        .unwrap();

    let edge = CompactionEdge::new(
        &tid_hex,
        "default",
        1,
        pre_head.0,
        vec![pre_turn0_hash.0, pre_head.0],
        summary_hash.0,
        None,
        64,
        16,
        3_000,
        "summary",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();
    db.record_compaction_trace_head(&tid_hex, "default", summary_hash.0)
        .unwrap();

    // 2. Send a post-compaction prompt WITHOUT the summary in input_messages, then one more turn.
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "post_turn_1".into(),
        start_ns: 4_000,
        end_ns: 5_000,
        step_index: 2,
        input_messages: vec![post_u.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "post_turn_2".into(),
        start_ns: 6_000,
        end_ns: 7_000,
        step_index: 3,
        input_messages: vec![post_u.clone(), post_a.clone()],
        ..Span::default()
    })
    .unwrap();

    // 3. FULL_LOSSLESS on main MUST return all 4 turns (both compacted turns + both post turns).
    let main_full = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::FullLossless)
        .unwrap();
    let main_contents: Vec<&str> = main_full.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(
        main_contents,
        vec![
            "Initial user question before compaction.",
            "Initial assistant answer before compaction.",
            "Post-compaction prompt sent without summary.",
            "Second post-compaction follow-up turn.",
        ],
        "FULL_LOSSLESS on main must preserve compacted turns and later detached turns"
    );

    // 4. Mirror check on a branch as well.
    db.create_branch("detached_br", Some("main"), "default", "detached test")
        .unwrap();
    let branch_full = db
        .rehydrate_trajectory_on_branch(&tid_hex, "detached_br", "default", RehydrateMode::FullLossless)
        .unwrap();
    let branch_contents: Vec<&str> = branch_full
        .turns
        .iter()
        .map(|t| t.content.as_str())
        .collect();
    assert_eq!(
        branch_contents, main_contents,
        "FULL_LOSSLESS on branch must match main for detached post-compaction turns"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_full_lossless_detached_post_compaction_sharing_system_prompt_prefix() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("detached_shared_system_prompt");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();

    let sys = ChatMessage::new("system", "You are a helpful SRE agent.");
    let pre_u = ChatMessage::new("user", "Inspect shard 0 lag.");
    let pre_a = ChatMessage::new("assistant", "Shard 0 lag is 2ms.");
    let summary = ChatMessage::new("system", "[Summary] Checked shard 0 lag (2ms).");
    let post_u = ChatMessage::new("user", "Now check shard 1.");
    let post_a = ChatMessage::new("assistant", "Shard 1 is healthy.");

    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "pre_turns".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![sys.clone(), pre_u.clone(), pre_a.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_head = db.get_trace_spans(&tid).unwrap()[0]
        .context_dag_head
        .expect("pre head");

    // Intern prefix hashes so compacted_turn_hashes explicitly includes the shared SystemPrompt!
    let helper = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 1_100,
        end_ns: 1_200,
        step_index: 1,
        input_messages: vec![sys.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 1_300,
        end_ns: 1_400,
        step_index: 2,
        input_messages: vec![sys.clone(), pre_u.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 2_100,
        end_ns: 2_200,
        step_index: 3,
        input_messages: vec![summary.clone()],
        ..Span::default()
    })
    .unwrap();
    let hspans = db.get_trace_spans(&helper).unwrap();
    let sys_hash = hspans
        .iter()
        .find(|s| s.step_index == 1)
        .unwrap()
        .context_dag_head
        .unwrap();
    let pre_u_hash = hspans
        .iter()
        .find(|s| s.step_index == 2)
        .unwrap()
        .context_dag_head
        .unwrap();
    let summary_hash = hspans
        .iter()
        .find(|s| s.step_index == 3)
        .unwrap()
        .context_dag_head
        .unwrap();

    let edge = CompactionEdge::new(
        &tid_hex,
        "default",
        1,
        pre_head.0,
        vec![sys_hash.0, pre_u_hash.0, pre_head.0],
        summary_hash.0,
        None,
        96,
        24,
        3_000,
        "summary",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();
    db.record_compaction_trace_head(&tid_hex, "default", summary_hash.0)
        .unwrap();

    // Post-compaction prompt shares the exact same SystemPrompt root (which is in
    // compacted_turn_hashes!) while omitting the compaction summary from input_messages.
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "post_turns".into(),
        start_ns: 4_000,
        end_ns: 5_000,
        step_index: 2,
        input_messages: vec![sys.clone(), post_u.clone(), post_a.clone()],
        ..Span::default()
    })
    .unwrap();

    let main_full = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::FullLossless)
        .unwrap();
    let main_contents: Vec<&str> = main_full.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(
        main_contents,
        vec![
            "You are a helpful SRE agent.",
            "Inspect shard 0 lag.",
            "Shard 0 lag is 2ms.",
            "You are a helpful SRE agent.",
            "Now check shard 1.",
            "Shard 1 is healthy.",
        ],
        "FULL_LOSSLESS must prepend summary/compacted turns even when post-compaction prompt shares a SystemPrompt root included in compacted_turn_hashes"
    );

    db.create_branch("shared_sys_br", Some("main"), "default", "shared sys test")
        .unwrap();
    let br_full = db
        .rehydrate_trajectory_on_branch(
            &tid_hex,
            "shared_sys_br",
            "default",
            RehydrateMode::FullLossless,
        )
        .unwrap();
    let br_contents: Vec<&str> = br_full.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(br_contents, main_contents);

    let _ = fs::remove_dir_all(&dir);
}
