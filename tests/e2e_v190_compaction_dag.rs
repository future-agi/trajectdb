//! End-to-end integration tests for TrajectDB v1.9.0:
//! Native AI Agent Context-Compaction Engine (`CompactionEdge`, iterative `O(|V|)` rehydration,
//! dropped-entity recall forensics, KV-cache cliff attribution, fleet failure causality,
//! KMS TDE persistence, fail-closed tenant isolation, cycle/depth resource-limit guards, and Edge/WASM sync).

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
        "You are a production Rust systems agent. NEVER modify Cargo.toml or Cargo.lock.",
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
// Test 6: Fail-closed cross-tenant isolation & cyclic / deep compaction resource-limit rejection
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

    // 6C. Depth resource-limit guard: exactly MAX_COMPACTION_CHAIN_DEPTH (1024) succeeds; 1025 MUST be rejected!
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

// ================================================================================================
// Newest conversation, spellings of a trace ID, and compactions that were never stored in full
// ================================================================================================

/// A database with one trace whose prompts and compactions are written by hand.
struct Conversation {
    dir: PathBuf,
    db: trajectdb::TrajectDb,
    trace: trajectdb::TraceId,
    /// Computes node hashes without storing the messages in `db`.
    hashes: MerkleDagStore,
    next_ns: u64,
}

fn turn(role: &str, text: &str) -> ChatMessage {
    ChatMessage::new(role, text)
}

impl Conversation {
    fn new(name: &str) -> Self {
        let dir = temp_dir(name);
        Self {
            db: trajectdb::TrajectDb::open_path(dir.join("db")).unwrap(),
            hashes: MerkleDagStore::open(dir.join("hashes")).unwrap(),
            trace: trajectdb::TraceId::new_random(),
            next_ns: 1_000,
            dir,
        }
    }

    fn id(&self) -> String {
        self.trace.to_hex()
    }

    fn dashed_id(&self) -> String {
        let hex = self.id();
        format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
    }

    /// Node hash of every message of `messages`, as the store computes them.
    fn nodes(&mut self, messages: &[&ChatMessage]) -> Vec<[u8; 32]> {
        let owned: Vec<ChatMessage> = messages.iter().map(|m| (*m).clone()).collect();
        let head = self.hashes.intern_messages(&owned).unwrap().0.unwrap();
        self.hashes
            .node_chain(head)
            .unwrap()
            .iter()
            .map(|n| n.node_hash.0)
            .collect()
    }

    fn head(&mut self, messages: &[&ChatMessage]) -> [u8; 32] {
        *self.nodes(messages).last().unwrap()
    }

    fn span(&mut self, trace: trajectdb::TraceId, messages: &[&ChatMessage]) -> trajectdb::Span {
        self.next_ns += 1_000;
        trajectdb::Span {
            trace_id: trace,
            span_id: SpanId::new_random(),
            kind: trajectdb::SpanKind::Llm,
            start_ns: self.next_ns,
            end_ns: self.next_ns + 500,
            step_index: (self.next_ns / 1_000) as u32,
            input_messages: messages.iter().map(|m| (*m).clone()).collect(),
            ..trajectdb::Span::default()
        }
    }

    fn prompt(&mut self, messages: &[&ChatMessage]) {
        let span = self.span(self.trace, messages);
        self.db.ingest_span(span).unwrap();
    }

    fn prompt_on_branch(&mut self, branch: &str, messages: &[&ChatMessage]) {
        let span = self.span(self.trace, messages);
        self.db.write_spans_to_branch(branch, "default", vec![span]).unwrap();
    }

    /// Store messages without a prompt in this trace.
    fn store(&mut self, messages: &[&ChatMessage]) {
        let span = self.span(trajectdb::TraceId::new_random(), messages);
        self.db.ingest_span(span).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn compact_as(
        &mut self,
        trace_id: &str,
        seq: u32,
        pre_head: [u8; 32],
        turns: Vec<[u8; 32]>,
        summary: [u8; 32],
        first_later: Option<[u8; 32]>,
    ) {
        let edge = CompactionEdge::new(
            trace_id,
            "default",
            seq,
            pre_head,
            turns,
            summary,
            first_later,
            100,
            20,
            self.next_ns as i64 + 10,
            "summary",
            BTreeMap::new(),
        );
        self.db.record_compaction_edge(edge).unwrap();
    }

    fn compact(
        &mut self,
        seq: u32,
        pre_head: [u8; 32],
        turns: Vec<[u8; 32]>,
        summary: [u8; 32],
        first_later: Option<[u8; 32]>,
    ) {
        let id = self.id();
        self.compact_as(&id, seq, pre_head, turns, summary, first_later);
    }

    fn record_head(&self, head: [u8; 32]) {
        self.db
            .record_compaction_trace_head(&self.id(), "default", head)
            .unwrap();
    }

    fn read(&self, mode: RehydrateMode) -> Vec<String> {
        texts(self.db.rehydrate_trajectory(&self.id(), "default", mode))
    }

    fn read_on_branch(&self, branch: &str, mode: RehydrateMode) -> Vec<String> {
        texts(
            self.db
                .rehydrate_trajectory_on_branch(&self.id(), branch, "default", mode),
        )
    }

    fn close(self) {
        let dir = self.dir.clone();
        drop(self);
        let _ = fs::remove_dir_all(&dir);
    }
}

fn texts(
    read: trajectdb::Result<trajectdb::query::compaction::RehydratedTrajectory>,
) -> Vec<String> {
    read.unwrap().turns.into_iter().map(|t| t.content).collect()
}

const EXACT: RehydrateMode = RehydrateMode::ExactLlmView;
const FULL: RehydrateMode = RehydrateMode::FullLossless;

#[test]
fn entries_keep_old_analyze_and_rehydrate_answers() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let (m0, u1, a1, u2, title) = (
        turn("system", "Main agent."),
        turn("user", "First question."),
        turn("assistant", "First answer."),
        turn("user", "Second question."),
        turn("user", "Give this chat a title."),
    );
    let mut c = Conversation::new("entries_keep_old_answers");
    c.prompt(&[&m0, &u1, &a1]);
    c.prompt(&[&m0, &u2]);
    // The helper call is the newest prompt, which is what an old leader shows.
    c.prompt(&[&title]);
    c.db.create_branch("side", Some("main"), "default", "entry answers").unwrap();
    let chain = c.nodes(&[&m0, &u1, &a1]);
    let never_stored = c.head(&[&turn("system", "Summary that was never stored.")]);
    let dashed = c.dashed_id();
    c.compact_as(&dashed, 1, chain[2], vec![chain[1], chain[2]], never_stored, None);

    let unknown = "ffffffffffffffffffffffffffffffff";
    for level in [1, 2, 3] {
        let _entry = ApplyLevelScope::enter(level);
        let missing = c.db.analyze_compaction(unknown, "default").unwrap();
        assert_eq!(missing.compaction_count, 0, "level {level}");
        let rows = c.db.query(&format!("ANALYZE COMPACTION '{unknown}'")).unwrap();
        assert_eq!(rows.rows.len(), 1, "level {level}: an unknown trace gives one row");

        // The record under the dashed ID names a summary that is not stored. The leader did not
        // see it under the plain ID, so the entry must not fail on it either.
        let plain = c
            .db
            .analyze_compaction(&c.id(), "default")
            .unwrap_or_else(|e| panic!("level {level}: entry must keep its answer: {e}"));
        assert_eq!(plain.compaction_count, 0, "level {level}");
        assert!(matches!(
            c.db.analyze_compaction(&dashed, "default"),
            Err(DbError::NotFound(_))
        ));

        assert_eq!(c.read(EXACT), ["Give this chat a title."], "level {level}");
        assert_eq!(c.read(FULL), ["Give this chat a title."], "level {level}");
        for mode in [EXACT, FULL] {
            assert_eq!(
                c.read_on_branch("side", mode),
                c.read(mode),
                "level {level}: a branch keeps the old answer too"
            );
        }
        assert!(matches!(
            c.db.rehydrate_trajectory(unknown, "default", EXACT),
            Err(DbError::NotFound(_))
        ));
    }

    // Outside an entry the record is found and the main conversation is shown.
    assert!(c.db.analyze_compaction(&c.id(), "default").is_err());
    assert_eq!(c.read(EXACT), ["Main agent.", "Second question."]);
    assert_eq!(
        c.read(FULL),
        ["Main agent.", "First question.", "First answer.", "Second question."]
    );
    c.close();
}

#[test]
fn record_resend_with_dashed_id_stays_ok() {
    use std::collections::HashMap;
    use trajectdb::codec::base64::hex_encode;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let (u1, a1, s1) =
        (turn("user", "Question."), turn("assistant", "Answer."), turn("system", "Summary."));
    let mut c = Conversation::new("record_resend_dashed");
    c.prompt(&[&u1, &a1]);
    c.store(&[&s1]);
    let chain = c.nodes(&[&u1, &a1]);
    let summary = c.head(&[&s1]);
    let body = format!(
        r#"{{"trace_id":"{}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}","{}"],"summary_node_hash":"{}","strategy":"summary","pre_tokens":100,"summary_tokens":20,"timestamp_ns":5000}}"#,
        c.dashed_id(),
        hex_encode(&chain[1]),
        hex_encode(&chain[0]),
        hex_encode(&chain[1]),
        hex_encode(&summary),
    );
    for attempt in 1..=2 {
        let resp = handle_request(
            &c.db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/compaction/record".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.clone().into_bytes(),
            },
        );
        assert_eq!(
            resp.status,
            201,
            "attempt {attempt}: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
    for id in [c.id(), c.dashed_id(), c.id().to_uppercase(), c.dashed_id().to_uppercase()] {
        let report = c.db.analyze_compaction(&id, "default").unwrap();
        assert_eq!(report.compaction_count, 1, "{id}");
    }
    c.close();
}

#[test]
fn foreign_record_under_dashed_id_does_not_block_the_owner() {
    let (u1, a1, s1, u2) = (
        turn("user", "Question of the owner."),
        turn("assistant", "Answer to the owner."),
        turn("system", "Summary for the owner."),
        turn("user", "Next question."),
    );
    let mut c = Conversation::new("foreign_dashed_record");
    // Another tenant records a compaction under the dashed ID before the owner writes anything.
    let foreign = CompactionEdge::new(
        c.dashed_id(),
        "other",
        1,
        [7; 32],
        vec![[7; 32]],
        [8; 32],
        None,
        10,
        2,
        500,
        "summary",
        BTreeMap::new(),
    );
    c.db.record_compaction_edge(foreign).unwrap();

    c.prompt(&[&u1, &a1]);
    let chain = c.nodes(&[&u1, &a1]);
    let summary = c.head(&[&s1]);
    c.prompt(&[&s1, &u2]);
    assert_eq!(c.read(EXACT), ["Summary for the owner.", "Next question."]);
    assert_eq!(c.db.analyze_compaction(&c.id(), "default").unwrap().compaction_count, 0);

    c.compact(1, chain[1], chain.clone(), summary, None);
    assert_eq!(
        c.read(FULL),
        ["Question of the owner.", "Answer to the owner.", "Next question."]
    );
    assert_eq!(c.db.analyze_compaction(&c.id(), "default").unwrap().compaction_count, 1);

    // The spelling that is asked for still belongs to the other tenant.
    let refused = c.db.rehydrate_trajectory(&c.dashed_id(), "default", EXACT);
    assert!(matches!(refused, Err(DbError::PermissionDenied(_))), "{refused:?}");
    let refused = c.db.analyze_compaction(&c.dashed_id(), "default");
    assert!(matches!(refused, Err(DbError::PermissionDenied(_))), "{refused:?}");
    c.close();
}

#[test]
fn foreign_span_in_the_trace_does_not_block_a_recorded_conversation() {
    let (u1, a1, x1) = (
        turn("user", "Question of the owner."),
        turn("assistant", "Answer to the owner."),
        turn("user", "Prompt of another tenant."),
    );
    let mut c = Conversation::new("foreign_span_in_trace");
    c.prompt(&[&u1, &a1]);
    let head = c.head(&[&u1, &a1]);
    c.record_head(head);
    let mut foreign = c.span(c.trace, &[&x1]);
    foreign
        .attributes
        .insert("tenant_id".into(), trajectdb::codec::json::JsonValue::String("other".into()));
    c.db.ingest_span(foreign).unwrap();

    assert_eq!(c.read(EXACT), ["Question of the owner.", "Answer to the owner."]);
    assert_eq!(c.read(FULL), ["Question of the owner.", "Answer to the owner."]);
    // Nothing is recorded for the other tenant, so the shared trace stays closed to it.
    let refused = c.db.rehydrate_trajectory(&c.id(), "other", EXACT);
    assert!(matches!(refused, Err(DbError::PermissionDenied(_))), "{refused:?}");
    c.close();
}

#[test]
fn test_rehydrate_edit_before_compaction_shows_only_the_new_branch() {
    let (m0, u1, a1, s1, u3) = (
        turn("system", "m0"),
        turn("user", "u1"),
        turn("assistant", "a1"),
        turn("system", "S1"),
        turn("user", "u3"),
    );
    let edited = turn("user", "u2 edited");
    for recorded in [false, true] {
        let mut c = Conversation::new("edit_before_compaction");
        c.prompt(&[&m0, &u1, &a1]);
        let chain = c.nodes(&[&m0, &u1, &a1]);
        let summary = c.head(&[&m0, &s1]);
        c.prompt(&[&m0, &s1, &u3]);
        let later = c.head(&[&m0, &s1, &u3]);
        c.compact(1, chain[2], vec![chain[1], chain[2]], summary, Some(later));
        if recorded {
            c.record_head(later);
        }
        assert_eq!(c.read(EXACT), ["m0", "S1", "u3"]);
        assert_eq!(c.read(FULL), ["m0", "u1", "a1", "u3"]);

        c.prompt(&[&m0, &u1, &a1, &edited]);
        for mode in [EXACT, FULL, RehydrateMode::AtTurn(3)] {
            assert_eq!(
                c.read(mode),
                ["m0", "u1", "a1", "u2 edited"],
                "recorded={recorded} {mode:?}: the abandoned conversation stays away"
            );
        }
        c.close();
    }
}

#[test]
fn test_rehydrate_edit_inside_a_nested_compaction_shows_each_turn_once() {
    let m0 = turn("system", "m0");
    let (u1, a1, u2, a2) =
        (turn("user", "u1"), turn("assistant", "a1"), turn("user", "u2"), turn("assistant", "a2"));
    let (s1, s2, u3) = (turn("system", "S1"), turn("system", "S2"), turn("user", "u3"));
    let edited = turn("user", "u2 edited");
    for recorded in [false, true] {
        let mut c = Conversation::new("edit_inside_nested");
        let first = c.nodes(&[&m0, &u1, &a1]);
        c.prompt(&[&m0, &u1, &a1]);
        let second = c.nodes(&[&m0, &s1, &u2, &a2]);
        c.prompt(&[&m0, &s1, &u2, &a2]);
        c.prompt(&[&m0, &s2, &u3]);
        let third = c.nodes(&[&m0, &s2, &u3]);
        c.compact(1, first[2], vec![first[1], first[2]], second[1], None);
        c.compact(2, second[3], second[1..].to_vec(), third[1], None);
        if recorded {
            c.record_head(third[2]);
        }
        assert_eq!(c.read(FULL), ["m0", "u1", "a1", "u2", "a2", "u3"]);
        // The edit goes back to a turn that only the inner summary replaced.
        c.prompt(&[&m0, &u1, &a1, &edited]);
        for mode in [EXACT, FULL] {
            assert_eq!(c.read(mode), ["m0", "u1", "a1", "u2 edited"], "recorded={recorded}");
        }
        c.close();
    }
}

#[test]
fn test_rehydrate_changed_system_prompt_keeps_later_turns() {
    let (sys_a, sys_b) = (turn("system", "sysA"), turn("system", "sysB"));
    let (u1, a1, s1) = (turn("user", "u1"), turn("assistant", "a1"), turn("system", "S1"));
    let (u2, a2, u3) = (turn("user", "u2"), turn("assistant", "a2"), turn("user", "u3"));
    for recorded in [false, true] {
        let mut c = Conversation::new("changed_system_prompt");
        c.prompt(&[&sys_a, &u1, &a1]);
        let chain = c.nodes(&[&sys_a, &u1, &a1]);
        c.prompt(&[&sys_a, &s1, &u2]);
        let later = c.nodes(&[&sys_a, &s1, &u2]);
        c.compact(1, chain[2], vec![chain[1], chain[2]], later[1], Some(later[2]));
        if recorded {
            c.record_head(later[2]);
        }
        c.prompt(&[&sys_b, &s1, &u2, &a2, &u3]);
        assert_eq!(c.read(EXACT), ["sysB", "S1", "u2", "a2", "u3"], "recorded={recorded}");
        assert_eq!(c.read(FULL), ["sysB", "u1", "a1", "u2", "a2", "u3"], "recorded={recorded}");
        c.close();
    }
}

#[test]
fn test_rehydrate_summary_sent_alone_does_not_end_the_conversation() {
    let (m0, u1, a1) = (turn("system", "m0"), turn("user", "u1"), turn("assistant", "a1"));
    let (s1, u3) = (turn("system", "S1"), turn("user", "u3"));
    for recorded in [false, true] {
        let mut c = Conversation::new("summary_sent_alone");
        c.prompt(&[&m0, &u1, &a1]);
        let chain = c.nodes(&[&m0, &u1, &a1]);
        c.prompt(&[&s1]);
        let summary = c.head(&[&s1]);
        c.compact(1, chain[2], vec![chain[1], chain[2]], summary, None);
        if recorded {
            c.record_head(summary);
        }
        c.prompt(&[&m0, &s1, &u3]);
        assert_eq!(c.read(EXACT), ["m0", "S1", "u3"], "recorded={recorded}");
        assert_eq!(c.read(FULL), ["m0", "u1", "a1", "u3"], "recorded={recorded}");
        c.close();
    }
}

#[test]
fn test_rehydrate_branch_prompts_win_over_head_recorded_on_main() {
    let (m0, u1, a1, s1) = (
        turn("system", "m0"),
        turn("user", "u1"),
        turn("assistant", "a1"),
        turn("system", "S1"),
    );
    let (u3, u3b, a3b) = (turn("user", "u3"), turn("user", "u3b"), turn("assistant", "a3b"));
    for recorded in [false, true] {
        let mut c = Conversation::new("branch_prompts_win");
        c.prompt(&[&m0, &u1, &a1]);
        let chain = c.nodes(&[&m0, &u1, &a1]);
        c.prompt(&[&m0, &s1]);
        let summary = c.head(&[&m0, &s1]);
        c.compact(1, chain[2], vec![chain[1], chain[2]], summary, None);
        c.db.create_branch("alt", Some("main"), "default", "other answer").unwrap();
        c.prompt_on_branch("alt", &[&m0, &s1, &u3b, &a3b]);
        // `main` goes on later than the branch.
        c.prompt(&[&m0, &s1, &u3]);
        if recorded {
            let head = c.head(&[&m0, &s1, &u3]);
            c.record_head(head);
        }
        assert_eq!(c.read(EXACT), ["m0", "S1", "u3"], "recorded={recorded}");
        assert_eq!(c.read_on_branch("alt", EXACT), ["m0", "S1", "u3b", "a3b"], "recorded={recorded}");
        assert_eq!(
            c.read_on_branch("alt", FULL),
            ["m0", "u1", "a1", "u3b", "a3b"],
            "recorded={recorded}"
        );
        c.close();
    }
}

#[test]
fn test_rehydrate_second_compaction_without_new_head() {
    let (m0, m1, m2, m3) =
        (turn("system", "m0"), turn("user", "m1"), turn("assistant", "m2"), turn("user", "m3"));
    let (k, s1, s2) = (turn("assistant", "k"), turn("system", "S1"), turn("system", "S2"));
    for (recorded, later_prompt) in [(true, false), (true, true), (false, true)] {
        let mut c = Conversation::new("second_compaction_old_head");
        let first = c.nodes(&[&m0, &m1, &m2, &k]);
        c.prompt(&[&m0, &m1, &m2, &k]);
        let second = c.nodes(&[&m0, &s1, &m3]);
        c.prompt(&[&m0, &s1, &m3]);
        let after = c.nodes(&[&m0, &s2]);
        c.compact(1, first[3], first[1..].to_vec(), second[1], Some(second[2]));
        if recorded {
            c.record_head(second[2]);
        }
        if later_prompt {
            c.prompt(&[&m0, &s2]);
        } else {
            c.store(&[&m0, &s2]);
        }
        c.compact(2, second[2], second[1..].to_vec(), after[1], None);
        let case = format!("recorded={recorded} later_prompt={later_prompt}");
        assert_eq!(c.read(EXACT), ["m0", "S2"], "{case}");
        assert_eq!(c.read(FULL), ["m0", "m1", "m2", "k", "m3"], "{case}");
        c.close();
    }
}

#[test]
fn test_rehydrate_two_missing_compactions_are_added_in_order() {
    let m0 = turn("system", "m0");
    let (u1, a1, u2, a2) =
        (turn("user", "u1"), turn("assistant", "a1"), turn("user", "u2"), turn("assistant", "a2"));
    let (s1, s2, u5) = (turn("system", "S1"), turn("system", "S2"), turn("user", "u5"));
    for recorded in [false, true] {
        for first_is_sent in [false, true] {
            let mut c = Conversation::new("two_missing_compactions");
            let chain = c.nodes(&[&m0, &u1, &a1]);
            c.prompt(&[&m0, &u1, &a1]);
            let second = c.nodes(&[&m0, &s1, &u2, &a2]);
            c.prompt(&[&m0, &s1, &u2, &a2]);
            // The second summary is stored only by another trace.
            c.store(&[&m0, &s1, &s2]);
            let both = c.nodes(&[&m0, &s1, &s2]);
            c.compact(1, chain[2], vec![chain[1], chain[2]], second[1], None);
            c.compact(2, second[3], vec![second[2], second[3]], both[2], None);
            let newest: Vec<&ChatMessage> =
                if first_is_sent { vec![&m0, &s1, &u5] } else { vec![&m0, &u5] };
            c.prompt(&newest);
            if recorded {
                let head = c.head(&newest);
                c.record_head(head);
            }
            let case = format!("recorded={recorded} first_is_sent={first_is_sent}");
            assert_eq!(c.read(EXACT), ["m0", "S1", "S2", "u5"], "{case}");
            assert_eq!(c.read(FULL), ["m0", "u1", "a1", "u2", "a2", "u5"], "{case}");
            c.close();
        }
    }
}

#[test]
fn test_rehydrate_missing_unstored_summary_is_expanded_behind_the_shared_beginning() {
    let m0 = turn("system", "m0");
    let (u1, a1, u2, u3) =
        (turn("user", "u1"), turn("assistant", "a1"), turn("user", "u2"), turn("user", "u3"));
    let mut c = Conversation::new("unstored_summary_place");
    let chain = c.nodes(&[&m0, &u1, &a1, &u2]);
    c.prompt(&[&m0, &u1, &a1, &u2]);
    let never_stored = c.head(&[&turn("system", "never stored")]);
    c.compact(1, chain[3], chain[1..].to_vec(), never_stored, None);
    c.prompt(&[&m0, &u3]);
    assert_eq!(c.read(FULL), ["m0", "u1", "a1", "u2", "u3"]);

    let exact = c.db.rehydrate_trajectory(&c.id(), "default", EXACT).unwrap();
    let shown: Vec<(&str, Option<usize>)> =
        exact.turns.iter().map(|t| (t.content.as_str(), t.original_turn_index)).collect();
    // The counter moves on over the turns that the missing summary stands for.
    assert_eq!(shown, [("m0", Some(0)), ("u3", Some(4))]);
    // Later turns stay readable by number although the summary before them is not stored.
    assert_eq!(c.read(RehydrateMode::AtTurn(2)), ["m0", "u1", "a1"]);
    assert_eq!(c.read(RehydrateMode::AtTurn(4)), ["m0", "u3"]);
    c.close();
}

#[test]
fn test_rehydrate_helper_call_without_any_record_does_not_take_over() {
    let (m0, u1, a1, title) = (
        turn("system", "m0"),
        turn("user", "u1"),
        turn("assistant", "a1"),
        turn("user", "Give this chat a title."),
    );
    for recorded in [false, true] {
        let mut c = Conversation::new("helper_without_record");
        // The helper call comes first once and last once.
        c.prompt(&[&title]);
        c.prompt(&[&m0, &u1]);
        c.prompt(&[&m0, &u1, &a1]);
        if recorded {
            let head = c.head(&[&m0, &u1]);
            c.record_head(head);
        }
        c.prompt(&[&title]);
        for mode in [EXACT, FULL] {
            assert_eq!(c.read(mode), ["m0", "u1", "a1"], "recorded={recorded}");
        }
        c.close();
    }
}

#[test]
fn test_rehydrate_newest_record_wins_across_spellings() {
    let (u1, u2, u3) = (turn("user", "u1"), turn("user", "u2"), turn("user", "u3"));
    let (s1, s2, s3) = (turn("system", "S1"), turn("system", "S2"), turn("system", "S3"));
    let after = turn("user", "after the newest");
    let mut c = Conversation::new("newest_record_across_spellings");
    c.store(&[&s3, &after]);
    let dashed = c.dashed_id();
    for summary in [&s1, &s2, &s3] {
        c.store(&[summary]);
    }
    let summaries: Vec<[u8; 32]> = [&s1, &s2, &s3].iter().map(|s| c.head(&[s])).collect();
    // Two records under the dashed ID, then a newer one that counts from 1 under the plain ID.
    let plain = c.id();
    for (id, seq, message, summary) in
        [(&dashed, 1, &u1, 0), (&dashed, 2, &u2, 1), (&plain, 1, &u3, 2)]
    {
        c.store(&[message]);
        let node = c.head(&[message]);
        let first_later = (summary == 2).then(|| c.head(&[&s3, &after]));
        c.compact_as(id, seq, node, vec![node], summaries[summary], first_later);
    }
    for id in [&plain, &dashed] {
        let got = texts(c.db.rehydrate_trajectory(id, "default", FULL));
        assert_eq!(got.len(), 4, "{id}: {got:?}");
        assert_eq!(got[3], "after the newest", "{id}: {got:?}");
        let boundary = c.db.rehydrate_trajectory(id, "default", FULL).unwrap().boundaries;
        assert_eq!(boundary.len(), 3, "{id}");
    }
    c.close();
}

#[test]
fn test_rehydrate_newest_head_wins_across_spellings() {
    let (m0, u1, a1) = (turn("system", "m0"), turn("user", "u1"), turn("assistant", "a1"));
    for newest_is_dashed in [true, false] {
        let mut c = Conversation::new("newest_head_across_spellings");
        c.prompt(&[&m0, &u1]);
        c.store(&[&m0, &u1, &a1]);
        let chain = c.nodes(&[&m0, &u1, &a1]);
        let (plain, dashed) = if newest_is_dashed { (1, 2) } else { (2, 1) };
        c.record_head(chain[plain]);
        c.db.record_compaction_trace_head(&c.dashed_id(), "default", chain[dashed]).unwrap();
        for id in [c.id(), c.dashed_id()] {
            let got = texts(c.db.rehydrate_trajectory(&id, "default", EXACT));
            assert_eq!(got, ["m0", "u1", "a1"], "newest_is_dashed={newest_is_dashed} {id}");
        }
        c.close();
    }
}

#[test]
fn test_rehydrate_uses_the_first_later_turn_or_summary_that_is_stored() {
    let (u1, a1, s1) = (turn("user", "u1"), turn("assistant", "a1"), turn("system", "S1"));
    let never = turn("user", "never stored");
    let mut c = Conversation::new("first_stored_start");
    c.store(&[&u1, &a1]);
    c.store(&[&s1]);
    let chain = c.nodes(&[&u1, &a1]);
    let summary = c.head(&[&s1]);
    let missing = c.head(&[&never]);
    c.compact(1, chain[1], chain.clone(), summary, Some(missing));
    c.record_head(missing);
    assert_eq!(c.read(EXACT), ["S1"]);
    assert_eq!(c.read(FULL), ["u1", "a1"]);
    c.close();
}

#[test]
fn test_exact_llm_without_prompt_and_stored_summary_is_not_found() {
    let (u1, a1) = (turn("user", "u1"), turn("assistant", "a1"));
    let mut c = Conversation::new("exact_nothing_stored");
    c.store(&[&u1, &a1]);
    let chain = c.nodes(&[&u1, &a1]);
    c.compact(1, chain[1], chain.clone(), [9; 32], None);
    let exact = c.db.rehydrate_trajectory(&c.id(), "default", EXACT);
    assert!(matches!(exact, Err(DbError::NotFound(_))), "{exact:?}");
    // The compacted turns themselves are stored.
    assert_eq!(c.read(FULL), ["u1", "a1"]);
    c.close();
}

#[test]
fn test_exact_llm_works_when_only_a_compacted_turn_was_never_stored() {
    let (u1, s1, u2) = (turn("user", "u1"), turn("system", "S1"), turn("user", "u2"));
    for recorded in [false, true] {
        let mut c = Conversation::new("exact_unstored_turn");
        c.prompt(&[&u1]);
        c.prompt(&[&s1, &u2]);
        let later = c.nodes(&[&s1, &u2]);
        let missing: [u8; 32] = Hash256::of(b"a turn that was never stored").0;
        c.compact(1, missing, vec![missing], later[0], None);
        if recorded {
            c.record_head(later[1]);
        }
        let exact = c.db.rehydrate_trajectory(&c.id(), "default", EXACT).unwrap();
        let shown: Vec<&str> = exact.turns.iter().map(|t| t.content.as_str()).collect();
        assert_eq!(shown, ["S1", "u2"], "recorded={recorded}");
        assert!(exact.turns.iter().all(|t| t.original_turn_index.is_none()));
        assert!(!exact.original_tokens_known);
        let json = exact.to_json();
        assert_eq!(
            json.get("original_uncompacted_tokens"),
            Some(&trajectdb::codec::json::JsonValue::Null)
        );
        let full = c.db.rehydrate_trajectory(&c.id(), "default", FULL);
        assert!(
            matches!(&full, Err(DbError::NotFound(m)) if m.contains(&Hash256(missing).to_hex())),
            "FULL_LOSSLESS names the missing turn: {full:?}"
        );
        let at = c.db.rehydrate_trajectory(&c.id(), "default", RehydrateMode::AtTurn(0));
        assert!(matches!(at, Err(DbError::NotFound(_))), "{at:?}");
        c.close();
    }
}

#[test]
fn test_rehydrate_reads_each_chain_once() {
    use std::collections::HashSet;
    use trajectdb::query::compaction::dag_node_reads_on_this_thread;

    for recorded in [false, true] {
        let mut c = Conversation::new("reads_each_chain_once");
        let m0 = turn("system", "m0");
        let mut distinct: HashSet<[u8; 32]> = HashSet::new();
        let mut before: Vec<ChatMessage> = vec![m0.clone()];
        for round in 1..=4u32 {
            let mut chain = Vec::new();
            for step in 0..12 {
                before.push(turn("user", &format!("round {round} step {step}")));
                let prompt: Vec<&ChatMessage> = before.iter().collect();
                c.prompt(&prompt);
                chain = c.nodes(&prompt);
                distinct.extend(chain.iter().copied());
            }
            let summary = turn("system", &format!("S{round}"));
            let after = c.nodes(&[&m0, &summary]);
            c.compact(round, *chain.last().unwrap(), chain[1..].to_vec(), after[1], None);
            before = vec![m0.clone(), summary];
        }
        before.push(turn("user", "last"));
        let prompt: Vec<&ChatMessage> = before.iter().collect();
        c.prompt(&prompt);
        let chain = c.nodes(&prompt);
        distinct.extend(chain.iter().copied());
        if recorded {
            c.record_head(chain[2]);
        }
        for mode in [EXACT, FULL] {
            let start = dag_node_reads_on_this_thread();
            let turns = c.read(mode).len();
            let reads = dag_node_reads_on_this_thread() - start;
            assert_eq!(turns, if mode == FULL { 1 + 4 * 12 + 1 } else { 3 });
            assert!(
                reads <= distinct.len() as u64,
                "recorded={recorded} {mode:?}: {reads} reads for {} stored nodes",
                distinct.len()
            );
        }
        c.close();
    }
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
            model: "test-model".into(),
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
            model: "test-model".into(),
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
            model: "test-model".into(),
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
            100,
            20,
            2_900,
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
            model: "test-model".into(),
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

    let ctrl_exact = db
        .rehydrate_trajectory(&tid_without_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap();
    assert_eq!(ctrl_exact.turns.len(), 4);
    let ctrl_full = db
        .rehydrate_trajectory(&tid_without_hex, "default", RehydrateMode::FullLossless)
        .unwrap();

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
        model: "test-model".into(),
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
        model: "test-model".into(),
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
        model: "test-model".into(),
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
        200,
        40,
        2_800,
        "summary_v1",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();

    let dashed_report = db.analyze_compaction(dashed_tid, "default").unwrap();
    assert_eq!(dashed_report.compaction_count, 1);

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

    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "test-model".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![m0.clone(), m1.clone()],
        ..Span::default()
    })
    .unwrap();
    let spans = db.get_trace_spans(&tid).unwrap();
    let pre_head = spans[0].context_dag_head.unwrap();

    let tid_helper = TraceId::from_hex("8bf92f3577b34da6a3ce929d0e0e4740").unwrap();
    db.ingest_span(Span {
        trace_id: tid_helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "test-model".into(),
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
        model: "test-model".into(),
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
        200,
        50,
        3_000,
        "summary_v1",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();
    db.record_compaction_trace_head(&tid_hex, "default", post_head.0)
        .unwrap();

    db.create_branch("rehydrate_br", Some("main"), "default", "branch compaction head test")
        .unwrap();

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
    let sys_hash = hspans.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap();
    let pre_u_hash = hspans.iter().find(|s| s.step_index == 2).unwrap().context_dag_head.unwrap();
    let summary_hash = hspans.iter().find(|s| s.step_index == 3).unwrap().context_dag_head.unwrap();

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
            "Now check shard 1.",
            "Shard 1 is healthy.",
        ],
        "FULL_LOSSLESS must show the compacted turns behind the shared system prompt, and that prompt once"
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

#[test]
fn test_rehydrate_partial_compaction_preserves_kept_turns_and_handles_unstored_summary() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("rehydrate_partial_compaction_kept_turns");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let m_a = ChatMessage::new("user", "Turn A");
    let m_b = ChatMessage::new("assistant", "Turn B");
    let m_c = ChatMessage::new("user", "Turn C (kept)");
    let m_d = ChatMessage::new("assistant", "Turn D (kept)");
    let m_e = ChatMessage::new("user", "Turn E (post-compaction)");
    let m_sum = ChatMessage::new("system", "[Summary] Condensed A and B.");

    // Intern prefix nodes via a helper trace so we have exact node hashes for A, B, and S.
    let helper = TraceId::new_random();
    for (step, msgs) in [
        (1, vec![m_a.clone()]),
        (2, vec![m_a.clone(), m_b.clone()]),
        (3, vec![m_sum.clone()]),
    ] {
        db.ingest_span(Span {
            trace_id: helper,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            start_ns: 100 * step as u64,
            end_ns: 100 * step as u64 + 50,
            step_index: step,
            input_messages: msgs,
            ..Span::default()
        })
        .unwrap();
    }
    let hspans = db.get_trace_spans(&helper).unwrap();
    let hash_a = hspans.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap();
    let hash_b = hspans.iter().find(|s| s.step_index == 2).unwrap().context_dag_head.unwrap();
    let stored_sum = hspans.iter().find(|s| s.step_index == 3).unwrap().context_dag_head.unwrap();
    let unstored_sum = Hash256::of(b"summary_not_yet_stored_in_dag");

    // (a) Summary IS stored, prompt is [A, B, C, D], only [A, B] compacted, no later prompt yet:
    //     FULL_LOSSLESS, EXACT_LLM, and AT_TURN(3) must ALL return [A, B, C, D] (never dropping C, D!).
    let tid_stored = TraceId::new_random();
    let tid_stored_hex = tid_stored.to_hex();
    db.ingest_span(Span {
        trace_id: tid_stored,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![m_a.clone(), m_b.clone(), m_c.clone(), m_d.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_head_stored = db.get_trace_spans(&tid_stored).unwrap()[0]
        .context_dag_head
        .unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        &tid_stored_hex,
        "default",
        1,
        pre_head_stored.0,
        vec![hash_a.0, hash_b.0],
        stored_sum.0,
        None,
        120,
        30,
        2_500,
        "sliding_window",
        BTreeMap::new(),
    ))
    .unwrap();

    for mode in [
        RehydrateMode::FullLossless,
        RehydrateMode::ExactLlmView,
        RehydrateMode::AtTurn(3),
    ] {
        let res = db
            .rehydrate_trajectory(&tid_stored_hex, "default", mode)
            .unwrap();
        let contents: Vec<&str> = res.turns.iter().map(|t| t.content.as_str()).collect();
        assert_eq!(
            contents,
            vec!["Turn A", "Turn B", "Turn C (kept)", "Turn D (kept)"],
            "partial compaction with no later prompt yet must preserve C and D in {mode:?}"
        );
    }

    // Once a later prompt [S, C, D, E] arrives, FULL_LOSSLESS returns [A, B, C, D, E] and
    // EXACT_LLM returns [S, C, D, E].
    db.ingest_span(Span {
        trace_id: tid_stored,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 3_000,
        end_ns: 4_000,
        step_index: 2,
        input_messages: vec![m_sum.clone(), m_c.clone(), m_d.clone(), m_e.clone()],
        ..Span::default()
    })
    .unwrap();
    let after_full: Vec<String> = db
        .rehydrate_trajectory(&tid_stored_hex, "default", RehydrateMode::FullLossless)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        after_full,
        vec![
            "Turn A",
            "Turn B",
            "Turn C (kept)",
            "Turn D (kept)",
            "Turn E (post-compaction)",
        ]
    );
    let after_exact: Vec<String> = db
        .rehydrate_trajectory(&tid_stored_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        after_exact,
        vec![
            "[Summary] Condensed A and B.",
            "Turn C (kept)",
            "Turn D (kept)",
            "Turn E (post-compaction)",
        ]
    );

    // (b) Summary is NOT stored in DAG yet, prompt is [A, B, C, D], only [A, B] compacted,
    //     no later prompt yet: every mode returns [A, B, C, D].
    let tid_unstored = TraceId::new_random();
    let tid_unstored_hex = tid_unstored.to_hex();
    db.ingest_span(Span {
        trace_id: tid_unstored,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![m_a.clone(), m_b.clone(), m_c.clone(), m_d.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_head_unstored = db.get_trace_spans(&tid_unstored).unwrap()[0]
        .context_dag_head
        .unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        &tid_unstored_hex,
        "default",
        1,
        pre_head_unstored.0,
        vec![hash_a.0, hash_b.0],
        unstored_sum.0,
        None,
        120,
        30,
        2_500,
        "sliding_window",
        BTreeMap::new(),
    ))
    .unwrap();

    for mode in [
        RehydrateMode::FullLossless,
        RehydrateMode::ExactLlmView,
        RehydrateMode::AtTurn(3),
    ] {
        let res = db
            .rehydrate_trajectory(&tid_unstored_hex, "default", mode)
            .unwrap();
        let contents: Vec<&str> = res.turns.iter().map(|t| t.content.as_str()).collect();
        assert_eq!(
            contents,
            vec!["Turn A", "Turn B", "Turn C (kept)", "Turn D (kept)"],
            "partial compaction with unstored summary and no later prompt yet must return all four turns in {mode:?}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rehydrate_helper_call_in_same_trace_does_not_displace_main_conversation() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("rehydrate_helper_call_no_displace");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let sys = ChatMessage::new("system", "You are a main coding assistant.");
    let u1 = ChatMessage::new("user", "Inspect storage layer.");
    let a1 = ChatMessage::new("assistant", "Storage layer inspected.");
    let summary = ChatMessage::new("system", "[Summary] Inspected storage layer.");
    let u2 = ChatMessage::new("user", "Now inspect query planner.");
    let a2 = ChatMessage::new("assistant", "Query planner inspected.");
    let u3 = ChatMessage::new("user", "Summarize findings.");
    let title_sys = ChatMessage::new("system", "Generate a concise 3-word conversation title.");
    let title_u = ChatMessage::new("user", "Conversation topic: storage and query planner.");

    // Helper trace to intern individual node hashes cleanly.
    let intern = TraceId::new_random();
    for (step, msgs) in [
        (1, vec![sys.clone()]),
        (2, vec![sys.clone(), u1.clone()]),
        (3, vec![summary.clone()]),
    ] {
        db.ingest_span(Span {
            trace_id: intern,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            start_ns: 100 * step as u64,
            end_ns: 100 * step as u64 + 50,
            step_index: step,
            input_messages: msgs,
            ..Span::default()
        })
        .unwrap();
    }
    let ispans = db.get_trace_spans(&intern).unwrap();
    let h_sys = ispans.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap();
    let h_u1 = ispans.iter().find(|s| s.step_index == 2).unwrap().context_dag_head.unwrap();
    let h_sum = ispans.iter().find(|s| s.step_index == 3).unwrap().context_dag_head.unwrap();

    // Case (a): Main conversation continues after compaction (`[summary, u2, a2, u3]`), followed
    // by a side helper LLM call (title generator) in the EXACT SAME trace.
    let tid_a = TraceId::new_random();
    let tid_a_hex = tid_a.to_hex();
    db.ingest_span(Span {
        trace_id: tid_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_pre".into(),
        start_ns: 1_000,
        end_ns: 1_500,
        step_index: 1,
        input_messages: vec![sys.clone(), u1.clone(), a1.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_head_a = db.get_trace_spans(&tid_a).unwrap()[0].context_dag_head.unwrap();

    db.ingest_span(Span {
        trace_id: tid_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_post_1".into(),
        start_ns: 2_000,
        end_ns: 2_500,
        step_index: 2,
        input_messages: vec![summary.clone(), u2.clone()],
        ..Span::default()
    })
    .unwrap();
    let post1_head_a = db
        .get_trace_spans(&tid_a)
        .unwrap()
        .iter()
        .find(|s| s.step_index == 2)
        .unwrap()
        .context_dag_head
        .unwrap();

    db.record_compaction_edge(CompactionEdge::new(
        &tid_a_hex,
        "default",
        1,
        pre_head_a.0,
        vec![h_sys.0, h_u1.0, pre_head_a.0],
        h_sum.0,
        Some(post1_head_a.0),
        120,
        30,
        1_800,
        "summary",
        BTreeMap::new(),
    ))
    .unwrap();
    db.record_compaction_trace_head(&tid_a_hex, "default", post1_head_a.0)
        .unwrap();

    db.ingest_span(Span {
        trace_id: tid_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_post_2".into(),
        start_ns: 3_000,
        end_ns: 3_500,
        step_index: 3,
        input_messages: vec![summary.clone(), u2.clone(), a2.clone(), u3.clone()],
        ..Span::default()
    })
    .unwrap();

    // Side helper call (title generator) arrives LAST in the same trace!
    db.ingest_span(Span {
        trace_id: tid_a,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "helper_generate_title".into(),
        start_ns: 4_000,
        end_ns: 4_500,
        step_index: 4,
        input_messages: vec![title_sys.clone(), title_u.clone()],
        ..Span::default()
    })
    .unwrap();

    let full_a: Vec<String> = db
        .rehydrate_trajectory(&tid_a_hex, "default", RehydrateMode::FullLossless)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        full_a,
        vec![
            "You are a main coding assistant.",
            "Inspect storage layer.",
            "Storage layer inspected.",
            "Now inspect query planner.",
            "Query planner inspected.",
            "Summarize findings.",
        ],
        "helper title call in same trace must NOT displace main conversation in FULL_LOSSLESS"
    );
    let exact_a: Vec<String> = db
        .rehydrate_trajectory(&tid_a_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        exact_a,
        vec![
            "[Summary] Inspected storage layer.",
            "Now inspect query planner.",
            "Query planner inspected.",
            "Summarize findings.",
        ],
        "helper title call in same trace must NOT displace main conversation in EXACT_LLM"
    );

    // Case (b): Only `post1_head` recorded (no further main turns yet), then helper title call
    // arrives in the same trace: must keep `[summary, u2]`, never switch to the title call!
    let tid_b = TraceId::new_random();
    let tid_b_hex = tid_b.to_hex();
    db.ingest_span(Span {
        trace_id: tid_b,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_pre".into(),
        start_ns: 1_000,
        end_ns: 1_500,
        step_index: 1,
        input_messages: vec![sys.clone(), u1.clone(), a1.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid_b,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_post_1".into(),
        start_ns: 2_000,
        end_ns: 2_500,
        step_index: 2,
        input_messages: vec![summary.clone(), u2.clone()],
        ..Span::default()
    })
    .unwrap();
    let spans_b = db.get_trace_spans(&tid_b).unwrap();
    let pre_b = spans_b.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap();
    let post1_b = spans_b.iter().find(|s| s.step_index == 2).unwrap().context_dag_head.unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        &tid_b_hex,
        "default",
        1,
        pre_b.0,
        vec![h_sys.0, h_u1.0, pre_b.0],
        h_sum.0,
        Some(post1_b.0),
        120,
        30,
        1_800,
        "summary",
        BTreeMap::new(),
    ))
    .unwrap();
    db.record_compaction_trace_head(&tid_b_hex, "default", post1_b.0)
        .unwrap();
    db.ingest_span(Span {
        trace_id: tid_b,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "helper_generate_title".into(),
        start_ns: 3_000,
        end_ns: 3_500,
        step_index: 3,
        input_messages: vec![title_sys.clone(), title_u.clone()],
        ..Span::default()
    })
    .unwrap();
    let exact_b: Vec<String> = db
        .rehydrate_trajectory(&tid_b_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        exact_b,
        vec![
            "[Summary] Inspected storage layer.",
            "Now inspect query planner.",
        ],
        "helper call must not override recorded post-compaction head"
    );

    // Case (c): Detached post-compaction sharing system prompt `[sys, u2, a2]`, followed by a
    // helper title call with a different system prompt `[title_sys, title_u]`: main conversation
    // sharing the `sys` root must win over the unrelated helper call!
    let tid_c = TraceId::new_random();
    let tid_c_hex = tid_c.to_hex();
    db.ingest_span(Span {
        trace_id: tid_c,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_pre".into(),
        start_ns: 1_000,
        end_ns: 1_500,
        step_index: 1,
        input_messages: vec![sys.clone(), u1.clone(), a1.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_c = db.get_trace_spans(&tid_c).unwrap()[0].context_dag_head.unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        &tid_c_hex,
        "default",
        1,
        pre_c.0,
        vec![h_sys.0, h_u1.0, pre_c.0],
        h_sum.0,
        None,
        120,
        30,
        1_800,
        "summary",
        BTreeMap::new(),
    ))
    .unwrap();
    db.record_compaction_trace_head(&tid_c_hex, "default", h_sum.0)
        .unwrap();
    db.ingest_span(Span {
        trace_id: tid_c,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "main_detached_post".into(),
        start_ns: 2_000,
        end_ns: 2_500,
        step_index: 2,
        input_messages: vec![sys.clone(), u2.clone(), a2.clone()],
        ..Span::default()
    })
    .unwrap();
    db.ingest_span(Span {
        trace_id: tid_c,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "helper_generate_title".into(),
        start_ns: 3_000,
        end_ns: 3_500,
        step_index: 3,
        input_messages: vec![title_sys, title_u],
        ..Span::default()
    })
    .unwrap();
    let full_c: Vec<String> = db
        .rehydrate_trajectory(&tid_c_hex, "default", RehydrateMode::FullLossless)
        .unwrap()
        .turns
        .into_iter()
        .map(|t| t.content)
        .collect();
    assert_eq!(
        full_c,
        vec![
            "You are a main coding assistant.",
            "Inspect storage layer.",
            "Storage layer inspected.",
            "Now inspect query planner.",
            "Query planner inspected.",
        ],
        "detached post-compaction main conversation sharing system prompt must win over helper call"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rehydrate_summary_never_stored_as_message_returns_compacted_turns_or_errors() {
    use trajectdb::{DbConfig, Span, SpanKind, TraceId, TrajectDb};

    let dir = temp_dir("rehydrate_unstored_summary_message");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();

    let pre_u = ChatMessage::new("user", "Pre-compaction user turn.");
    let pre_a = ChatMessage::new("assistant", "Pre-compaction assistant turn.");
    let post_u = ChatMessage::new("user", "Post-compaction user turn.");
    let post_a = ChatMessage::new("assistant", "Post-compaction assistant turn.");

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
    let pre_head = db.get_trace_spans(&tid).unwrap()[0].context_dag_head.unwrap();

    let helper = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: helper,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        start_ns: 1_100,
        end_ns: 1_200,
        step_index: 1,
        input_messages: vec![pre_u.clone()],
        ..Span::default()
    })
    .unwrap();
    let pre_u_hash = db.get_trace_spans(&helper).unwrap()[0]
        .context_dag_head
        .unwrap();

    // Summary hash is NEVER interned as a DAG message node!
    let unstored_summary_hash = Hash256::of(b"external_summary_never_stored_as_dag_message");
    db.record_compaction_edge(CompactionEdge::new(
        &tid_hex,
        "default",
        1,
        pre_head.0,
        vec![pre_u_hash.0, pre_head.0],
        unstored_summary_hash.0,
        None,
        80,
        20,
        2_500,
        "external_summary",
        BTreeMap::new(),
    ))
    .unwrap();

    // Post-compaction prompts arrive detached (since the summary was never stored in messages).
    db.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "post_turns".into(),
        start_ns: 3_000,
        end_ns: 4_000,
        step_index: 2,
        input_messages: vec![post_u, post_a],
        ..Span::default()
    })
    .unwrap();

    // FULL_LOSSLESS must return ALL 4 turns (both compacted turns + both post-compaction turns),
    // never silently dropping the compacted turns!
    let full = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::FullLossless)
        .unwrap();
    let full_contents: Vec<&str> = full.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(
        full_contents,
        vec![
            "Pre-compaction user turn.",
            "Pre-compaction assistant turn.",
            "Post-compaction user turn.",
            "Post-compaction assistant turn.",
        ],
        "FULL_LOSSLESS must return compacted turns even when summary was never stored as a DAG message"
    );
    assert_eq!(full.compactions_traversed, 1);
    assert_eq!(full.boundaries.len(), 1);

    // AT_TURN for pre-compaction turns must return the compacted pre-compaction turns cleanly.
    let at_1 = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::AtTurn(1))
        .unwrap();
    let at_1_contents: Vec<&str> = at_1.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(
        at_1_contents,
        vec!["Pre-compaction user turn.", "Pre-compaction assistant turn."]
    );

    // EXACT_LLM shows the prompt without the summary, and never a stand-in for it.
    let exact = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap();
    let exact_contents: Vec<&str> = exact.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(
        exact_contents,
        vec!["Post-compaction user turn.", "Post-compaction assistant turn."]
    );
    assert_eq!(exact.original_uncompacted_tokens, full.original_uncompacted_tokens);

    // Later turns stay readable by number.
    let at_2 = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::AtTurn(2))
        .unwrap();
    let at_2_contents: Vec<&str> = at_2.turns.iter().map(|t| t.content.as_str()).collect();
    assert_eq!(at_2_contents, vec!["Post-compaction user turn."]);
    assert_eq!(at_2.turns[0].original_turn_index, Some(2));

    let _ = fs::remove_dir_all(&dir);
}
