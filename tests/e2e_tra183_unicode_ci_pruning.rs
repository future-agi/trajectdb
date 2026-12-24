//! TRA-183: Verify ILIKE, CONTAINS, positionCaseInsensitive, and SEARCH_TEXT on bare columns
//! produce identical results before and after SYSTEM FLUSH when rows contain Unicode characters
//! whose `.to_lowercase()` folds into ASCII (Kelvin sign `\u{212A}`, Turkish `İ`, etc.),
//! while preserving Bloom segment pruning on ASCII-only segments.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::ast::{BinOp, Expr, Literal};
use trajectdb::query::planner::{extract_pushdown_hints, segment_may_match, PushdownHints};
use trajectdb::storage::bloom::BloomFilter;
use trajectdb::storage::columnar_seg::SegmentZoneMap;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra183_{tag}_{}_{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn make_span(id_num: u64, name: &str, output_text: &str, attr_note: Option<&str>) -> Span {
    let mut trace_bytes = [0u8; 16];
    trace_bytes[8..16].copy_from_slice(&id_num.to_be_bytes());
    let mut span_bytes = [0u8; 8];
    span_bytes.copy_from_slice(&id_num.to_be_bytes());
    let mut attributes = BTreeMap::new();
    if let Some(note) = attr_note {
        attributes.insert("note".to_string(), JsonValue::String(note.to_string()));
    }
    Span {
        trace_id: TraceId(trace_bytes),
        span_id: SpanId(span_bytes),
        parent_span_id: None,
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_700_000_000_000_000_000 + id_num * 1_000_000,
        end_ns: 1_700_000_000_000_500_000 + id_num * 1_000_000,
        status: SpanStatus::Ok,
        status_message: String::new(),
        model: "gpt-4o".to_string(),
        provider: "openai".to_string(),
        input_tokens: 10,
        output_tokens: 10,
        cost_usd: 0.001,
        attributes,
        input_messages: Vec::new(),
        output_text: output_text.to_string(),
        tool_name: String::new(),
        tool_args: String::new(),
        tool_result: String::new(),
        events: Vec::new(),
        tags: Vec::new(),
        ..Default::default()
    }
}

fn query_count(db: &TrajectDb, sql: &str) -> (i64, usize) {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let cnt = match res.rows.first().and_then(|r| r.first()) {
        Some(JsonValue::Int(i)) => *i,
        Some(JsonValue::Float(f)) => *f as i64,
        other => panic!("unexpected count cell for {sql}: {other:?}"),
    };
    (cnt, res.segments_pruned)
}

fn query_names(db: &TrajectDb, sql: &str) -> Vec<String> {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let mut out: Vec<String> = res
        .rows
        .iter()
        .map(|r| match r.first() {
            Some(JsonValue::String(s)) => s.clone(),
            other => panic!("unexpected name cell for {sql}: {other:?}"),
        })
        .collect();
    out.sort();
    out
}

#[test]
fn test_tra183_kelvin_and_turkish_i_repros_before_and_after_flush() {
    let dir = temp_dir("repros");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Repro 1 (isolated segment): KELVIN SIGN (\u{212A}) + "ISS" lowercases to "kiss".
    // No ASCII "kis" exists anywhere in this segment!
    let s1 = make_span(1, "\u{212A}ISS_core", "\u{212A}ISS", Some("\u{212A}ISS_attr"));
    // Repro 2 (isolated segment): Turkish dotted capital İ (\u{0130}) lowercases to "i\u{0307}".
    let s2 = make_span(2, "dotted_bare", "\u{0130}", None);
    // Repro 2b (isolated segment): "AA\u{0130}BB" lowercases to "aai\u{0307}bb" -> ASCII 3-gram "aai".
    let s3 = make_span(3, "dotted_ascii3", "AA\u{0130}BB", Some("AA\u{0130}BB"));
    // Control row in its own segment.
    let s4 = make_span(4, "plain_control", "hello world", Some("plain"));

    // Verify memtable results BEFORE flush on a single DB, then flush each span into its
    // own isolated segment so cross-row trigrams cannot mask missing Bloom entries.
    db.ingest_spans(vec![s1.clone(), s2.clone(), s3.clone(), s4.clone()]).unwrap();

    let checks = [
        ("SELECT count() FROM spans WHERE output_text ILIKE '%kiss%'", 1i64),
        ("SELECT count() FROM spans WHERE positionCaseInsensitive(output_text, 'kiss') > 0", 1i64),
        ("SELECT count() FROM spans WHERE CONTAINS(output_text, 'kiss')", 1i64),
        ("SELECT count() FROM spans WHERE name ILIKE '%kiss%'", 1i64),
        ("SELECT count() FROM spans WHERE attributes->'note' ILIKE '%kiss%'", 1i64),
        ("SELECT count() FROM spans WHERE SEARCH_TEXT('kiss')", 1i64),
        ("SELECT count() FROM spans WHERE output_text ILIKE '%i\u{0307}%'", 2i64),
        ("SELECT count() FROM spans WHERE positionCaseInsensitive(output_text, 'i\u{0307}') > 0", 2i64),
        ("SELECT count() FROM spans WHERE CONTAINS(output_text, 'i\u{0307}')", 2i64),
        ("SELECT count() FROM spans WHERE output_text ILIKE '%aai%'", 1i64),
        ("SELECT count() FROM spans WHERE positionCaseInsensitive(output_text, 'aai') > 0", 1i64),
        ("SELECT count() FROM spans WHERE CONTAINS(output_text, 'aai')", 1i64),
        ("SELECT count() FROM spans WHERE attributes->'note' ILIKE '%aai%'", 1i64),
    ];

    for (sql, expected) in &checks {
        let (cnt, _) = query_count(&db, sql);
        assert_eq!(cnt, *expected, "BEFORE FLUSH mismatch for {sql}");
    }

    let dir_iso = temp_dir("repros_isolated");
    let db_iso = TrajectDb::open(DbConfig::new(&dir_iso)).unwrap();
    for sp in [s1, s2, s3, s4] {
        db_iso.ingest_spans(vec![sp]).unwrap();
        db_iso.query("SYSTEM FLUSH").unwrap();
    }

    for (sql, expected) in &checks {
        let (cnt, _) = query_count(&db_iso, sql);
        assert_eq!(cnt, *expected, "TRA-183: AFTER FLUSH mismatch for {sql}");
    }

    // Direct BloomFilter unit check for Unicode trigram insertion.
    let mut bf = BloomFilter::with_capacity(64, 12);
    bf.insert_trigrams("\u{212A}ISS", 256);
    bf.insert_trigrams("AA\u{0130}BB", 256);
    assert!(bf.may_contain_trigrams("kiss"), "BloomFilter must match 'kiss' for Kelvin sign");
    assert!(bf.may_contain_trigrams("aai"), "BloomFilter must match 'aai' for Turkish İ");
    assert!(!bf.may_contain_trigrams("zzzz_absent_ascii"), "BloomFilter must still prune absent ASCII");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir_iso);
}

#[test]
fn test_tra183_property_memtable_vs_flushed_unicode_and_ascii_pruning_control() {
    // 1. Property test: random strings with Kelvin sign (\u{212A}), İ (\u{0130}), ß (\u{00DF}),
    //    ſ (\u{017F}), ﬁ (\u{FB01}), and ASCII letters must return identical row sets before
    //    and after SYSTEM FLUSH for ILIKE, CONTAINS, and positionCaseInsensitive.
    let dir_prop = temp_dir("prop");
    let db_prop = TrajectDb::open(DbConfig::new(&dir_prop)).unwrap();

    let alphabet: &[&str] = &[
        "a", "i", "k", "s", "f", "l", "x", "A", "I", "K", "S",
        "\u{212A}", // KELVIN SIGN -> "k"
        "\u{0130}", // LATIN CAPITAL LETTER I WITH DOT ABOVE -> "i\u{0307}"
        "\u{00DF}", // LATIN SMALL LETTER SHARP S -> "ß"
        "\u{017F}", // LATIN SMALL LETTER LONG S -> "ſ"
        "\u{FB01}", // LATIN SMALL LIGATURE FI -> "ﬁ"
    ];

    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut all_spans = Vec::with_capacity(30);
    for idx in 1..=30u64 {
        let len = 4 + (next_u64() as usize % 10);
        let mut s = String::new();
        for _ in 0..len {
            let pick = alphabet[(next_u64() as usize) % alphabet.len()];
            s.push_str(pick);
        }
        all_spans.push(make_span(idx, &format!("row_{idx:03}"), &s, Some(&s)));
    }
    db_prop.ingest_spans(all_spans.clone()).unwrap();

    let needles = [
        "kis", "kiss", "aai", "iss", "ksi", "aik", "ski", "ass", "fix", "fil",
        "kkk", "iii", "sss", "aki", "sik",
    ];

    let mut before_results: Vec<(String, Vec<String>)> = Vec::new();
    for needle in &needles {
        for sql in [
            format!("SELECT name FROM spans WHERE output_text ILIKE '%{needle}%'"),
            format!("SELECT name FROM spans WHERE CONTAINS(output_text, '{needle}')"),
            format!("SELECT name FROM spans WHERE positionCaseInsensitive(output_text, '{needle}') > 0"),
        ] {
            let rows = query_names(&db_prop, &sql);
            before_results.push((sql, rows));
        }
    }

    // Flush each span into its own segment so cross-row trigrams never mask Bloom bugs.
    let dir_flushed = temp_dir("prop_flushed");
    let db_flushed = TrajectDb::open(DbConfig::new(&dir_flushed)).unwrap();
    for sp in &all_spans {
        db_flushed.ingest_spans(vec![sp.clone()]).unwrap();
        db_flushed.query("SYSTEM FLUSH").unwrap();
    }

    let mut total_non_empty_queries = 0usize;
    for (sql, expected_rows) in &before_results {
        if !expected_rows.is_empty() {
            total_non_empty_queries += 1;
        }
        let after_rows = query_names(&db_flushed, sql);
        assert_eq!(
            &after_rows, expected_rows,
            "TRA-183 property mismatch (before vs after FLUSH) for {sql}"
        );
    }
    assert!(
        total_non_empty_queries >= 5,
        "property test should exercise matching needles (got {total_non_empty_queries})"
    );

    let _ = std::fs::remove_dir_all(&dir_prop);
    let _ = std::fs::remove_dir_all(&dir_flushed);

    // 2. Segment-pruning count control: ASCII-only segments MUST still be Bloom-pruned,
    //    even when the ASCII needle contains 'k', 'i', 's', 'f', 'l'.
    let dir_prune = temp_dir("prune_ctrl");
    let db_prune = TrajectDb::open(DbConfig::new(&dir_prune)).unwrap();

    for seg in 0..5u64 {
        let mut batch = Vec::new();
        for j in 0..10u64 {
            let id = seg * 100 + j + 1;
            let txt = if seg == 2 && j == 5 {
                "ascii_payload_with_target_needle_777_here".to_string()
            } else {
                format!("ordinary_alpha_segment_{seg}_row_{j}_omega")
            };
            batch.push(make_span(id, &format!("p_{id}"), &txt, Some("plain_meta")));
        }
        db_prune.ingest_spans(batch).unwrap();
        db_prune.query("SYSTEM FLUSH").unwrap();
    }

    let (hit_cnt, pruned_target) =
        query_count(&db_prune, "SELECT count() FROM spans WHERE output_text ILIKE '%target_needle_777%'");
    assert_eq!(hit_cnt, 1, "control ASCII target must match 1 row");
    assert!(
        pruned_target >= 4,
        "TRA-183: ASCII Bloom pruning regressed: expected >= 4 pruned segments out of 5, got {pruned_target}"
    );

    let (miss_cnt, pruned_kiss) =
        query_count(&db_prune, "SELECT count() FROM spans WHERE output_text ILIKE '%kiss%'");
    assert_eq!(miss_cnt, 0, "absent 'kiss' must match 0 rows");
    assert!(
        pruned_kiss >= 5,
        "TRA-183: ASCII Bloom pruning must remain active for 'kiss' (k/i/s): expected >= 5 pruned segments, got {pruned_kiss}"
    );

    let _ = std::fs::remove_dir_all(&dir_prune);
}

/// Trigram Bloom built the way segments written before the Unicode-folding fix stored it: every
/// 3-byte window of the raw UTF-8 bytes, folded with `to_ascii_lowercase` only.
fn legacy_ascii_folded_trigram_bloom(values: &[&str]) -> BloomFilter {
    let mut bf = BloomFilter::with_capacity(256, 12);
    for v in values {
        for w in v.as_bytes().windows(3) {
            bf.insert(&[
                w[0].to_ascii_lowercase(),
                w[1].to_ascii_lowercase(),
                w[2].to_ascii_lowercase(),
            ]);
        }
    }
    bf
}

/// One-row zonemap whose core, attribute and payload trigram Blooms are all `bloom`.
fn zonemap_with_trigram_blooms(bloom: &BloomFilter, unicode_folded_blooms: bool) -> SegmentZoneMap {
    let empty = || BloomFilter::with_capacity(1, 12);
    SegmentZoneMap {
        segment_id: 183,
        row_count: 1,
        min_lsn: 1,
        max_lsn: 1,
        min_start_ns: 1_700_000_000_000_000_000,
        max_start_ns: 1_700_000_000_000_000_000,
        min_duration_ns: 500_000,
        max_duration_ns: 500_000,
        min_cost_usd: 0.001,
        max_cost_usd: 0.001,
        min_input_tokens: 10,
        max_input_tokens: 10,
        min_output_tokens: 10,
        max_output_tokens: 10,
        models: Default::default(),
        providers: Default::default(),
        agents: Default::default(),
        tools: Default::default(),
        experiments: Default::default(),
        kinds: Default::default(),
        statuses: Default::default(),
        trace_bloom: empty(),
        span_bloom: empty(),
        tool_bloom: empty(),
        experiment_bloom: empty(),
        user_bloom: empty(),
        conversation_bloom: empty(),
        project_bloom: None,
        exact_projects: None,
        trigram_bloom: Some(bloom.clone()),
        attr_val_bloom: None,
        attr_trigram_bloom: Some(bloom.clone()),
        unindexed_attr_val_keys: Default::default(),
        payload_trigram_bloom: Some(bloom.clone()),
        unique_attr_keys: 0,
        shredded_attr_keys: 0,
        has_upper_case_expansion: false,
        unicode_folded_blooms,
        payload_bloom_effective_text: true,
        may_have_duplicate_span_ids: false,
        explicit_embedding_dim_counts: None,
    }
}

/// Upgrade case: a segment written before zonemap TLV tag 10 holds '\u{212A}ISS' under
/// ASCII-folded trigram Blooms. `segment_may_match` must keep it for 'kiss' (no trigram pruning
/// on legacy segments), and tag 10 must round-trip through encode/decode.
#[test]
fn test_tra183_legacy_zonemap_without_tag10_keeps_unicode_rows_and_tag10_round_trip() {
    let kelvin = "\u{212A}ISS";
    let legacy = legacy_ascii_folded_trigram_bloom(&[kelvin]);
    // Precondition: the legacy Bloom lacks "kis", so trigram pruning WOULD drop the row.
    assert!(
        !legacy.may_contain_trigrams("kiss"),
        "an ASCII-folded Bloom over the Kelvin sign must lack 'kis'"
    );
    assert!(legacy.may_contain_trigrams("iss"));

    // Hints exactly as the planner extracts them for `<target> ILIKE '%kiss%'`.
    let ilike_kiss = |target: Expr| {
        let mut h = PushdownHints::default();
        extract_pushdown_hints(
            &Expr::Binary {
                left: Box::new(target),
                op: BinOp::ILike,
                right: Box::new(Expr::Literal(Literal::Str("%kiss%".into()))),
            },
            &mut h,
        );
        h
    };
    let by_output = ilike_kiss(Expr::Column("output_text".into()));
    assert_eq!(by_output.any_text_trigram_needles, vec!["kiss".to_string()]);
    let by_name = ilike_kiss(Expr::Column("name".into()));
    assert_eq!(by_name.core_trigram_needles, vec!["kiss".to_string()]);
    let by_attr = ilike_kiss(Expr::JsonExtract {
        column: "attributes".into(),
        path: "note".into(),
        source_column: Default::default(),
    });
    assert_eq!(by_attr.attr_trigram_needles, vec!["kiss".to_string()]);
    let by_payload = PushdownHints {
        payload_trigram_needles: vec!["kiss".into()],
        ..Default::default()
    };
    let by_upper = PushdownHints {
        upper_payload_trigram_needles: vec!["KISS".into()],
        ..Default::default()
    };
    let all = [&by_output, &by_name, &by_attr, &by_payload, &by_upper];
    let absent = PushdownHints {
        payload_trigram_needles: vec!["zzzz_absent".into()],
        ..Default::default()
    };

    // Control: the same Blooms marked as Unicode-folded prune every needle, so it is the missing
    // marker alone that keeps the legacy segment.
    let flagged = zonemap_with_trigram_blooms(&legacy, true);
    for h in all {
        assert!(
            !segment_may_match(&flagged, h, true),
            "control: marked ASCII-folded Blooms must prune 'kiss' ({h:?})"
        );
    }

    // Legacy segment (marker false): trigram Blooms never prune, even an absent ASCII needle.
    let legacy_zm = zonemap_with_trigram_blooms(&legacy, false);
    for h in all {
        assert!(
            segment_may_match(&legacy_zm, h, true),
            "TRA-183: a legacy segment holding the Kelvin sign must be kept for 'kiss' ({h:?})"
        );
    }
    assert!(segment_may_match(&legacy_zm, &absent, true));
    assert!(!segment_may_match(&flagged, &absent, true));

    // Tag 10 round trip: it is the last TLV, written as [10, len = 1, flag].
    for flag in [true, false] {
        let enc = zonemap_with_trigram_blooms(&legacy, flag).encode();
        assert_eq!(&enc[enc.len() - 3..], &[10u8, 1, u8::from(flag)]);
        let dec = SegmentZoneMap::decode(&enc).unwrap();
        assert_eq!(dec.unicode_folded_blooms, flag, "tag 10 must round-trip");
        assert_eq!(segment_may_match(&dec, &by_output, true), !flag);
    }

    // A zonemap written before tag 10 existed: the same bytes without the trailing TLV.
    let enc = zonemap_with_trigram_blooms(&legacy, true).encode();
    let dec = SegmentZoneMap::decode(&enc[..enc.len() - 3]).unwrap();
    assert!(
        !dec.unicode_folded_blooms,
        "a zonemap without tag 10 must decode as legacy"
    );
    for h in all {
        assert!(
            segment_may_match(&dec, h, true),
            "TRA-183: a decoded pre-tag-10 zonemap must be kept for 'kiss' ({h:?})"
        );
    }

    // Blooms from the fixed writer (Unicode-folded, marker set) keep the row and still prune
    // an absent ASCII needle.
    let mut fixed = BloomFilter::with_capacity(256, 12);
    fixed.insert_trigrams(kelvin, 256);
    let fixed_zm = zonemap_with_trigram_blooms(&fixed, true);
    for h in all {
        assert!(segment_may_match(&fixed_zm, h, true), "fixed Blooms must keep 'kiss' ({h:?})");
    }
    assert!(!segment_may_match(&fixed_zm, &absent, true));
}
