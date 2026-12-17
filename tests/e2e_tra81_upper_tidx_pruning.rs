//! Regression & property tests for TRA-81:
//! `UPPER(col) LIKE/ILIKE/CONTAINS/POSITION*` must never miss flushed rows
//! containing Unicode SpecialCasing characters (`ß`, `ﬁ`, `ﬂ`, `ﬀ`, `ﬃ`, `ı`, `ſ`, `ǰ`, `ŉ`, etc.)
//! due to unsound `.tidx` FST or segment trigram bloom pruning.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind};
use trajectdb::storage::columnar_seg::ColumnarStore;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra81_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn query_count(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("expected integer count for `{sql}`, got {:?}", res.rows))
}

fn query_ids(db: &TrajectDb, sql: &str) -> BTreeSet<String> {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| r[0].as_str().expect("span_id string").to_string())
        .collect()
}

fn make_span(idx: u32, name: &str, output: &str, note: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A81_0001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A81_0002u32.to_le_bytes());
    let mut attributes = BTreeMap::new();
    attributes.insert("note".to_string(), JsonValue::String(note.to_string()));
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        attributes,
        ..Span::default()
    }
}

#[test]
fn test_tra81_upper_special_casing_repro_after_flush() {
    let dir = temp_dir("repro");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let span_a = make_span(
        1,
        "Großhandel Straße",
        "Großhandel Straße 5 proﬁle miſſion",
        "İstanbul ıssız",
    );
    let span_b = make_span(2, "plain name", "plain ascii text", "plain note");

    db.ingest_spans(vec![span_a, span_b]).unwrap();

    let queries = [
        ("STRASSE LIKE", "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%STRASSE%'"),
        ("PROFILE ILIKE", "SELECT count() FROM spans WHERE UPPER(output_text) ILIKE '%PROFILE%'"),
        ("MISSION CONTAINS", "SELECT count() FROM spans WHERE CONTAINS(UPPER(output_text), 'MISSION')"),
        ("CONTROL PLAIN ASCII", "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%PLAIN ASCII%'"),
        ("NAME CORE BLOOM", "SELECT count() FROM spans WHERE UPPER(name) LIKE '%STRASSE%'"),
        ("ATTR BLOOM", "SELECT count() FROM spans WHERE UPPER(attributes.note) LIKE '%ISSIZ%'"),
        ("UPPERUTF8 POSITION", "SELECT count() FROM spans WHERE POSITION(UPPERUTF8(output_text), 'STRASSE') > 0"),
        ("LOWER(UPPER())", "SELECT count() FROM spans WHERE LOWER(UPPER(output_text)) LIKE '%strasse%'"),
        ("STARTS_WITH", "SELECT count() FROM spans WHERE STARTS_WITH(UPPERUTF8(output_text), 'GROSS')"),
        ("ENDS_WITH", "SELECT count() FROM spans WHERE ENDS_WITH(UPPER(output_text), 'MISSION')"),
        ("REGEXP_LIKE", "SELECT count() FROM spans WHERE REGEXP_LIKE(UPPER(output_text), 'STRASSE')"),
        ("MATCH", "SELECT count() FROM spans WHERE MATCH(UPPERUTF8(output_text), 'PROFILE')"),
        ("REGEX", "SELECT count() FROM spans WHERE UPPER(output_text) ~ 'STRASSE'"),
        ("IREGEX", "SELECT count() FROM spans WHERE UPPERUTF8(output_text) ~* 'profile'"),
        ("FLIPPED", "SELECT count() FROM spans WHERE 0 < positionCaseInsensitive(IFNULL(UPPER(output_text), ''), 'strasse')"),
        ("POSITIONUTF8", "SELECT count() FROM spans WHERE POSITIONUTF8(UPPER(output_text), 'MISSION') >= 1"),
        ("POSCI UTF8", "SELECT count() FROM spans WHERE positionCaseInsensitiveUTF8(UPPERUTF8(output_text), 'strasse') != 0"),
        ("OR", "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%STRASSE%' OR name LIKE '%STRASSE%'"),
        ("OUTPUT ALIAS", "SELECT count() FROM spans WHERE UPPER(output) LIKE '%STRASSE%'"),
    ];

    for (label, sql) in &queries {
        assert_eq!(
            query_count(&db, sql),
            1,
            "pre-FLUSH `{label}` should match 1 row"
        );
    }

    // Flush to disk so a .tseg + .tidx segment is created, then reopen cleanly so no
    // in-memory query cache from pre-FLUSH can mask post-FLUSH .tidx pruning!
    db.flush().unwrap();
    drop(db);
    let seg_store = ColumnarStore::open(dir.join("segments")).unwrap();
    assert!(
        !seg_store.segments.is_empty(),
        "expected at least one flushed segment"
    );
    assert!(
        seg_store.segments[0].has_fst_index(),
        "flushed segment MUST have a .tidx FST index (proves pruning path is active)"
    );
    drop(seg_store);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for (label, sql) in &queries {
        assert_eq!(
            query_count(&db, sql),
            1,
            "post-FLUSH `{label}` must still match 1 row (TRA-81 .tidx/bloom pruning bug)"
        );
    }

    // Flush 3 purely ASCII segments without 'STRASSE' or 'PLAIN' and verify that UPPER()
    // STILL prunes non-expanded ASCII segments via per-segment `has_upper_case_expansion` flag!
    for seg_i in 0..3u64 {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("ascii_only_{seg_i}"),
            output_text: format!("boring ascii telemetry payload {seg_i}"),
            start_ns: 2_000_000_000 + seg_i * 1000,
            end_ns: 2_000_000_500 + seg_i * 1000,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();
    }
    let pruned_res = db
        .query("SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%STRASSE%'")
        .unwrap();
    assert_eq!(pruned_res.rows[0][0].as_i64(), Some(1));
    assert!(
        pruned_res.segments_pruned >= 3,
        "UPPER() must still prune ASCII-only segments (pruned={}, scanned={})",
        pruned_res.segments_pruned,
        pruned_res.segments_scanned
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra81_property_special_casing_before_and_after_flush() {
    let dir = temp_dir("prop");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Deterministic xorshift64 PRNG so CI is 100% reproducible.
    let mut seed: u64 = 0x5EED_7AA8_1000_0001;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    // Mix ASCII fragments with Unicode SpecialCasing chars + controls (İ, Kelvin sign K).
    let special_chars: &[char] = &[
        'ß', '\u{FB01}', '\u{FB02}', '\u{FB00}', '\u{FB03}', 'ı', 'ſ', 'ǰ', 'ŉ', 'İ', '\u{212A}',
    ];
    let ascii_chunks: &[&str] = &["str", "pro", "mi", "ab", "cd", "ef", "gh", "xy", "12", " "];

    let mut texts: Vec<String> = Vec::with_capacity(40);
    let mut spans: Vec<Span> = Vec::with_capacity(40);
    for i in 0..40u32 {
        let mut s = String::new();
        for _ in 0..6 {
            let chunk = ascii_chunks[(next_u64() as usize) % ascii_chunks.len()];
            s.push_str(chunk);
            if next_u64() % 2 == 0 {
                let sc = special_chars[(next_u64() as usize) % special_chars.len()];
                s.push(sc);
            }
        }
        spans.push(make_span(i + 1, &s, &s, &s));
        texts.push(s);
    }
    db.ingest_spans(spans).unwrap();

    let mut sqls: Vec<String> = Vec::new();
    for (idx, raw) in texts.iter().enumerate().take(15) {
        let up = raw.to_uppercase();
        let low = raw.to_lowercase();

        let up_ascii: Vec<char> = up.chars().collect();
        if let Some(needle) = find_ascii_subslice(&up_ascii, 3, 5) {
            let esc = needle.replace('\'', "''");
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE UPPER(output_text) LIKE '%{esc}%'"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE UPPERUTF8(output_text) ILIKE '%{esc}%'"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE CONTAINS(UPPER(COALESCE(output_text, '')), '{esc}')"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE POSITION(UPPER(TOSTRING(output_text)), '{esc}') > 0"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE POSITIONCASEINSENSITIVE(UPPER(output_text), '{esc}') > 0"
            ));
            if idx % 3 == 0 {
                sqls.push(format!(
                    "SELECT span_id FROM spans WHERE UPPER(name) LIKE '%{esc}%'"
                ));
            }
        }
        let low_ascii: Vec<char> = low.chars().collect();
        if let Some(needle) = find_ascii_subslice(&low_ascii, 3, 5) {
            let esc = needle.replace('\'', "''");
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE LOWER(output_text) LIKE '%{esc}%'"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE CONTAINS(LOWER(COALESCE(TOSTRING(output_text), '')), '{esc}')"
            ));
        }
    }
    // Needles that cross a case expansion (`ß` -> `SS`, `ﬁ` -> `FI`, `ı` -> `I`, `ſ` -> `S`): an
    // ASCII run of the uppercased text that the raw text, with only its ASCII letters
    // uppercased, does not contain.
    let mut crossing: Vec<usize> = Vec::new();
    for raw in texts.iter().take(15) {
        let ascii_upper = raw.to_ascii_uppercase();
        let Some(needle) = ascii_alnum_windows(&raw.to_uppercase(), 4)
            .into_iter()
            .find(|w| !ascii_upper.contains(w.as_str()))
        else {
            continue;
        };
        crossing.push(sqls.len());
        sqls.push(format!(
            "SELECT span_id FROM spans WHERE UPPER(output_text) LIKE '%{needle}%'"
        ));
        crossing.push(sqls.len());
        sqls.push(format!(
            "SELECT span_id FROM spans WHERE CONTAINS(UPPER(output_text), '{needle}')"
        ));
    }
    assert!(
        !crossing.is_empty(),
        "at least one generated UPPER() needle must cross a case expansion"
    );
    assert!(
        sqls.len() >= 40,
        "expected >= 40 generated property queries, got {}",
        sqls.len()
    );

    let pre_flush: Vec<BTreeSet<String>> = sqls.iter().map(|q| query_ids(&db, q)).collect();
    for &i in &crossing {
        assert!(
            !pre_flush[i].is_empty(),
            "pre-FLUSH `{}` must match the row its needle came from",
            sqls[i]
        );
    }

    db.flush().unwrap();
    drop(db);
    let seg_store = ColumnarStore::open(dir.join("segments")).unwrap();
    assert!(seg_store.segments[0].has_fst_index());
    drop(seg_store);

    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for (sql, expected) in sqls.iter().zip(pre_flush.iter()) {
        let actual = query_ids(&db, sql);
        assert_eq!(
            &actual, expected,
            "row set mismatch before vs after FLUSH for `{sql}`"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

fn find_ascii_subslice(chars: &[char], min_len: usize, max_len: usize) -> Option<String> {
    let mut run = String::new();
    for &c in chars {
        if c.is_ascii_alphanumeric() {
            run.push(c);
            if run.len() >= max_len {
                return Some(run);
            }
        } else {
            if run.len() >= min_len {
                return Some(run);
            }
            run.clear();
        }
    }
    if run.len() >= min_len {
        Some(run)
    } else {
        None
    }
}

// ── TRA-81 redesign (12 Dec REDTEAM BENCH ruling): keep `.tidx` pruning for `UPPER()` targets
// with a per-segment upper-fold flag, and scan in full only the segments that hold
// case-expanding characters. ─────────────────────────────────────────────────────────────────

fn query_count_pruned(db: &TrajectDb, sql: &str) -> (i64, usize) {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    let cnt = res.rows[0][0]
        .as_i64()
        .unwrap_or_else(|| panic!("expected integer count for `{sql}`, got {:?}", res.rows));
    (cnt, res.segments_pruned)
}

/// Span with a unique trace id per `id` and an ASCII-only attribute.
fn make_flag_span(id: u64, name: &str, output: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A81_0003u32.to_le_bytes());
    tb[8..16].copy_from_slice(&id.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&(id as u32).to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A81_0004u32.to_le_bytes());
    let mut attributes = BTreeMap::new();
    attributes.insert("note".to_string(), JsonValue::String("plain note".to_string()));
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + id * 1_000,
        end_ns: 1_750_000_000_000_000_500 + id * 1_000,
        output_text: output.to_string(),
        attributes,
        ..Span::default()
    }
}

/// For every flushed segment, `true` when its zonemap does not set `has_upper_case_expansion`,
/// the per-segment flag that `UPPER()` pruning checks. The DB must be closed first.
fn segment_upper_fold_flags(dir: &std::path::Path) -> Vec<bool> {
    let store = ColumnarStore::open(dir.join("segments")).unwrap();
    let flags: Vec<bool> = store
        .segments
        .iter()
        .map(|seg| !seg.zonemap.has_upper_case_expansion)
        .collect();
    drop(store);
    flags
}

/// Every run of `len` consecutive ASCII alphanumeric characters in `text`.
fn ascii_alnum_windows(text: &str, len: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out: Vec<String> = Vec::new();
    for w in chars.windows(len) {
        if w.iter().all(|c| c.is_ascii_alphanumeric()) {
            out.push(w.iter().collect());
        }
    }
    out
}

#[test]
fn test_tra81_upper_pruning_kept_on_upper_fold_safe_segments() {
    // Five ASCII-only segments; exactly one row (segment 2) holds the needle.
    let dir = temp_dir("prune_safe");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for seg in 0..5u64 {
        let mut batch = Vec::new();
        for j in 0..10u64 {
            let id = seg * 100 + j + 1;
            let txt = if seg == 2 && j == 5 {
                "ascii payload with targetneedle777 here".to_string()
            } else {
                format!("ordinary alpha segment {seg} row {j} omega")
            };
            batch.push(make_flag_span(id, &format!("p{id}"), &txt));
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    let hits = [
        "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%TARGETNEEDLE777%'",
        "SELECT count() FROM spans WHERE UPPERUTF8(output_text) ILIKE '%targetneedle777%'",
        "SELECT count() FROM spans WHERE CONTAINS(UPPER(output_text), 'TARGETNEEDLE777')",
        "SELECT count() FROM spans WHERE positionCaseInsensitive(UPPER(COALESCE(output_text, '')), 'targetneedle777') > 0",
        "SELECT count() FROM spans WHERE LOWER(UPPER(output_text)) LIKE '%targetneedle777%'",
        "SELECT count() FROM spans WHERE UPPER(output) LIKE '%TARGETNEEDLE777%'",
    ];
    for sql in hits {
        let (cnt, pruned) = query_count_pruned(&db, sql);
        assert_eq!(cnt, 1, "`{sql}` must match the one target row");
        assert!(
            pruned >= 4,
            "TRA-81: `{sql}` must keep .tidx pruning on upper-fold-safe segments: expected >= 4 of 5 pruned, got {pruned}"
        );
    }
    let (miss, pruned_miss) = query_count_pruned(
        &db,
        "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%ZQXABSENTNEEDLE%'",
    );
    assert_eq!(miss, 0, "absent needle must match 0 rows");
    assert!(
        pruned_miss >= 5,
        "TRA-81: absent UPPER() needle must prune all 5 upper-fold-safe segments, got {pruned_miss}"
    );
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), 5, "expected 5 flushed segments, got {flags:?}");
    assert!(
        flags.iter().all(|&safe| safe),
        "ASCII-only segments must attest upper-fold safety: {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra81_upper_pruning_scans_only_case_expanding_segments() {
    // Six segments: one ASCII segment with "strasse", one segment with ß/ﬁ, four ASCII misses.
    // The ß/ﬁ text sits only in `output_text`, which ingest moves to Merkle storage before the
    // segment is built; the flag must still see it, because the `.tidx` indexes that text.
    let dir = temp_dir("prune_flagged");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut id = 0u64;
    for seg in 0..6u64 {
        let mut batch = Vec::new();
        for j in 0..8u64 {
            id += 1;
            let txt = match (seg, j) {
                (1, 3) => "plain strasse ascii text".to_string(),
                (4, 6) => "Großhandel Straße 5 proﬁle".to_string(),
                _ => format!("ordinary alpha segment {seg} row {j} omega"),
            };
            batch.push(make_flag_span(id, &format!("q{id}"), &txt));
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // ß -> SS: the flagged segment is scanned in full, the four ASCII misses are pruned.
    let (cnt, pruned) = query_count_pruned(
        &db,
        "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%STRASSE%'",
    );
    assert_eq!(cnt, 2, "both the ASCII 'strasse' row and the 'Straße' row must match");
    assert!(
        pruned >= 4,
        "TRA-81: the 4 ASCII segments without the needle must still be pruned, got {pruned}"
    );
    // ﬁ -> FI: only the flagged segment can match.
    let (cnt_fi, pruned_fi) = query_count_pruned(
        &db,
        "SELECT count() FROM spans WHERE UPPER(output_text) ILIKE '%PROFILE%'",
    );
    assert_eq!(cnt_fi, 1, "'proﬁle' must match UPPER(..) ILIKE '%PROFILE%'");
    assert!(
        pruned_fi >= 5,
        "TRA-81: all 5 upper-fold-safe segments must be pruned for PROFILE, got {pruned_fi}"
    );
    let (cnt_c, _) = query_count_pruned(
        &db,
        "SELECT count() FROM spans WHERE CONTAINS(UPPERUTF8(output_text), 'GROSSHANDEL')",
    );
    assert_eq!(cnt_c, 1, "'Großhandel' must match CONTAINS(UPPERUTF8(..), 'GROSSHANDEL')");
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), 6, "expected 6 flushed segments, got {flags:?}");
    assert_eq!(
        flags.iter().filter(|&&safe| !safe).count(),
        1,
        "exactly the ß/ﬁ segment must be flagged as not upper-fold-safe: {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra81_upper_fold_flag_covers_input_messages_and_large_attributes() {
    // Three segments with a plain name and output: an ASCII control, one with "Straße" only in
    // an input message, and one with "Straße" only in an attribute over the 2 KiB size at which
    // ingest moves attribute text to FastCDC storage. Ingest offloads both before the segment
    // is built, so the flag must come from the `.tidx` that indexes that text.
    let dir = temp_dir("offloaded_expansion");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let control = make_flag_span(1, "plain name", "plain output");
    let mut in_message = make_flag_span(2, "plain name", "plain output");
    in_message.input_messages = vec![ChatMessage::new("user", "deliver to Großhandel Straße 5")];
    let mut large_attr = make_flag_span(3, "plain name", "plain output");
    let filler = "ordinary ascii filler text ".repeat(100);
    let large_note = format!("{filler}Großhandel Straße 5");
    assert!(large_note.len() > 2048, "the attribute must exceed the FastCDC threshold");
    large_attr
        .attributes
        .insert("note".to_string(), JsonValue::String(large_note));
    for sp in [control, in_message, large_attr] {
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }

    for sql in [
        "SELECT count() FROM spans WHERE UPPER(input) LIKE '%STRASSE%'",
        "SELECT count() FROM spans WHERE UPPER(attributes.note) LIKE '%STRASSE%'",
    ] {
        assert_eq!(
            query_count(&db, sql),
            1,
            "TRA-81: post-FLUSH `{sql}` must match the one row holding 'Straße'"
        );
    }
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), 3, "expected 3 flushed segments, got {flags:?}");
    assert_eq!(
        flags.iter().filter(|&&safe| !safe).count(),
        2,
        "the input-message and large-attribute segments must be flagged, the control not: {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra81_upper_over_lower_never_pruned_capital_sharp_s() {
    // ẞ (U+1E9E) is not a hazard for UPPER(x) (it stays ẞ), so its segment attests upper-fold
    // safety. UPPER(LOWER(x)) still maps it to "SS" (ẞ -> ß -> SS); that nesting must never be
    // unwrapped, or this safe segment would be pruned for 'GROSSHANDEL'.
    let rows = [
        make_flag_span(1, "c1", "GRO\u{1E9E}HANDEL lager"),
        make_flag_span(2, "c2", "plain ascii control"),
    ];
    let checks = [
        "SELECT count() FROM spans WHERE UPPER(LOWER(output_text)) LIKE '%GROSSHANDEL%'",
        "SELECT count() FROM spans WHERE UPPERUTF8(LOWERUTF8(output_text)) ILIKE '%grosshandel%'",
        "SELECT count() FROM spans WHERE CONTAINS(UPPER(LOWER(COALESCE(output_text, ''))), 'GROSSHANDEL')",
        "SELECT count() FROM spans WHERE UPPER(output_text) LIKE '%HANDEL LAGER%'",
    ];

    let dir_mem = temp_dir("sharp_s_mem");
    let db_mem = TrajectDb::open(DbConfig::new(&dir_mem)).unwrap();
    db_mem.ingest_spans(rows.to_vec()).unwrap();
    for sql in checks {
        assert_eq!(query_count(&db_mem, sql), 1, "pre-FLUSH `{sql}` must match 1 row");
    }
    drop(db_mem);

    let dir = temp_dir("sharp_s_flushed");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for sp in &rows {
        db.ingest_spans(vec![sp.clone()]).unwrap();
        db.flush().unwrap();
    }
    for sql in checks {
        assert_eq!(
            query_count(&db, sql),
            1,
            "TRA-81: post-FLUSH `{sql}` must still match 1 row"
        );
    }
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), 2, "expected 2 flushed segments, got {flags:?}");
    assert!(
        flags.iter().all(|&safe| safe),
        "the ẞ segment must attest upper-fold safety (so the nesting rule is what keeps it): {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir_mem);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra81_property_upper_fold_safe_chars_before_and_after_flush() {
    // Non-ASCII characters that are NOT hazards, so every flushed segment attests upper-fold
    // safety and UPPER() needles really are pruned: Kelvin sign, İ, ẞ, µ, ς, é, angstrom sign, ñ.
    let safe_chars: &[char] = &[
        '\u{212A}', '\u{0130}', '\u{1E9E}', '\u{00B5}', '\u{03C2}', '\u{00E9}', '\u{212B}',
        '\u{00F1}',
    ];
    let ascii_chunks: &[&str] = &["str", "ass", "pro", "fil", "ki", "ss", "ab", "xy", "12", " "];
    let mut seed: u64 = 0x7A81_5AFE_0000_0001;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut texts: Vec<String> = Vec::with_capacity(32);
    let mut spans: Vec<Span> = Vec::with_capacity(32);
    for i in 0..32u64 {
        let mut s = String::new();
        for _ in 0..8 {
            s.push_str(ascii_chunks[(next_u64() as usize) % ascii_chunks.len()]);
            if next_u64().is_multiple_of(2) {
                s.push(safe_chars[(next_u64() as usize) % safe_chars.len()]);
            }
        }
        spans.push(make_flag_span(i + 1, &s, &s));
        texts.push(s);
    }

    // Needles are taken from anywhere in the transformed text (not just its first ASCII run).
    let mut sqls: Vec<String> = Vec::new();
    for raw in &texts {
        let up = raw.to_uppercase();
        for n in ascii_alnum_windows(&up, 4).into_iter().step_by(3).take(3) {
            let nl = n.to_ascii_lowercase();
            sqls.push(format!("SELECT span_id FROM spans WHERE UPPER(output_text) LIKE '%{n}%'"));
            sqls.push(format!("SELECT span_id FROM spans WHERE UPPERUTF8(output_text) ILIKE '%{nl}%'"));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE CONTAINS(UPPER(COALESCE(output_text, '')), '{n}')"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE positionCaseInsensitive(UPPER(name), '{nl}') > 0"
            ));
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE LOWER(UPPER(output_text)) LIKE '%{nl}%'"
            ));
        }
        // ẞ -> ß -> SS only under UPPER(LOWER(..)): needles that cross that expansion.
        let up_low = raw.to_lowercase().to_uppercase();
        for n in ascii_alnum_windows(&up_low, 4)
            .into_iter()
            .filter(|w| w.contains("SS"))
            .take(2)
        {
            sqls.push(format!(
                "SELECT span_id FROM spans WHERE UPPER(LOWER(output_text)) LIKE '%{n}%'"
            ));
        }
    }
    assert!(
        sqls.len() >= 100,
        "expected >= 100 generated property queries, got {}",
        sqls.len()
    );

    let dir_mem = temp_dir("safe_prop_mem");
    let db_mem = TrajectDb::open(DbConfig::new(&dir_mem)).unwrap();
    db_mem.ingest_spans(spans.clone()).unwrap();
    let before: Vec<BTreeSet<String>> = sqls.iter().map(|q| query_ids(&db_mem, q)).collect();
    drop(db_mem);
    for (sql, rows) in sqls.iter().zip(&before) {
        assert!(!rows.is_empty(), "pre-FLUSH `{sql}` must match its source row");
    }

    // Four flushed segments of 8 rows each, so both segment and row pruning are exercised.
    let dir = temp_dir("safe_prop_flushed");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for chunk in spans.chunks(8) {
        db.ingest_spans(chunk.to_vec()).unwrap();
        db.flush().unwrap();
    }
    for (sql, expected) in sqls.iter().zip(&before) {
        let actual = query_ids(&db, sql);
        assert_eq!(
            &actual, expected,
            "TRA-81: row set mismatch before vs after FLUSH for `{sql}`"
        );
    }
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), 4, "expected 4 flushed segments, got {flags:?}");
    assert!(
        flags.iter().all(|&safe| safe),
        "segments holding only non-hazard characters must attest upper-fold safety: {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir_mem);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tra81_rare_upper_prunes_without_confusing_candidates_with_matches() {
    // One segment per row. Rows 3, 5 and 6 hold case-expanding text (`ı`, `ﬅ`, `ß`, `ſ`), so
    // their segments set `has_upper_case_expansion`: `UPPER()` needles there narrow to a required
    // ASCII fragment (`KRYPTONITE` -> `RYP`) or scan when none survives (`STRASSE`, `MISSION`).
    let dir = temp_dir("selective");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();
    let texts = [
        "ordinary request",
        "abc xyz",
        "kryptonite",
        "kryptonıte",
        "cryptic",
        "ﬅraße miſſion",
        "ſtraße β",
        "🦀",
    ];
    for (i, text) in texts.iter().enumerate() {
        let mut span = make_span(i as u32 + 1, &format!("row_{i}"), text, "ordinary");
        span.user_id = if i == 2 {
            "quartz-vip-01"
        } else {
            "regular-user"
        }
        .into();
        db.ingest_span(span).unwrap();
        db.flush().unwrap();
    }
    for (predicate, expected, min_pruned) in [
        ("UPPER(output_text) LIKE '%KRYPTONITE%'", 2, 5),
        ("UPPER(output) LIKE '%KRYPTONITE%'", 2, 5),
        ("UPPERUTF8(output_text) ILIKE '%kryptonite%'", 2, 5),
        ("CONTAINS(UPPER(output_text),'KRYPTONITE')", 2, 5),
        ("position(UPPER(output_text),'KRYPTONITE')>0", 2, 5),
        (
            "positionCaseInsensitive(UPPER(output_text),'kryptonite')>0",
            2,
            5,
        ),
        ("UPPER(user_id) LIKE '%QUARTZ-VIP%'", 1, 7),
        ("UPPER(output_text) LIKE '%STRASSE%'", 2, 0),
        ("UPPER(output_text) LIKE '%MISSION%'", 1, 0),
        (
            "UPPER(output_text) LIKE '%KRYPTONITE%' OR UPPER(output_text) LIKE '%STRASSE%'",
            4,
            0,
        ),
        (
            "UPPER(output_text) LIKE '%KRYPTONITE%' OR name='row_0'",
            3,
            0,
        ),
        ("UPPER(output_text) NOT LIKE '%KRYPTONITE%'", 6, 0),
    ] {
        let sql = format!("SELECT count() FROM spans WHERE {predicate}");
        let (count, pruned) = query_count_pruned(&db, &sql);
        assert_eq!(count, expected, "{sql}");
        assert!(
            pruned >= min_pruned,
            "{sql}: pruned {pruned} segments, expected at least {min_pruned}"
        );
    }
    drop(db);

    let flags = segment_upper_fold_flags(&dir);
    assert_eq!(flags.len(), texts.len(), "expected one segment per row, got {flags:?}");
    assert_eq!(
        flags.iter().filter(|&&safe| !safe).count(),
        3,
        "only the rows with `ı`, `ﬅ`/`ß`/`ſ` and `ſ`/`ß` may be flagged: {flags:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}
