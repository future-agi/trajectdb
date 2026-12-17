//! Regression tests for TRA-336:
//! `SEARCH_TEXT('needle')` must evaluate against the same searchable field set across
//! LIMIT lists, unbounded lists, `count()`, RLS-scoped roles, pre-FLUSH, post-FLUSH, and reopen.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanEvent, SpanKind};

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra336_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn span_ids_from_result(rows: &[Vec<JsonValue>]) -> HashSet<String> {
    rows.iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect()
}

fn make_base_span(idx: u32, name: &str, output: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A33_6001u32.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A33_6002u32.to_le_bytes());
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("acme_prod".into()));
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        output_text: output.to_string(),
        attributes: attrs,
        ..Span::default()
    }
}

#[test]
fn test_tra336_search_text_field_parity_across_paths_rls_and_flush() {
    let tmp = TempDir::new("parity");

    let mut sp_x = make_base_span(1, "billing", "payment failed");
    let mut ev_attrs = BTreeMap::new();
    ev_attrs.insert(
        "exception.stacktrace".into(),
        JsonValue::String("File billing.py, in charge_customer_v2".into()),
    );
    sp_x.events.push(SpanEvent {
        name: "exception".into(),
        timestamp_ns: sp_x.start_ns + 10,
        attributes: ev_attrs,
    });
    let id_x = sp_x.span_id.to_hex();

    let mut sp_y = make_base_span(2, "answer", "I cannot help with that");
    sp_y.finish_reason = "content_filter".into();
    let id_y = sp_y.span_id.to_hex();

    let mut sp_z = make_base_span(3, "chat", "hello");
    sp_z.input_messages = vec![
        ChatMessage {
            role: "system".into(),
            content: "Be brief".into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
            parts: None,
        },
        ChatMessage {
            role: "user".into(),
            content: "hi".into(),
            name: None,
            tool_call_id: None,
            tool_calls: Vec::new(),
            parts: None,
        },
    ];
    let id_z = sp_z.span_id.to_hex();

    let sp_ctrl = make_base_span(4, "control", "ordinary text");

    {
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.ingest_spans(vec![sp_x, sp_y, sp_z, sp_ctrl]).unwrap();
        db.query("CREATE ROLE acme_reader API_KEY 'tdb_acme_ro_secret'")
            .unwrap();
        db.query("GRANT SELECT ON spans TO acme_reader").unwrap();
        db.query(
            "CREATE POLICY acme_spans_rls ON spans FOR acme_reader USING (project_id = 'acme_prod')",
        )
        .unwrap();

        let check_all = |db: &TrajectDb, stage: &str, role: Option<&str>| {
            let cases: &[(&str, Option<&str>)] = &[
                ("charge_customer_v2", Some(id_x.as_str())),
                ("content_filter", Some(id_y.as_str())),
                ("system", Some(id_z.as_str())),
                ("payment", Some(id_x.as_str())),
                ("zzqqabsent", None),
            ];
            for &(needle, exp_id) in cases {
                let exp_set: HashSet<String> = exp_id.map(|s| s.to_string()).into_iter().collect();
                let exp_cnt = exp_set.len() as i64;
                // Distinct whitespace/comment per stage prevents query-cache interference
                let lim_sql = format!(
                    "SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') LIMIT 50 -- {stage}"
                );
                let nolim_sql = format!(
                    "SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') -- {stage}"
                );
                let cnt_sql = format!(
                    "SELECT count() FROM spans WHERE SEARCH_TEXT('{needle}') -- {stage}"
                );

                let r_lim = db.query_as_role(&lim_sql, role).unwrap();
                let r_nolim = db.query_as_role(&nolim_sql, role).unwrap();
                let r_cnt = db.query_as_role(&cnt_sql, role).unwrap();

                assert_eq!(
                    span_ids_from_result(&r_lim.rows),
                    exp_set,
                    "[{stage} role={role:?}] LIMIT 50 mismatch for '{needle}'"
                );
                assert_eq!(
                    span_ids_from_result(&r_nolim.rows),
                    exp_set,
                    "[{stage} role={role:?}] no-LIMIT mismatch for '{needle}'"
                );
                assert_eq!(
                    r_cnt.rows,
                    vec![vec![JsonValue::Int(exp_cnt)]],
                    "[{stage} role={role:?}] count() mismatch for '{needle}'"
                );
            }
        };

        check_all(&db, "pre_flush_admin", None);
        check_all(&db, "pre_flush_rls", Some("acme_reader"));

        db.flush().unwrap();
        check_all(&db, "post_flush_admin", None);
        check_all(&db, "post_flush_rls", Some("acme_reader"));
    }

    // Reopen and verify again
    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    for &(needle, exp_id) in &[
        ("charge_customer_v2", id_x.as_str()),
        ("content_filter", id_y.as_str()),
        ("system", id_z.as_str()),
    ] {
        let exp_set: HashSet<String> = [exp_id.to_string()].into_iter().collect();
        let r_lim = db2
            .query(&format!(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') LIMIT 50"
            ))
            .unwrap();
        let r_nolim = db2
            .query(&format!(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}')"
            ))
            .unwrap();
        let r_cnt = db2
            .query(&format!(
                "SELECT count() FROM spans WHERE SEARCH_TEXT('{needle}')"
            ))
            .unwrap();
        assert_eq!(span_ids_from_result(&r_lim.rows), exp_set, "reopen LIMIT '{needle}'");
        assert_eq!(span_ids_from_result(&r_nolim.rows), exp_set, "reopen no-LIMIT '{needle}'");
        assert_eq!(r_cnt.rows, vec![vec![JsonValue::Int(1)]], "reopen count '{needle}'");
    }
}

/// The server-stamped RLS tenant-scope attribute (`__trajectdb_rls_scope`, here `user_id=uwriter`)
/// is not a searchable field on the row or streaming paths, so the `.tidx` exact-word shortcut
/// (LIMIT lists and `count()` after FLUSH) must not match on its key or value words either.
#[test]
fn test_tra336_rls_scope_attribute_is_not_searchable_on_any_path() {
    let tmp = TempDir::new("rls_scope");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query("CREATE ROLE tw336").unwrap();
    db.query("GRANT SELECT, WRITE ON spans TO tw336").unwrap();
    db.query("CREATE POLICY tw336_pol ON spans FOR tw336 USING (user_id = 'uwriter')")
        .unwrap();
    // SEARCH_TEXT is a substring search, so no searchable field may contain a negative needle.
    // (An earlier version named this span "scoped", which matched 'scope' through `name`.)
    let (name, output) = ("tenant_row", "plain body");
    let sp = make_base_span(31, name, output);
    let sid = sp.span_id.to_hex();
    db.ingest_spans_as_role(vec![sp], Some("tw336")).unwrap();

    // Words that exist only in the scope attribute's key (`__trajectdb_rls_scope`) or in the
    // column name inside its value; plus a positive control that is the real user_id value.
    let cases: &[(&str, bool)] = &[
        ("trajectdb", false),
        ("scope", false),
        ("user_id", false),
        ("uwriter", true),
    ];
    for &(needle, hit) in cases {
        if !hit {
            for planted in [name, output, "acme_prod"] {
                assert!(
                    !planted.contains(needle),
                    "test setup: negative needle '{needle}' must not occur in a searchable field ('{planted}')"
                );
            }
        }
    }
    for phase in ["pre_flush", "post_flush"] {
        for role in [None, Some("tw336")] {
            for &(needle, hit) in cases {
                let exp: HashSet<String> = if hit {
                    [sid.clone()].into_iter().collect()
                } else {
                    HashSet::new()
                };
                let tag = format!("{phase} {}", role.unwrap_or("admin"));
                let r_lim = db
                    .query_as_role(
                        &format!(
                            "SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') LIMIT 50 -- {tag}"
                        ),
                        role,
                    )
                    .unwrap();
                let r_nolim = db
                    .query_as_role(
                        &format!("SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') -- {tag}"),
                        role,
                    )
                    .unwrap();
                let r_cnt = db
                    .query_as_role(
                        &format!("SELECT count() FROM spans WHERE SEARCH_TEXT('{needle}') -- {tag}"),
                        role,
                    )
                    .unwrap();
                assert_eq!(
                    span_ids_from_result(&r_lim.rows),
                    exp,
                    "[{tag}] LIMIT 50 mismatch for '{needle}'"
                );
                assert_eq!(
                    span_ids_from_result(&r_nolim.rows),
                    exp,
                    "[{tag}] no-LIMIT mismatch for '{needle}'"
                );
                assert_eq!(
                    r_cnt.rows,
                    vec![vec![JsonValue::Int(exp.len() as i64)]],
                    "[{tag}] count() mismatch for '{needle}'"
                );
            }
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
}

#[test]
fn test_tra336_table_driven_all_searchable_fields_limit_and_unbounded() {
    let tmp = TempDir::new("table_driven");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    let mut cases: Vec<(&str, Span)> = Vec::new();

    let mut s1 = make_base_span(11, "f1", "body");
    s1.tags.push("tok_tag_uniq".into());
    cases.push(("tok_tag_uniq", s1));

    let mut s2 = make_base_span(12, "f2", "body");
    let mut ea = BTreeMap::new();
    ea.insert("ev_k".into(), JsonValue::String("tok_evattr_uniq".into()));
    s2.events.push(SpanEvent {
        name: "tok_evname_uniq".into(),
        timestamp_ns: s2.start_ns + 1,
        attributes: ea,
    });
    cases.push(("tok_evattr_uniq", s2));

    let mut s3 = make_base_span(13, "f3", "body");
    s3.input_messages.push(ChatMessage {
        role: "tok_role_uniq".into(),
        content: "hello".into(),
        name: None,
        tool_call_id: None,
        tool_calls: Vec::new(),
        parts: None,
    });
    cases.push(("tok_role_uniq", s3));

    let mut s4 = make_base_span(14, "f4", "body");
    s4.finish_reason = "tok_finish_uniq".into();
    cases.push(("tok_finish_uniq", s4));

    let mut s5 = make_base_span(15, "f5", "body");
    s5.operation_name = "tok_opname_uniq".into();
    cases.push(("tok_opname_uniq", s5));

    let mut s6 = make_base_span(16, "f6", "body");
    s6.mcp_method = "tok_mcpmethod_uniq".into();
    cases.push(("tok_mcpmethod_uniq", s6));

    let mut s7 = make_base_span(17, "f7", "body");
    s7.dataset_item_id = "tok_dsitem_uniq".into();
    cases.push(("tok_dsitem_uniq", s7));

    let mut s8 = make_base_span(18, "f8", "body");
    s8.agent_version = "tok_agentver_uniq".into();
    cases.push(("tok_agentver_uniq", s8));

    let mut s9 = make_base_span(19, "f9", "body");
    s9.rollout_group_id = "tok_rollout_uniq".into();
    cases.push(("tok_rollout_uniq", s9));

    let mut s10 = make_base_span(20, "f10", "body");
    s10.embodiment_id = "tok_embod_uniq".into();
    cases.push(("tok_embod_uniq", s10));

    let mut s11 = make_base_span(21, "f11", "body");
    s11.mcp_resource_uri = "mcp://tok_mcpuri_uniq".into();
    cases.push(("tok_mcpuri_uniq", s11));

    let mut s12 = make_base_span(22, "f12", "body");
    s12.input_messages.push(ChatMessage {
        role: "assistant".into(),
        content: "calling tool".into(),
        name: Some("tok_msgname_uniq".into()),
        tool_call_id: Some("tok_tcid_uniq".into()),
        tool_calls: vec![trajectdb::model::span::ToolCall {
            id: "tok_callid_uniq".into(),
            name: "tok_toolcall_fn_uniq".into(),
            arguments: r#"{"arg":"tok_toolcall_arg_uniq"}"#.into(),
        }],
        parts: None,
    });
    cases.push(("tok_toolcall_fn_uniq", s12));

    let parent = SpanId([0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89]);
    assert_eq!(parent.to_hex(), "abcdef0123456789");
    let mut s13 = make_base_span(23, "f13", "body");
    s13.parent_span_id = Some(parent);
    cases.push(("abcdef0123456789", s13));

    let mut expected: Vec<(&str, String)> = cases
        .iter()
        .map(|(tok, sp)| (*tok, sp.span_id.to_hex()))
        .collect();
    // Every other message field planted on the tool-call span is searchable on its own.
    let tool_call_sid = expected
        .iter()
        .find(|(tok, _)| *tok == "tok_toolcall_fn_uniq")
        .map(|(_, sid)| sid.clone())
        .unwrap();
    for tok in [
        "tok_msgname_uniq",
        "tok_tcid_uniq",
        "tok_callid_uniq",
        "tok_toolcall_arg_uniq",
    ] {
        expected.push((tok, tool_call_sid.clone()));
    }
    db.ingest_spans(cases.into_iter().map(|(_, sp)| sp).collect())
        .unwrap();

    for phase in ["pre_flush", "post_flush"] {
        for (tok, exp_sid) in &expected {
            let exp_set: HashSet<String> = [exp_sid.clone()].into_iter().collect();
            let r_lim = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE SEARCH_TEXT('{tok}') LIMIT 10 -- {phase}"
                ))
                .unwrap();
            let r_nolim = db
                .query(&format!(
                    "SELECT span_id FROM spans WHERE SEARCH_TEXT('{tok}') -- {phase}"
                ))
                .unwrap();
            assert_eq!(
                span_ids_from_result(&r_lim.rows),
                exp_set,
                "[{phase}] LIMIT mismatch for field token '{tok}'"
            );
            assert_eq!(
                span_ids_from_result(&r_nolim.rows),
                exp_set,
                "[{phase}] unbounded mismatch for field token '{tok}'"
            );
        }
        // Structural event wrapper keys ('timestamp_ns') must not match on any path.
        let r_ts_lim = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('timestamp_ns') LIMIT 50 -- {phase}"
            ))
            .unwrap();
        let r_ts_nolim = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE SEARCH_TEXT('timestamp_ns') -- {phase}"
            ))
            .unwrap();
        let r_ts_cnt = db
            .query(&format!(
                "SELECT count() FROM spans WHERE SEARCH_TEXT('timestamp_ns') -- {phase}"
            ))
            .unwrap();
        assert!(r_ts_lim.rows.is_empty(), "[{phase}] timestamp_ns LIMIT must be empty");
        assert!(r_ts_nolim.rows.is_empty(), "[{phase}] timestamp_ns no-LIMIT must be empty");
        assert_eq!(r_ts_cnt.rows, vec![vec![JsonValue::Int(0)]], "[{phase}] timestamp_ns count must be 0");
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
}
