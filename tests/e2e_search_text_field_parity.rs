//! Regression tests:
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
fn test_search_text_field_parity_across_paths_rls_and_flush() {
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
            let nolim_sql =
                format!("SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') -- {stage}");
            let cnt_sql =
                format!("SELECT count() FROM spans WHERE SEARCH_TEXT('{needle}') -- {stage}");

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

        check_all(&db, "pre_flush_admin", None);
        check_all(&db, "pre_flush_rls", Some("acme_reader"));

        db.flush().unwrap();
        check_all(&db, "post_flush_admin", None);
        check_all(&db, "post_flush_rls", Some("acme_reader"));
    }

    // Reopen and verify again, including the 'payment' and 'zzqqabsent' controls. The role and
    // its policy are not created again: they must survive reopen.
    let db2 = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    check_all(&db2, "reopen_admin", None);
    check_all(&db2, "reopen_rls", Some("acme_reader"));
}

/// The server-stamped RLS tenant-scope attribute (`__trajectdb_rls_scope`, here `user_id=uwriter`)
/// is not a searchable field on the row or streaming paths, so the `.tidx` exact-word shortcut
/// (LIMIT lists and `count()` after FLUSH) must not match on its key or value words either.
#[test]
fn test_rls_scope_attribute_is_not_searchable_on_any_path() {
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
fn test_table_driven_all_searchable_fields_limit_and_unbounded() {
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

    let s14 = make_base_span(24, "f14", "tok_output_uniq");
    cases.push(("tok_output_uniq", s14));

    let mut s15 = make_base_span(25, "f15", "body");
    s15.tool_args = r#"{"a":"tok_toolargs_uniq"}"#.into();
    cases.push(("tok_toolargs_uniq", s15));

    let mut s16 = make_base_span(26, "f16", "body");
    s16.tool_result = "tok_toolres_uniq".into();
    cases.push(("tok_toolres_uniq", s16));

    let mut s17 = make_base_span(27, "f17", "body");
    s17.input_messages = vec![ChatMessage::new("user", "tok_msgcontent_uniq")];
    cases.push(("tok_msgcontent_uniq", s17));

    let mut s18 = make_base_span(28, "f18", "body");
    s18.attributes
        .insert("custom_k".into(), JsonValue::String("tok_attrval_uniq".into()));
    cases.push(("tok_attrval_uniq", s18));

    // An attribute value of at least ATTR_INTERN_MIN_BYTES (2048) takes the interned path.
    let mut s19 = make_base_span(29, "f19", "body");
    let big_value = format!("{}tok_bigattr_uniq", "pad ".repeat(600));
    assert!(big_value.len() >= trajectdb::engine::ATTR_INTERN_MIN_BYTES);
    s19.attributes
        .insert("big_k".into(), JsonValue::String(big_value));
    cases.push(("tok_bigattr_uniq", s19));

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
    // The event name planted on the event-attribute span is searchable on its own.
    let event_sid = expected
        .iter()
        .find(|(tok, _)| *tok == "tok_evattr_uniq")
        .map(|(_, sid)| sid.clone())
        .unwrap();
    expected.push(("tok_evname_uniq", event_sid));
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

/// Run `SEARCH_TEXT(needle)` as a LIMIT list, an unbounded list and `count()`, and return the
/// matched span IDs of the two lists and the count.
fn search_text_shapes(
    db: &TrajectDb,
    needle: &str,
    tag: &str,
    role: Option<&str>,
) -> (HashSet<String>, HashSet<String>, i64) {
    let lim = db
        .query_as_role(
            &format!("SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') LIMIT 100000 -- {tag}"),
            role,
        )
        .unwrap();
    let nolim = db
        .query_as_role(
            &format!("SELECT span_id FROM spans WHERE SEARCH_TEXT('{needle}') -- {tag}"),
            role,
        )
        .unwrap();
    let cnt = db
        .query_as_role(
            &format!("SELECT count() FROM spans WHERE SEARCH_TEXT('{needle}') -- {tag}"),
            role,
        )
        .unwrap();
    let count = match cnt.rows.as_slice() {
        [row] => row[0]
            .as_i64()
            .unwrap_or_else(|| panic!("[{tag}] count() is not an integer: {:?}", cnt.rows)),
        other => panic!("[{tag}] count() returned {other:?}"),
    };
    (
        span_ids_from_result(&lim.rows),
        span_ids_from_result(&nolim.rows),
        count,
    )
}

fn message_span(idx: u32, messages: Vec<ChatMessage>) -> Span {
    let mut tb = [0u8; 16];
    tb[0..4].copy_from_slice(&0x7A33_6A01u32.to_le_bytes());
    tb[4..8].copy_from_slice(&idx.to_le_bytes());
    let mut sb = [0u8; 8];
    sb[0..4].copy_from_slice(&idx.to_le_bytes());
    sb[4..8].copy_from_slice(&0x7A33_6A02u32.to_le_bytes());
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String("acme_prod".into()));
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "ps".to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_750_000_000_000_000_000 + (idx as u64) * 1_000,
        end_ns: 1_750_000_000_000_000_500 + (idx as u64) * 1_000,
        attributes: attrs,
        input_messages: messages,
        ..Span::default()
    }
}

/// Stored (offloaded) messages are searched by field value, like inline messages: a needle that
/// only names a JSON key of the stored message (`role`, `content`, `tool_calls`, `arguments`)
/// matches no span, and a value with a character the stored form escapes (`"`, a newline) or a
/// non-ASCII character is found. Every shape, before and after FLUSH, as admin and as an RLS role,
/// with spans built in memory and from JSON.
#[test]
fn offloaded_messages_match_by_field_value_not_by_json_key() {
    let tmp = TempDir::new("msg_values");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    let mut assistant = ChatMessage::new("assistant", "calling");
    assistant.name = Some("helper".into());
    assistant.tool_call_id = Some("tc_9".into());
    assistant.tool_calls = vec![trajectdb::model::span::ToolCall {
        id: "c1".into(),
        name: "lookup".into(),
        arguments: r#"{"q":"x"}"#.into(),
    }];
    let sp_plain = message_span(
        41,
        vec![
            ChatMessage::new("system", "Be brief"),
            ChatMessage::new("user", "hello there"),
            assistant,
        ],
    );
    let sp_pos = message_span(
        42,
        vec![ChatMessage::new(
            "user",
            "the role of content in tool_calls arguments",
        )],
    );
    let sp_quote = message_span(43, vec![ChatMessage::new("user", "say a\"b now")]);
    let sp_newline = message_span(44, vec![ChatMessage::new("user", "first\nsecond")]);
    let sp_unicode = message_span(45, vec![ChatMessage::new("user", "Zürich_kiwi_mark")]);
    // JSON ingest: the client's escapes (an escaped quote, and a Unicode escape for the `k` of
    // `kiwi_tok`) are decoded before the message is stored.
    let unicode_k = format!("{}u006b", '\\');
    let raw = format!(
        r#"{{"trace_id":"7a336a0000000000000000000000004a","span_id":"7a336a000000004a","name":"jsonmsgs","kind":"llm","start_ns":1750000000000100000,"end_ns":1750000000000100500,"attributes":{{"project_id":"acme_prod"}},"input_messages":[{{"role":"user","content":"json \"quoted\" {unicode_k}iwi_tok"}}]}}"#
    );
    assert!(raw.contains("u006biwi_tok"), "fixture: the JSON body must carry the escape");
    let sp_json = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();

    let id = |sp: &Span| sp.span_id.to_hex();
    let (id_pos, id_quote, id_newline, id_unicode, id_json) = (
        id(&sp_pos),
        id(&sp_quote),
        id(&sp_newline),
        id(&sp_unicode),
        id(&sp_json),
    );
    let cases: Vec<(&str, Option<String>)> = vec![
        ("role", Some(id_pos.clone())),
        ("content", Some(id_pos.clone())),
        ("tool_calls", Some(id_pos.clone())),
        ("arguments", Some(id_pos)),
        ("a\"b", Some(id_quote)),
        ("first\nsecond", Some(id_newline)),
        ("rich_kiwi_mark", Some(id_unicode)),
        ("kiwi_tok", Some(id_json.clone())),
        ("json \"quoted", Some(id_json)),
        ("lookup", Some(id(&sp_plain))),
        ("zzqq_absent_word", None),
    ];
    db.ingest_spans(vec![sp_plain, sp_pos, sp_quote, sp_newline, sp_unicode, sp_json])
        .unwrap();
    db.query("CREATE ROLE msg_reader").unwrap();
    db.query("GRANT SELECT ON spans TO msg_reader").unwrap();
    db.query("CREATE POLICY msg_reader_rls ON spans FOR msg_reader USING (project_id = 'acme_prod')")
        .unwrap();

    for phase in ["pre_flush", "post_flush"] {
        for role in [None, Some("msg_reader")] {
            for (needle, exp_id) in &cases {
                let exp: HashSet<String> = exp_id.iter().cloned().collect();
                let tag = format!("{phase} {}", role.unwrap_or("admin"));
                let (lim, nolim, count) = search_text_shapes(&db, needle, &tag, role);
                assert_eq!(lim, exp, "[{tag}] LIMIT list for {needle:?}");
                assert_eq!(nolim, exp, "[{tag}] unbounded list for {needle:?}");
                assert_eq!(count, exp.len() as i64, "[{tag}] count() for {needle:?}");
            }
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }

    // Reopen the store. The role and its policy are not created again: they must survive reopen.
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    for role in [None, Some("msg_reader")] {
        for (needle, exp_id) in &cases {
            let exp: HashSet<String> = exp_id.iter().cloned().collect();
            let tag = format!("reopen {}", role.unwrap_or("admin"));
            let (lim, nolim, count) = search_text_shapes(&db, needle, &tag, role);
            assert_eq!(lim, exp, "[{tag}] LIMIT list for {needle:?}");
            assert_eq!(nolim, exp, "[{tag}] unbounded list for {needle:?}");
            assert_eq!(count, exp.len() as i64, "[{tag}] count() for {needle:?}");
        }
    }
}

/// Seeded property test over 10,000 random messages (2,000 spans of 5 messages): for every
/// needle, each query shape before and after FLUSH returns exactly the spans whose message field
/// values contain it. The values mix JSON-key words, escaped characters, non-ASCII text, tool calls
/// and `parts` (which are not searchable).
#[test]
fn offloaded_message_search_matches_message_field_values_on_random_spans() {
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }
    const WORDS: [&str; 15] = [
        "role",
        "content",
        "name",
        "tool_calls",
        "arguments",
        "parts",
        "kiwi",
        "Lookup",
        "alpha",
        "x\"y",
        "line\nbreak",
        "Zürich",
        "path/to",
        "{\"q\":1}",
        "Role_Admin",
    ];
    const ROLES: [&str; 5] = ["user", "assistant", "system", "tool", "Role_Admin"];
    const NEEDLES: [&str; 10] = [
        "role",
        "content",
        "tool_calls",
        "arguments",
        "parts",
        "kiwi",
        "lookup",
        "x\"y",
        "e\nb",
        "path/to",
    ];
    fn text(rng: &mut XorShift) -> String {
        let n = rng.below(5);
        let mut out = String::new();
        for i in 0..n {
            if i > 0 {
                out.push_str([" ", "_", ""][rng.below(3)]);
            }
            out.push_str(WORDS[rng.below(WORDS.len())]);
        }
        out
    }
    fn fields_hit(m: &ChatMessage, needle: &str) -> bool {
        let hit = |s: &str| s.to_lowercase().contains(needle);
        hit(&m.role)
            || hit(&m.content)
            || m.name.as_deref().is_some_and(hit)
            || m.tool_call_id.as_deref().is_some_and(hit)
            || m
                .tool_calls
                .iter()
                .any(|tc| hit(&tc.id) || hit(&tc.name) || hit(&tc.arguments))
    }

    let tmp = TempDir::new("msg_values_prop");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let mut rng = XorShift(0x5EED_7A33_6E2E_0001);
    let mut spans = Vec::with_capacity(2_000);
    let mut expected: Vec<HashSet<String>> = vec![HashSet::new(); NEEDLES.len()];
    for idx in 0..2_000u32 {
        let mut messages = Vec::with_capacity(5);
        for _ in 0..5 {
            let mut m = ChatMessage::new(ROLES[rng.below(ROLES.len())], text(&mut rng));
            if rng.below(4) == 0 {
                m.name = Some(text(&mut rng));
            }
            if rng.below(4) == 0 {
                m.tool_call_id = Some(text(&mut rng));
            }
            for _ in 0..rng.below(3) {
                m.tool_calls.push(trajectdb::model::span::ToolCall {
                    id: text(&mut rng),
                    name: text(&mut rng),
                    arguments: text(&mut rng),
                });
            }
            if rng.below(5) == 0 {
                let mut part = BTreeMap::new();
                part.insert("type".to_string(), JsonValue::String("text".into()));
                part.insert("content".to_string(), JsonValue::String(text(&mut rng)));
                m.parts = Some(std::sync::Arc::from(vec![JsonValue::Object(part)]));
            }
            messages.push(m);
        }
        let sp = message_span(1_000 + idx, messages);
        for (n, needle) in NEEDLES.iter().enumerate() {
            if sp.input_messages.iter().any(|m| fields_hit(m, needle)) {
                expected[n].insert(sp.span_id.to_hex());
            }
        }
        spans.push(sp);
    }
    db.ingest_spans(spans).unwrap();

    for phase in ["pre_flush", "post_flush"] {
        for (n, needle) in NEEDLES.iter().enumerate() {
            let tag = format!("prop {phase}");
            let (lim, nolim, count) = search_text_shapes(&db, needle, &tag, None);
            assert_eq!(lim, expected[n], "[{tag}] LIMIT list for {needle:?}");
            assert_eq!(nolim, expected[n], "[{tag}] unbounded list for {needle:?}");
            assert_eq!(count, expected[n].len() as i64, "[{tag}] count() for {needle:?}");
        }
        if phase == "pre_flush" {
            db.flush().unwrap();
        }
    }
    drop(db);
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    for (n, needle) in NEEDLES.iter().enumerate() {
        let tag = "prop reopen";
        let (lim, nolim, count) = search_text_shapes(&db, needle, tag, None);
        assert_eq!(lim, expected[n], "[{tag}] LIMIT list for {needle:?}");
        assert_eq!(nolim, expected[n], "[{tag}] unbounded list for {needle:?}");
        assert_eq!(count, expected[n].len() as i64, "[{tag}] count() for {needle:?}");
    }
    // The JSON-key needles are not degenerate: some spans hold them in a value, some do not.
    for (needle, set) in NEEDLES.iter().zip(&expected).take(4) {
        assert!(
            !set.is_empty() && set.len() < 2_000,
            "fixture: {needle:?} must match some spans but not all"
        );
    }
}
