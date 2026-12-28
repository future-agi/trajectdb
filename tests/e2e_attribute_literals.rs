//! OTLP attribute lookup and predicates have the same semantics on every storage tier.
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::PathBuf,
    sync::Arc,
};
use trajectdb::codec::json::JsonValue::{self, Int, String as Str};
use trajectdb::storage::attr_store::{DecodedAttrColRepr as Repr, DecodedAttrColumn};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

struct Store(PathBuf);
impl Store {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("attr_literals_{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn ingest(db: &TrajectDb, n: u64, attrs: &str) {
    let payload = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"33333333333333333333333333333333","spanId":"{n:016x}","name":"step","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{attrs}]}}]}}]}}]}}"#
    );
    assert_eq!(db.ingest_otlp_json(&payload).unwrap(), 1);
}

#[test]
fn boolean_comparison_in_every_string_representation() {
    use trajectdb::codec::{columnar::FsstStringCol, fsst::FsstTable};
    let table = Arc::new(FsstTable::train(&[b"True", b"False"]));
    let data = table.compress_str(b"True");
    let col = FsstStringCol {
        table,
        offsets: vec![0, data.len() as u32],
        data,
    };
    for repr in [
        Repr::DictStr {
            row_ids: vec![0],
            dict: vec!["True".into()],
            val_ids: vec![0],
        },
        Repr::DictStrRle {
            row_ids: vec![0],
            dict: vec!["True".into()],
            run_ids: vec![0],
            run_ends: vec![1],
        },
        Repr::DirectStr {
            row_ids: vec![0],
            vals: vec!["True".into()],
        },
        Repr::FsstStr {
            row_ids: vec![0],
            col,
        },
        Repr::Map(HashMap::from([(0, Str("True".into()))])),
    ] {
        let column = DecodedAttrColumn { repr };
        for eq in [true, false] {
            let mut mask = [0];
            column.eval_bool_cmp_mask(true, eq, 2, &mut mask);
            assert_eq!(mask, [u64::from(eq)], "{column:?}");
        }
    }
}

#[test]
fn boolean_strings_and_nulls_across_flush() {
    for (yes, no, overflow) in [
        (r#""stringValue":"True""#, r#""stringValue":"FALSE""#, false),
        (r#""stringValue":"true""#, r#""stringValue":"false""#, false),
        (r#""boolValue":true"#, r#""boolValue":false"#, false),
        (r#""stringValue":"TRUE""#, r#""stringValue":"False""#, true),
    ] {
        let dir = Store::new();
        let db = dir.open();
        let extra = if overflow {
            (0..2050)
                .map(|i| format!(r#"{{"key":"a_{i}","value":{{"intValue":"1"}}}},"#))
                .collect::<String>()
        } else {
            String::new()
        };
        for (n, inner) in [(1, yes), (2, no)] {
            ingest(
                &db,
                n,
                &format!(r#"{extra}{{"key":"cache_hit","value":{{{inner}}}}}"#),
            );
        }
        ingest(&db, 3, "");
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            for (condition, id) in [
                ("= true", 1),
                ("= false", 2),
                ("!= true", 2),
                ("!= false", 1),
            ] {
                let filter = format!("attributes->'cache_hit' {condition}");
                assert_eq!(
                    db.query(&format!("SELECT count(*) FROM spans WHERE {filter}"))
                        .unwrap()
                        .rows,
                    vec![vec![Int(1)]],
                    "{phase} {filter}"
                );
                let rows = db
                    .query(&format!("SELECT span_id FROM spans AS s WHERE {filter}"))
                    .unwrap()
                    .rows;
                assert_eq!(
                    rows,
                    vec![vec![Str(format!("{id:016x}"))]],
                    "{phase} {filter}"
                );
            }
        }
    }
}

#[test]
fn numeric_arrow_preserves_object_keys_and_indexes_arrays() {
    let dir = Store::new();
    let db = dir.open();
    let attrs = r#"{"key":"tool_calls","value":{"arrayValue":{"values":[{"kvlistValue":{"values":[{"key":"name","value":{"stringValue":"search"}}]}}]}}},{"key":"m","value":{"kvlistValue":{"values":[{"key":"0","value":{"kvlistValue":{"values":[{"key":"name","value":{"stringValue":"x"}}]}}}]}}}"#;
    ingest(&db, 3, attrs);
    let check = |db: &TrajectDb, n| {
        for src in ["spans", "spans AS s"] {
            let sql = format!(
                "SELECT count(attributes->'tool_calls'->0->'name') AS a, count(attributes->'tool_calls[0].name') AS b, count(attributes->'tool_calls'->5->'name') AS absent, count(attributes->'m'->0->'name') AS obj FROM {src}"
            );
            assert_eq!(
                db.query(&sql).unwrap().rows,
                vec![vec![Int(n), Int(n), Int(0), Int(n)]],
                "{src}"
            );
        }
        assert_eq!(
            db.query("SELECT count(attributes->'tool_calls') FROM spans")
                .unwrap()
                .rows,
            vec![vec![Int(n)]]
        );
        let sql = "SELECT attributes->'tool_calls'->0->'name' FROM spans WHERE attributes->'tool_calls'->0->'name' = 'search' LIMIT 1";
        assert_eq!(
            db.query(sql).unwrap().rows,
            vec![vec![Str("search".into())]]
        );
    };
    check(&db, 1);
    db.flush().unwrap();
    check(&db, 1);
    drop(db);
    let db = dir.open();
    check(&db, 1);
    ingest(&db, 4, &attrs.replace("search", "fetch"));
    ingest(&db, 5, "");
    check(&db, 2);
    db.flush().unwrap();
    check(&db, 2);
}

#[test]
fn dotted_array_position_filters_match_across_flush() {
    let dir = Store::new();
    let db = dir.open();
    let trace_id = TraceId::from_hex("44444444444444444444444444444444").unwrap();
    let sid = |n: u64| SpanId::from_hex(&format!("{n:016x}")).unwrap();
    let base_span = |n: u64, name: &str| Span {
        trace_id,
        span_id: sid(n),
        name: name.into(),
        start_ns: 1_760_000_000_000_000_000 + n * 1_000_000,
        end_ns: 1_760_000_000_001_000_000 + n * 1_000_000,
        ..Default::default()
    };

    let mut s1 = base_span(1, "s1");
    s1.model = "gpt-4o".into();
    s1.attributes.insert(
        "messages".into(),
        JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([
            ("role".into(), Str("user".into())),
            ("model".into(), Str("claude-x".into())),
        ]))]),
    );

    let mut s2 = base_span(2, "s2");
    s2.attributes.insert(
        "messages".into(),
        JsonValue::Array(vec![JsonValue::Object(BTreeMap::from([(
            "role".into(),
            Str("system".into()),
        )]))]),
    );

    let s3 = base_span(3, "s3");

    let mut s4 = base_span(4, "s4");
    s4.parent_span_id = Some(s3.span_id);
    s4.attributes
        .insert("messages.0.role".into(), Str("user".into()));

    let mut s5 = base_span(5, "s5");
    s5.attributes.insert(
        "messages".into(),
        JsonValue::Object(BTreeMap::from([(
            "0".into(),
            JsonValue::Object(BTreeMap::from([("role".into(), Str("user".into()))])),
        )])),
    );

    db.ingest_spans(vec![s1, s2, s3, s4, s5]).unwrap();

    let sorted_names = |db: &TrajectDb, sql: &str| -> Vec<String> {
        let mut names: Vec<String> = db
            .query(sql)
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
            .rows
            .into_iter()
            .map(|r| match &r[0] {
                Str(s) => s.clone(),
                other => panic!("{sql}: expected string name, got {other:?}"),
            })
            .collect();
        names.sort();
        names
    };

    let check = |db: &TrajectDb, phase: &str| {
        let cases: [(&str, i64, &[&str]); 8] = [
            ("attributes.messages.0.role = 'user'", 3, &["s1", "s4", "s5"]),
            ("attributes.messages.0.role IN ('user')", 3, &["s1", "s4", "s5"]),
            ("attributes.messages.0.role != 'user'", 1, &["s2"]),
            ("attributes.messages.0.role NOT IN ('user')", 1, &["s2"]),
            ("attributes.messages.0.role LIKE 'us%'", 3, &["s1", "s4", "s5"]),
            ("attributes.messages.0.role IS NOT NULL", 4, &["s1", "s2", "s4", "s5"]),
            ("attributes.messages.0.model = 'claude-x'", 1, &["s1"]),
            ("attributes.messages.0.role IS NULL", 1, &["s3"]),
        ];
        for (pred, expected_count, expected_names) in cases {
            let expected_vec: Vec<String> = expected_names.iter().map(|s| (*s).to_string()).collect();
            for src in ["spans", "spans AS s"] {
                let count_sql = format!("SELECT count(*) FROM {src} WHERE {pred}");
                assert_eq!(
                    db.query(&count_sql).unwrap().rows,
                    vec![vec![Int(expected_count)]],
                    "{phase}: {count_sql}"
                );
                let lim_sql = format!("SELECT name FROM {src} WHERE {pred} LIMIT 10");
                assert_eq!(
                    sorted_names(db, &lim_sql),
                    expected_vec,
                    "{phase}: {lim_sql}"
                );
            }
        }
        assert_eq!(
            db.query("SELECT count(attributes.messages.0.role) FROM spans")
                .unwrap()
                .rows,
            vec![vec![Int(4)]],
            "{phase}: count(attributes.messages.0.role)"
        );
        let join_sql = "SELECT c.name, count(*) FROM spans c JOIN spans p ON c.parent_span_id = p.span_id WHERE c.attributes.messages.0.role = 'user' GROUP BY c.name";
        assert_eq!(
            db.query(join_sql).unwrap().rows,
            vec![vec![Str("s4".into()), Int(1)]],
            "{phase}: {join_sql}"
        );
    };

    check(&db, "hot");
    db.flush().unwrap();
    check(&db, "cold");
    drop(db);
    let db = dir.open();
    check(&db, "reopened");
}

#[test]
fn flat_dotted_numeric_key_keeps_shredded_prefilter_under_rls_budget() {
    fn run_case(label: &str, sqls: &[&str], mut populate: impl FnMut(u64, &mut Span)) {
        let dir = Store::new();
        let open_1mib = || {
            let mut cfg = DbConfig::new(&dir.0);
            cfg.enable_query_cache = false;
            cfg.max_query_memory_bytes = 1024 * 1024;
            TrajectDb::open(cfg).unwrap()
        };
        let db = open_1mib();
        for ddl in [
            "CREATE ROLE rls_reader",
            "GRANT SELECT ON spans TO rls_reader",
            "CREATE POLICY rls_reader_scope ON spans FOR rls_reader USING (project_id = 'tenant-a')",
        ] {
            db.query(ddl).unwrap();
        }

        let trace_id = TraceId::from_hex("55555555555555555555555555555555").unwrap();
        let mut batch = Vec::with_capacity(4_000);
        for i in 0u64..4_000 {
            let mut sp = Span {
                trace_id,
                span_id: SpanId::from_hex(&format!("{:016x}", i + 1)).unwrap(),
                name: "step".into(),
                start_ns: 1_760_000_000_000_000_000 + i * 1_000,
                end_ns: 1_760_000_000_000_000_500 + i * 1_000,
                ..Default::default()
            };
            sp.attributes
                .insert("project_id".into(), Str("tenant-a".into()));
            populate(i, &mut sp);
            batch.push(sp);
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();

        for sql in sqls {
            assert_eq!(
                db.query_as_role(sql, Some("rls_reader")).unwrap().rows,
                vec![vec![Int(10)]],
                "{label} ({sql}): cold flushed under 1 MiB RLS budget"
            );
        }
        drop(db);
        let db = open_1mib();
        for sql in sqls {
            assert_eq!(
                db.query_as_role(sql, Some("rls_reader")).unwrap().rows,
                vec![vec![Int(10)]],
                "{label} ({sql}): reopened under 1 MiB RLS budget"
            );
        }
    }

    let q_llm = &[
        "SELECT count(*) FROM spans WHERE attributes.llm.input_messages.0.message.role = 'user'",
        "SELECT count(*) FROM spans WHERE attrs_string.llm.input_messages.0.message.role = 'user'",
        "SELECT count(*) FROM spans AS s WHERE s.attributes.llm.input_messages.0.message.role = 'user'",
    ];
    run_case(
        "unrelated_long_and_array",
        q_llm,
        |i, sp| {
            sp.attributes.insert(
                "llm.input_messages.0.message.role".into(),
                Str(if i < 10 { "user" } else { "assistant" }.into()),
            );
            if i == 0 {
                sp.attributes.insert("note".into(), Str("x".repeat(600)));
                sp.attributes.insert(
                    "unrelated_items".into(),
                    JsonValue::Array(vec![Str("a".into()), Str("b".into())]),
                );
            }
        },
    );

    // (a) one span with plain split object `{"llm":{"provider":"x"}}`
    run_case(
        "split_plain_object_llm_provider",
        q_llm,
        |i, sp| {
            sp.attributes.insert(
                "llm.input_messages.0.message.role".into(),
                Str(if i < 10 { "user" } else { "assistant" }.into()),
            );
            if i == 0 {
                sp.attributes.insert(
                    "llm".into(),
                    JsonValue::Object(BTreeMap::from([("provider".into(), Str("x".into()))])),
                );
            }
        },
    );

    // (b) one span with an OTLP array named `llm.input_messages`
    run_case(
        "flat_array_llm_input_messages",
        q_llm,
        |i, sp| {
            sp.attributes.insert(
                "llm.input_messages.0.message.role".into(),
                Str(if i < 10 { "user" } else { "assistant" }.into()),
            );
            if i == 0 {
                sp.attributes.insert(
                    "llm.input_messages".into(),
                    JsonValue::Array(vec![Str("a".into()), Str("b".into())]),
                );
            }
        },
    );

    // (c) one span with a 600-byte text named `llm.input_messages`
    run_case(
        "long_text_llm_input_messages",
        q_llm,
        |i, sp| {
            sp.attributes.insert(
                "llm.input_messages.0.message.role".into(),
                Str(if i < 10 { "user" } else { "assistant" }.into()),
            );
            if i == 0 {
                sp.attributes
                    .insert("llm.input_messages".into(), Str("x".repeat(600)));
            }
        },
    );

    // (d) `gen_ai.prompt.0.role` as flat key with a long text `gen_ai.prompt`
    run_case(
        "flat_gen_ai_prompt_with_long_prefix",
        &["SELECT count(*) FROM spans WHERE attributes.gen_ai.prompt.0.role = 'user'"],
        |i, sp| {
            sp.attributes.insert(
                "gen_ai.prompt.0.role".into(),
                Str(if i < 10 { "user" } else { "assistant" }.into()),
            );
            if i == 0 {
                sp.attributes
                    .insert("gen_ai.prompt".into(), Str("x".repeat(600)));
            }
        },
    );

    // (e) ten spans `{"messages":{"0":{"role":"user"}}}` and the rest `assistant`
    run_case(
        "split_numeric_nested_object_messages",
        &["SELECT count(*) FROM spans WHERE attributes.messages.0.role = 'user'"],
        |i, sp| {
            let role = if i < 10 { "user" } else { "assistant" };
            sp.attributes.insert(
                "messages".into(),
                JsonValue::Object(BTreeMap::from([(
                    "0".into(),
                    JsonValue::Object(BTreeMap::from([("role".into(), Str(role.into()))])),
                )])),
            );
        },
    );
}

#[test]
fn inequality_counts_other_present_values_but_not_nulls() {
    let dir = Store::new();
    let db = dir.open();
    ingest(&db, 1, r#"{"key":"flag","value":{"intValue":"1"}}"#);
    ingest(&db, 2, "");
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db.flush().unwrap();
        }
        let sql = "SELECT count() FROM spans WHERE attributes->'flag' != true";
        assert_eq!(db.query(sql).unwrap().rows, vec![vec![Int(1)]], "{phase}");
    }
}
