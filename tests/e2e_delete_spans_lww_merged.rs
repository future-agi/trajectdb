//! End-to-end tests verifying that `DELETE FROM spans WHERE ...` and
//! `ALTER TABLE spans DELETE WHERE ...` evaluate RLS and WHERE predicates against the
//! LWW-merged visible span across segments, memtable, and active tombstones, removing all
//! physical copies of matching span keys and reporting the count of visible merged spans deleted.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json;
use trajectdb::model::ids::SpanId;
use trajectdb::model::span::Span;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_delete_spans_lww_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug)]
enum StorageLayout {
    BothInMemtable,
    BothFlushedSeparateSegments,
    BothFlushedSameSegment,
    FirstFlushedSecondInMemtable,
}

impl StorageLayout {
    const ALL: [Self; 4] = [
        Self::BothInMemtable,
        Self::BothFlushedSeparateSegments,
        Self::BothFlushedSameSegment,
        Self::FirstFlushedSecondInMemtable,
    ];

    const PRIMARY: [Self; 3] = [
        Self::BothInMemtable,
        Self::BothFlushedSeparateSegments,
        Self::FirstFlushedSecondInMemtable,
    ];
}

#[derive(Clone, Copy, Debug)]
enum DeleteForm {
    SqlDelete,
    AlterTableDelete,
}

impl DeleteForm {
    const ALL: [Self; 2] = [Self::SqlDelete, Self::AlterTableDelete];

    fn sql(self, where_clause: &str) -> String {
        match self {
            Self::SqlDelete => format!("DELETE FROM spans WHERE {where_clause}"),
            Self::AlterTableDelete => format!("ALTER TABLE spans DELETE WHERE {where_clause}"),
        }
    }
}

fn test_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn parse_span(raw: &str) -> Span {
    let v = json::parse(raw).expect("valid span JSON");
    Span::from_json(&v).expect("Span::from_json")
}

fn ingest_two_parts(db: &TrajectDb, layout: StorageLayout, part1: Vec<Span>, part2: Vec<Span>) {
    match layout {
        StorageLayout::BothInMemtable => {
            db.ingest_spans(part1).unwrap();
            db.ingest_spans(part2).unwrap();
        }
        StorageLayout::BothFlushedSeparateSegments => {
            db.ingest_spans(part1).unwrap();
            db.flush().unwrap();
            db.ingest_spans(part2).unwrap();
            db.flush().unwrap();
        }
        StorageLayout::BothFlushedSameSegment => {
            db.ingest_spans(part1).unwrap();
            db.ingest_spans(part2).unwrap();
            db.flush().unwrap();
        }
        StorageLayout::FirstFlushedSecondInMemtable => {
            db.ingest_spans(part1).unwrap();
            db.flush().unwrap();
            db.ingest_spans(part2).unwrap();
        }
    }
}

fn exec_delete(db: &TrajectDb, sql: &str, role: Option<&str>) -> i64 {
    let res = match role {
        Some(r) => db.query_as_role(sql, Some(r)).unwrap(),
        None => db.query(sql).unwrap(),
    };
    res.rows[0][1].as_i64().expect("affected count integer")
}

fn count_spans(db: &TrajectDb, where_clause: Option<&str>) -> i64 {
    let sql = match where_clause {
        Some(w) => format!("SELECT COUNT(*) FROM spans WHERE {w}"),
        None => "SELECT COUNT(*) FROM spans".to_string(),
    };
    db.query(&sql).unwrap().rows[0][0]
        .as_i64()
        .expect("count integer")
}

#[test]
fn delete_spans_lww_case_a_prevents_resurrection_across_layouts_and_forms() {
    let tid = "11111111111111111111111111111111";
    let sid_target = "2222222222222222";
    let sid_keep = "3333333333333333";

    for layout in StorageLayout::ALL {
        for form in DeleteForm::ALL {
            let dir = TempDirGuard::new("case_a");
            {
                let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
                let copy_ok = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid_target}","name":"step_a","model":"gpt-4o","input":"hello prompt","status":"OK","start_ns":1700000001000000000}}"#
                ));
                let sibling_ok = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid_keep}","name":"sibling","model":"gpt-4o","input":"keep prompt","status":"OK","start_ns":1700000001500000000}}"#
                ));
                let copy_err = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid_target}","name":"step_a","model":"gpt-4o","input":"hello prompt","status":"ERROR","start_ns":1700000002000000000}}"#
                ));

                ingest_two_parts(&db, layout, vec![copy_ok, sibling_ok], vec![copy_err]);
                assert_eq!(count_spans(&db, None), 2, "layout={layout:?} form={form:?}");

                let deleted = exec_delete(&db, &form.sql("status = 'ERROR'"), None);
                assert_eq!(
                    deleted, 1,
                    "must report 1 visible merged span deleted (layout={layout:?} form={form:?})"
                );
                assert_eq!(
                    count_spans(&db, Some(&format!("span_id = '{sid_target}'"))),
                    0,
                    "older OK copy must not reappear after deleting ERROR span (layout={layout:?} form={form:?})"
                );
                assert_eq!(
                    count_spans(&db, Some(&format!("span_id = '{sid_keep}'"))),
                    1,
                    "unrelated OK sibling span must survive (layout={layout:?} form={form:?})"
                );

                // Must also survive compaction and full restart from disk.
                db.flush().unwrap();
                let _ = db.compact().unwrap();
                assert_eq!(
                    count_spans(&db, Some(&format!("span_id = '{sid_target}'"))),
                    0,
                    "deleted span must stay absent after compaction (layout={layout:?} form={form:?})"
                );
                assert_eq!(count_spans(&db, None), 1);
            }

            let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
            assert_eq!(
                count_spans(&reopened, Some(&format!("span_id = '{sid_target}'"))),
                0,
                "deleted span must stay absent after reopen (layout={layout:?} form={form:?})"
            );
            assert_eq!(
                count_spans(&reopened, Some(&format!("span_id = '{sid_keep}'"))),
                1,
                "sibling span must survive reopen (layout={layout:?} form={form:?})"
            );
        }
    }
}

#[test]
fn delete_spans_lww_case_b_preserves_partial_span_fields_and_returns_zero() {
    let tid = "44444444444444444444444444444444";
    let sid = "5555555555555555";

    for layout in StorageLayout::ALL {
        for form in DeleteForm::ALL {
            let dir = TempDirGuard::new("case_b");
            let verify_intact = |db: &TrajectDb, stage: &str| {
                let res = db
                    .query(&format!(
                        "SELECT name, model, input_text, user_id, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                    ))
                    .unwrap();
                assert_eq!(
                    res.rows.len(),
                    1,
                    "merged span must remain visible at {stage} (layout={layout:?} form={form:?})"
                );
                let row = &res.rows[0];
                assert_eq!(row[0].as_str(), Some("plan_call"), "{stage} name");
                assert_eq!(row[1].as_str(), Some("gpt-4o"), "{stage} model");
                assert!(
                    row[2]
                        .as_str()
                        .is_some_and(|s| s.contains("important user prompt")),
                    "{stage} input_text={:?}",
                    row[2]
                );
                assert_eq!(row[3].as_str(), Some("u_part"), "{stage} user_id");
                assert_eq!(row[4].as_str(), Some("ERROR"), "{stage} status");
            };

            {
                let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
                let part1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"plan_call","model":"gpt-4o","input":"important user prompt","user_id":"u_part","status":"OK","start_ns":1700000001000000000}}"#
                ));
                let part2 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
                ));

                ingest_two_parts(&db, layout, vec![part1], vec![part2]);
                verify_intact(&db, "before delete");

                // No visible span has status = 'OK'; must return 0 and keep part 1's fields intact!
                let deleted = exec_delete(&db, &form.sql("status = 'OK'"), None);
                assert_eq!(
                    deleted, 0,
                    "stale status predicate must delete 0 rows (layout={layout:?} form={form:?})"
                );
                verify_intact(&db, "after non-matching delete");

                db.flush().unwrap();
                let _ = db.compact().unwrap();
                verify_intact(&db, "after compact");
            }

            {
                let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
                verify_intact(&reopened, "after reopen");

                // Predicate combining an inherited field (model) and updated field (status) must match
                // the merged span, remove all physical copies, and report 1.
                let deleted = exec_delete(
                    &reopened,
                    &form.sql("model = 'gpt-4o' AND status = 'ERROR'"),
                    None,
                );
                assert_eq!(
                    deleted, 1,
                    "merged predicate spanning inherited + updated fields must delete 1 (layout={layout:?} form={form:?})"
                );
                assert_eq!(count_spans(&reopened, None), 0);
            }

            let reopened_after = TrajectDb::open(test_cfg(dir.path())).unwrap();
            assert_eq!(count_spans(&reopened_after, None), 0);
        }
    }
}

#[test]
fn delete_spans_lww_user_id_fast_path_handles_case_a_case_b_and_inherited_user() {
    let tid1 = "66666666666666666666666666666666";
    let sid1 = "6666666666666661";
    let tid2 = "77777777777777777777777777777777";
    let sid2 = "7777777777777772";

    for layout in StorageLayout::PRIMARY {
        for form in DeleteForm::ALL {
            let dir = TempDirGuard::new("user_id_path");
            {
                let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
                // Span 1: user_id updated from 'alice' -> 'bob' via partial update.
                let s1_p1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","name":"u_step","model":"gpt-4o","input":"alice prompt","user_id":"alice","status":"OK","start_ns":1700000001000000000}}"#
                ));
                let s1_p2 = parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","user_id":"bob"}}"#
                ));
                // Span 2: user_id = 'carol' in part 1, omitted in partial status update part 2.
                let s2_p1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","name":"carol_step","model":"gpt-4o","user_id":"carol","status":"OK","start_ns":1700000001100000000}}"#
                ));
                let s2_p2 = parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","status":"ERROR"}}"#
                ));

                ingest_two_parts(&db, layout, vec![s1_p1, s2_p1], vec![s1_p2, s2_p2]);

                // Case B on user_id fast path: 'alice' is stale -> 0 deleted, fields preserved!
                let del_alice = exec_delete(&db, &form.sql("user_id = 'alice'"), None);
                assert_eq!(del_alice, 0, "stale user_id must delete 0 (layout={layout:?} form={form:?})");
                let r1 = db
                    .query(&format!(
                        "SELECT name, model, input_text, user_id FROM spans WHERE span_id = '{sid1}'"
                    ))
                    .unwrap();
                assert_eq!(r1.rows.len(), 1);
                assert_eq!(r1.rows[0][0].as_str(), Some("u_step"));
                assert_eq!(r1.rows[0][1].as_str(), Some("gpt-4o"));
                assert!(r1.rows[0][2].as_str().is_some_and(|s| s.contains("alice prompt")));
                assert_eq!(r1.rows[0][3].as_str(), Some("bob"));

                // Case A on user_id fast path: deleting 'bob' must remove BOTH copies so 'alice' never resurrects!
                let del_bob = exec_delete(&db, &form.sql("user_id = 'bob'"), None);
                assert_eq!(del_bob, 1, "deleting updated user_id must return 1 (layout={layout:?} form={form:?})");
                assert_eq!(count_spans(&db, Some(&format!("span_id = '{sid1}'"))), 0);
                assert_eq!(count_spans(&db, Some("user_id = 'alice'")), 0);

                // Inherited user_id on partial span: deleting 'carol' must delete BOTH part 1 and part 2!
                let del_carol = exec_delete(&db, &form.sql("user_id = 'carol'"), None);
                assert_eq!(del_carol, 1, "deleting inherited user_id must return 1 (layout={layout:?} form={form:?})");
                assert_eq!(count_spans(&db, None), 0);

                db.flush().unwrap();
                let _ = db.compact().unwrap();
                assert_eq!(count_spans(&db, None), 0);
            }

            let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
            assert_eq!(
                count_spans(&reopened, None),
                0,
                "user_id deletions must persist across reopen (layout={layout:?} form={form:?})"
            );
        }
    }
}

#[test]
fn delete_spans_lww_trace_id_fast_path_and_compound_predicates() {
    let tid1 = "88888888888888888888888888888888";
    let sid1 = "8888888888888881";
    let tid2 = "99999999999999999999999999999999";
    let sid2 = "9999999999999992";
    let sid2_keep = "9999999999999993";

    for layout in StorageLayout::PRIMARY {
        for form in DeleteForm::ALL {
            let dir = TempDirGuard::new("trace_id_path");
            {
                let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
                let t1_p1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","name":"t1_step","status":"OK","start_ns":1700000001000000000}}"#
                ));
                let t1_p2 = parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","status":"ERROR"}}"#
                ));
                let t2_p1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","name":"t2_step","model":"gpt-4o","input":"t2 prompt","status":"OK","start_ns":1700000001200000000}}"#
                ));
                let t2_keep = parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2_keep}","name":"t2_keep","status":"OK","start_ns":1700000001300000000}}"#
                ));
                let t2_p2 = parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","status":"ERROR"}}"#
                ));

                ingest_two_parts(&db, layout, vec![t1_p1, t2_p1, t2_keep], vec![t1_p2, t2_p2]);

                // Pure trace_id fast path must report 1 visible merged span (not 2 physical copies).
                let del_t1 = exec_delete(&db, &form.sql(&format!("trace_id = '{tid1}'")), None);
                assert_eq!(del_t1, 1, "trace_id delete must return 1 visible span (layout={layout:?} form={form:?})");
                assert_eq!(count_spans(&db, Some(&format!("trace_id = '{tid1}'"))), 0);

                // Compound trace_id + stale status must delete ONLY the truly-OK sibling span,
                // leaving the partial ERROR span (with all inherited fields) completely intact!
                let del_t2_ok = exec_delete(
                    &db,
                    &form.sql(&format!("trace_id = '{tid2}' AND status = 'OK'")),
                    None,
                );
                assert_eq!(
                    del_t2_ok, 1,
                    "only the truly-OK sibling span must match (layout={layout:?} form={form:?})"
                );
                let rem = db
                    .query(&format!(
                        "SELECT span_id, name, model, input_text, status FROM spans WHERE trace_id = '{tid2}'"
                    ))
                    .unwrap();
                assert_eq!(rem.rows.len(), 1);
                assert_eq!(rem.rows[0][0].as_str(), Some(sid2));
                assert_eq!(rem.rows[0][1].as_str(), Some("t2_step"));
                assert_eq!(rem.rows[0][2].as_str(), Some("gpt-4o"));
                assert!(rem.rows[0][3].as_str().is_some_and(|s| s.contains("t2 prompt")));
                assert_eq!(rem.rows[0][4].as_str(), Some("ERROR"));

                // Compound trace_id + winning status deletes BOTH physical copies without resurrection.
                let del_t2_err = exec_delete(
                    &db,
                    &form.sql(&format!("trace_id = '{tid2}' AND status = 'ERROR'")),
                    None,
                );
                assert_eq!(del_t2_err, 1);
                assert_eq!(count_spans(&db, None), 0);
            }

            let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
            assert_eq!(count_spans(&reopened, None), 0);
        }
    }
}

#[test]
fn delete_spans_lww_with_rls_row_policy_and_tenant_isolation() {
    let dir = TempDirGuard::new("rls_isolation");
    let shared_tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let shared_sid = "aaaaaaaaaaaaaaa1";
    let user_tid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let user_sid = "bbbbbbbbbbbbbbb2";

    {
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
        for (role_name, col, val) in [
            ("role_proj_a", "project_id", "tenant_a"),
            ("role_proj_b", "project_id", "tenant_b"),
            ("role_user_a", "user_id", "u_rls_a"),
        ] {
            db.create_role(RoleDef {
                role_name: role_name.into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::from(["spans".to_string()]),
                api_key: None,
                created_ns: 1,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("pol_{role_name}"),
                table_name: "spans".into(),
                role_name: role_name.into(),
                filter_column: col.into(),
                filter_value: val.into(),
                created_ns: 1,
            })
            .unwrap();
        }

        // Tenant A partial multi-version span + Tenant B span sharing the exact same (trace_id, span_id).
        let ta_p1 = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","name":"a_step","model":"gpt-4o","input":"tenant a input","status":"OK","start_ns":1700000001000000000,"attributes":{{"project_id":"tenant_a"}}}}"#
        ));
        let tb_err = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","name":"b_step","model":"gpt-4o","input":"tenant b input","status":"ERROR","start_ns":1700000001100000000,"attributes":{{"project_id":"tenant_b"}}}}"#
        ));
        let ua_p1 = parse_span(&format!(
            r#"{{"trace_id":"{user_tid}","span_id":"{user_sid}","name":"ua_step","model":"gpt-4o","user_id":"u_rls_a","status":"OK","start_ns":1700000001200000000}}"#
        ));
        db.ingest_spans(vec![ta_p1, tb_err, ua_p1]).unwrap();
        db.flush().unwrap();

        let ta_p2 = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","status":"ERROR","attributes":{{"project_id":"tenant_a"}}}}"#
        ));
        // Partial update omits user_id; merged span inherits user_id='u_rls_a' for RLS!
        let ua_p2 = parse_span(&format!(
            r#"{{"trace_id":"{user_tid}","span_id":"{user_sid}","status":"ERROR"}}"#
        ));
        db.ingest_spans(vec![ta_p2, ua_p2]).unwrap();

        // 1. role_proj_a deleting stale status='OK' -> 0 rows, tenant_a fields preserved.
        assert_eq!(
            exec_delete(&db, "DELETE FROM spans WHERE status = 'OK'", Some("role_proj_a")),
            0
        );
        let ta_row = db
            .query_as_role(
                &format!("SELECT name, model, input_text, status FROM spans WHERE span_id = '{shared_sid}'"),
                Some("role_proj_a"),
            )
            .unwrap();
        assert_eq!(ta_row.rows.len(), 1);
        assert_eq!(ta_row.rows[0][0].as_str(), Some("a_step"));
        assert_eq!(ta_row.rows[0][1].as_str(), Some("gpt-4o"));
        assert!(ta_row.rows[0][2].as_str().is_some_and(|s| s.contains("tenant a input")));
        assert_eq!(ta_row.rows[0][3].as_str(), Some("ERROR"));

        // 2. role_proj_a deleting status='ERROR' -> 1 row, removes BOTH tenant_a copies,
        //    and MUST NOT touch tenant_b's span sharing the same (trace_id, span_id)!
        assert_eq!(
            exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", Some("role_proj_a")),
            1
        );
        let ta_after = db
            .query_as_role(
                &format!("SELECT COUNT(*) FROM spans WHERE span_id = '{shared_sid}'"),
                Some("role_proj_a"),
            )
            .unwrap();
        assert_eq!(ta_after.rows[0][0].as_i64(), Some(0));

        let tb_after = db
            .query_as_role(
                &format!("SELECT name, status FROM spans WHERE span_id = '{shared_sid}'"),
                Some("role_proj_b"),
            )
            .unwrap();
        assert_eq!(tb_after.rows.len(), 1);
        assert_eq!(tb_after.rows[0][0].as_str(), Some("b_step"));
        assert_eq!(tb_after.rows[0][1].as_str(), Some("ERROR"));

        // 3. role_user_a on partial span inheriting user_id='u_rls_a':
        assert_eq!(
            exec_delete(&db, "DELETE FROM spans WHERE status = 'OK'", Some("role_user_a")),
            0
        );
        assert_eq!(
            exec_delete(
                &db,
                "ALTER TABLE spans DELETE WHERE status = 'ERROR'",
                Some("role_user_a"),
            ),
            1
        );
        assert_eq!(count_spans(&db, Some(&format!("span_id = '{user_sid}'"))), 0);

        db.flush().unwrap();
        let _ = db.compact().unwrap();
    }

    let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
    let tb_reopened = reopened
        .query_as_role(
            &format!("SELECT name, status FROM spans WHERE span_id = '{shared_sid}'"),
            Some("role_proj_b"),
        )
        .unwrap();
    assert_eq!(tb_reopened.rows.len(), 1);
    assert_eq!(tb_reopened.rows[0][0].as_str(), Some("b_step"));
    let ta_reopened = reopened
        .query_as_role(
            &format!("SELECT COUNT(*) FROM spans WHERE span_id = '{shared_sid}'"),
            Some("role_proj_a"),
        )
        .unwrap();
    assert_eq!(ta_reopened.rows[0][0].as_i64(), Some(0));
    assert_eq!(count_spans(&reopened, Some(&format!("span_id = '{user_sid}'"))), 0);
}

#[test]
fn delete_spans_lww_tombstones_wal_follower_and_apply_level_gate() {
    // 1. Active LWW tombstone hides older row from DELETE (returns 0, never resurrects older copy).
    {
        let dir = TempDirGuard::new("tombstone");
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
        let tid = "cccccccccccccccccccccccccccccccc";
        let sid = "ccccccccccccccc1";
        let v1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"gone","status":"ERROR","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v2_tomb = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","start_ns":1700000002000000000,"_version":2,"is_deleted":true}}"#
        ));
        db.ingest_spans(vec![v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![v2_tomb]).unwrap();

        assert_eq!(count_spans(&db, None), 0);
        assert_eq!(exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None), 0);
        assert_eq!(count_spans(&db, None), 0);
    }

    // 2. WAL replication replays exact row-hash DELETE_ROWS frames on async followers identically.
    {
        let leader_dir = TempDirGuard::new("wal_leader");
        let follower_dir = TempDirGuard::new("wal_follower");
        let leader = TrajectDb::open(test_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_cfg(follower_dir.path())).unwrap();

        let tid_del = "dddddddddddddddddddddddddddddddd";
        let sid_del = "ddddddddddddddd1";
        let tid_keep = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let sid_keep = "eeeeeeeeeeeeeee2";

        leader
            .ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_del}","span_id":"{sid_del}","name":"del_me","status":"OK","start_ns":1700000001000000000}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_keep}","span_id":"{sid_keep}","name":"keep_me","model":"gpt-4o","input":"keep prompt","status":"OK","start_ns":1700000001100000000}}"#
                )),
            ])
            .unwrap();
        leader.flush().unwrap();
        leader
            .ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_del}","span_id":"{sid_del}","status":"ERROR"}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid_keep}","span_id":"{sid_keep}","status":"ERROR"}}"#
                )),
            ])
            .unwrap();

        assert_eq!(exec_delete(&leader, "DELETE FROM spans WHERE status = 'OK'", None), 0);
        assert_eq!(
            exec_delete(
                &leader,
                &format!("DELETE FROM spans WHERE trace_id = '{tid_del}' AND status = 'ERROR'"),
                None,
            ),
            1
        );

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();

        let q = "SELECT trace_id, name, model, input_text, status FROM spans ORDER BY trace_id";
        let l_rows = leader.query(q).unwrap().rows;
        let f_rows = follower.query(q).unwrap().rows;
        assert_eq!(l_rows.len(), 1);
        assert_eq!(l_rows, f_rows, "leader and WAL follower must converge identically");
        assert_eq!(l_rows[0][0].as_str(), Some(tid_keep));
        assert_eq!(l_rows[0][1].as_str(), Some("keep_me"));
        assert_eq!(l_rows[0][2].as_str(), Some("gpt-4o"));
        assert!(l_rows[0][3].as_str().is_some_and(|s| s.contains("keep prompt")));
        assert_eq!(l_rows[0][4].as_str(), Some("ERROR"));
    }

    // 3. Apply-level gate: level 2 keeps earlier per-row evaluation for rolling upgrades,
    //    while level 3 activates two-pass LWW-merged deletion.
    {
        let dir_l2 = TempDirGuard::new("apply_l2");
        let db_l2 = TrajectDb::open(test_cfg(dir_l2.path())).unwrap();
        let tid = "ffffffffffffffffffffffffffffffff";
        let sid = "fffffffffffffff1";
        ingest_two_parts(
            &db_l2,
            StorageLayout::BothFlushedSeparateSegments,
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s_l2","status":"OK","start_ns":1700000001000000000}}"#
            ))],
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
            ))],
        );
        let l2_deleted = {
            let _scope = ApplyLevelScope::enter(2);
            exec_delete(&db_l2, "DELETE FROM spans WHERE status = 'ERROR'", None)
        };
        assert_eq!(l2_deleted, 1);
        // Under level 2, only the ERROR physical copy was removed, so the earlier OK copy remains.
        assert_eq!(count_spans(&db_l2, Some("status = 'OK'")), 1);

        let dir_l3 = TempDirGuard::new("apply_l3");
        let db_l3 = TrajectDb::open(test_cfg(dir_l3.path())).unwrap();
        ingest_two_parts(
            &db_l3,
            StorageLayout::BothFlushedSeparateSegments,
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s_l3","status":"OK","start_ns":1700000001000000000}}"#
            ))],
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
            ))],
        );
        let l3_no_match = {
            let _scope = ApplyLevelScope::enter(3);
            exec_delete(&db_l3, "DELETE FROM spans WHERE status = 'OK'", None)
        };
        assert_eq!(l3_no_match, 0);
        let l3_deleted = {
            let _scope = ApplyLevelScope::enter(3);
            exec_delete(&db_l3, "DELETE FROM spans WHERE status = 'ERROR'", None)
        };
        assert_eq!(l3_deleted, 1);
        assert_eq!(count_spans(&db_l3, None), 0);
    }
}

#[test]
fn delete_spans_lww_unfiltered_count_and_hydrated_partial_payload_predicate() {
    // 1. Unfiltered DELETE FROM spans reports exact visible merged span count (not physical copy count).
    {
        let dir = TempDirGuard::new("unfiltered_lww");
        {
            let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
            let tid1 = "12121212121212121212121212121212";
            let sid1 = "1212121212121211";
            let tid2 = "34343434343434343434343434343434";
            let sid2 = "3434343434343432";

            db.ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","name":"dup_span","status":"OK","start_ns":1700000001000000000}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","name":"tomb_span","status":"OK","start_ns":1700000001100000000,"_version":1}}"#
                )),
            ])
            .unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![
                parse_span(&format!(
                    r#"{{"trace_id":"{tid1}","span_id":"{sid1}","status":"ERROR"}}"#
                )),
                parse_span(&format!(
                    r#"{{"trace_id":"{tid2}","span_id":"{sid2}","start_ns":1700000002000000000,"_version":2,"is_deleted":true}}"#
                )),
            ])
            .unwrap();

            assert_eq!(count_spans(&db, None), 1);
            assert_eq!(exec_delete(&db, "DELETE FROM spans", None), 1);
            assert_eq!(count_spans(&db, None), 0);
        }
        let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
        assert_eq!(count_spans(&reopened, None), 0);
    }

    // 2. Partial update inheriting a large offloaded Merkle payload evaluates hydrated predicates cleanly.
    {
        let dir = TempDirGuard::new("hydrated_partial");
        let tid = "56565656565656565656565656565656";
        let sid = "5656565656565651";
        let big_payload = format!("{}offloaded_needle_98765{}", "x".repeat(16_384), "y".repeat(16_384));
        {
            let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
            let part1 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"big_call","model":"gpt-4o","input":"{big_payload}","status":"OK","start_ns":1700000001000000000}}"#
            ));
            let part2 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
            ));
            db.ingest_spans(vec![part1]).unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![part2]).unwrap();

            // Stale status must not match even though part 1 carries the needle + status='OK'.
            assert_eq!(
                exec_delete(
                    &db,
                    "DELETE FROM spans WHERE input_text LIKE '%offloaded_needle_98765%' AND status = 'OK'",
                    None,
                ),
                0
            );
            let kept = db
                .query(&format!(
                    "SELECT name, status, LENGTH(input_text) FROM spans WHERE span_id = '{sid}'"
                ))
                .unwrap();
            assert_eq!(kept.rows.len(), 1);
            assert_eq!(kept.rows[0][0].as_str(), Some("big_call"));
            assert_eq!(kept.rows[0][1].as_str(), Some("ERROR"));
            assert!(kept.rows[0][2].as_i64().unwrap_or(0) >= 32_768);

            // Merged span carries both the inherited offloaded payload and updated status='ERROR'.
            assert_eq!(
                exec_delete(
                    &db,
                    "DELETE FROM spans WHERE input_text LIKE '%offloaded_needle_98765%' AND status = 'ERROR'",
                    None,
                ),
                1
            );
            assert_eq!(count_spans(&db, None), 0);
        }
        let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
        assert_eq!(count_spans(&reopened, None), 0);
    }
}
