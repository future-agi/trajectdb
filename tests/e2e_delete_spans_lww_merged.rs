//! End-to-end tests verifying that general `DELETE FROM spans WHERE ...` and
//! `ALTER TABLE spans DELETE WHERE ...` evaluate RLS and WHERE predicates against the
//! LWW-merged visible span outside replicated Multi-Raft entries, while keeping plain
//! `user_id = '...'`, `trace_id = '...'`, and unfiltered `DELETE FROM spans` on their
//! existing fast paths and keeping memory bounded via two-bit-table prefiltering.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::wal::{SyncMode, WalRecordType, WriteAheadLog};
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

/// Test 1: Case A (OK -> ERROR) removes all stored copies and reports 1 visible span deleted
/// across all storage layouts, SQL forms, compaction/VACUUM, and reopen. Also verifies
/// selection happens before flushing when a newer equal-version memtable copy has a smaller
/// start_ns than the older copy.
#[test]
fn delete_removes_all_copies_across_layouts_and_forms() {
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

    // Reverse start_ns in memtable: flushing before selection would re-sort by start_ns and flip
    // the winner back to OK; selecting before flush preserves SELECT's winner (ERROR).
    {
        let dir = TempDirGuard::new("select_before_flush");
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
        let copy_ok_later_ts = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_target}","name":"step_ts","status":"OK","start_ns":1700000009000000000}}"#
        ));
        let copy_err_earlier_ts = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_target}","name":"step_ts","status":"ERROR","start_ns":1700000001000000000}}"#
        ));
        db.ingest_spans(vec![copy_ok_later_ts]).unwrap();
        db.ingest_spans(vec![copy_err_earlier_ts]).unwrap();
        assert_eq!(count_spans(&db, Some("status = 'ERROR'")), 1);
        assert_eq!(exec_delete(&db, "DELETE FROM spans WHERE status = 'OK'", None), 0);
        assert_eq!(count_spans(&db, Some("status = 'ERROR'")), 1);
        assert_eq!(exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None), 1);
        assert_eq!(count_spans(&db, None), 0);
    }
}

/// Tests 2 & 3: Case B preserves partial-span fields and returns 0 on stale predicates, while a
/// combined predicate spanning inherited + updated fields deletes all copies and reports 1.
#[test]
fn delete_keeps_unmatched_span_and_matches_combined_fields() {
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

                // Stale predicate matches no visible span: returns 0 and preserves part 1's fields.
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

                // Combined predicate spanning inherited field (name/model) + updated field (status).
                let deleted = exec_delete(
                    &reopened,
                    &form.sql("name = 'plan_call' AND model = 'gpt-4o' AND status = 'ERROR'"),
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

/// Test 4: Delete markers act as partial-merge barriers (v1 name='x', v2 delete marker,
/// v3 partial status='ERROR' -> DELETE WHERE name='x' returns 0), and active LWW tombstones
/// hide older copies from DELETE.
#[test]
fn delete_respects_marker_and_active_lww_tombstones() {
    let tid1 = "cccccccccccccccccccccccccccccccc";
    let sid1 = "ccccccccccccccc1";
    let tid2 = "cccccccccccccccccccccccccccccccd";
    let sid2 = "ccccccccccccccc2";

    for layout in StorageLayout::PRIMARY {
        let dir = TempDirGuard::new("marker_barrier");
        {
            let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
            let v1 = parse_span(&format!(
                r#"{{"trace_id":"{tid1}","span_id":"{sid1}","name":"x","status":"OK","start_ns":1700000001000000000,"_version":1}}"#
            ));
            let v2_marker = parse_span(&format!(
                r#"{{"trace_id":"{tid1}","span_id":"{sid1}","start_ns":1700000002000000000,"_version":2,"is_deleted":true}}"#
            ));
            let v3_partial = parse_span(&format!(
                r#"{{"trace_id":"{tid1}","span_id":"{sid1}","status":"ERROR","_version":3}}"#
            ));

            // Second span: tombstoned at v2 (no live successor).
            let t_v1 = parse_span(&format!(
                r#"{{"trace_id":"{tid2}","span_id":"{sid2}","name":"x","status":"ERROR","start_ns":1700000001500000000,"_version":1}}"#
            ));
            let t_v2 = parse_span(&format!(
                r#"{{"trace_id":"{tid2}","span_id":"{sid2}","start_ns":1700000002500000000,"_version":2,"is_deleted":true}}"#
            ));

            match layout {
                StorageLayout::BothInMemtable => {
                    db.ingest_spans(vec![v1, t_v1]).unwrap();
                    db.ingest_spans(vec![v2_marker, t_v2]).unwrap();
                    db.ingest_spans(vec![v3_partial]).unwrap();
                }
                StorageLayout::BothFlushedSeparateSegments => {
                    db.ingest_spans(vec![v1, t_v1]).unwrap();
                    db.flush().unwrap();
                    db.ingest_spans(vec![v2_marker, t_v2]).unwrap();
                    db.flush().unwrap();
                    db.ingest_spans(vec![v3_partial]).unwrap();
                    db.flush().unwrap();
                }
                StorageLayout::FirstFlushedSecondInMemtable => {
                    db.ingest_spans(vec![v1, t_v1]).unwrap();
                    db.flush().unwrap();
                    db.ingest_spans(vec![v2_marker, t_v2]).unwrap();
                    db.flush().unwrap();
                    db.ingest_spans(vec![v3_partial]).unwrap();
                }
                StorageLayout::BothFlushedSameSegment => unreachable!(),
            }

            // Visible rows: only span 1 (with name="" due to v2 marker barrier, status="ERROR").
            assert_eq!(count_spans(&db, None), 1, "layout={layout:?}");
            assert_eq!(
                exec_delete(&db, "DELETE FROM spans WHERE name = 'x'", None),
                0,
                "delete marker at v2 must block v1 name='x' from matching (layout={layout:?})"
            );
            let row = db
                .query(&format!(
                    "SELECT name, status FROM spans WHERE trace_id = '{tid1}' AND span_id = '{sid1}'"
                ))
                .unwrap();
            assert_eq!(row.rows.len(), 1);
            assert_eq!(row.rows[0][0].as_str(), Some(""));
            assert_eq!(row.rows[0][1].as_str(), Some("ERROR"));

            // Span 2 is tombstoned so deleting status='ERROR' deletes ONLY span 1 (count = 1).
            assert_eq!(
                exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None),
                1,
                "tombstoned span 2 must not be counted (layout={layout:?})"
            );
            assert_eq!(count_spans(&db, None), 0);
            db.flush().unwrap();
            let _ = db.compact().unwrap();
        }
        let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
        assert_eq!(count_spans(&reopened, None), 0);
    }
}

/// Tests 3 (RLS) & 5: Tenant isolation when two projects share identical `(trace_id, span_id)`,
/// and RLS policy matching an inherited `user_id` carried only by part 1 of a partial span.
#[test]
fn delete_same_ids_two_tenants_and_rls_inherited_user() {
    let dir = TempDirGuard::new("rls_two_tenants");
    let shared_tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let shared_sid = "aaaaaaaaaaaaaaa1";
    let user_tid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let user_sid = "bbbbbbbbbbbbbbb2";

    {
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
        for (role_name, col, val) in [
            ("role_proj_a", "project_id", "tenant_a"),
            ("role_proj_b", "project_id", "tenant_b"),
            ("role_user_a", "user_id", "u1"),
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

        // Tenant A has OK -> ERROR; Tenant B shares the exact same (trace_id, span_id) with OK.
        let ta_p1 = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","name":"a_step","model":"gpt-4o","input":"tenant a input","status":"OK","start_ns":1700000001000000000,"attributes":{{"project_id":"tenant_a"}}}}"#
        ));
        let tb_ok = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","name":"b_step","model":"gpt-4o","input":"tenant b input","status":"OK","start_ns":1700000001100000000,"attributes":{{"project_id":"tenant_b"}}}}"#
        ));
        // Partial span where only part 1 carries user_id='u1'.
        let ua_p1 = parse_span(&format!(
            r#"{{"trace_id":"{user_tid}","span_id":"{user_sid}","name":"x","model":"gpt-4o","user_id":"u1","status":"OK","start_ns":1700000001200000000}}"#
        ));
        db.ingest_spans(vec![ta_p1, tb_ok, ua_p1]).unwrap();
        db.flush().unwrap();

        let ta_p2 = parse_span(&format!(
            r#"{{"trace_id":"{shared_tid}","span_id":"{shared_sid}","status":"ERROR","attributes":{{"project_id":"tenant_a"}}}}"#
        ));
        let ua_p2 = parse_span(&format!(
            r#"{{"trace_id":"{user_tid}","span_id":"{user_sid}","status":"ERROR"}}"#
        ));
        db.ingest_spans(vec![ta_p2, ua_p2]).unwrap();

        // 1. role_proj_a deleting stale status='OK' -> 0 rows, tenant_a fields intact.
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
        assert_eq!(ta_row.rows[0][3].as_str(), Some("ERROR"));

        // 2. Superuser deleting status='ERROR' for project_id='tenant_a' (or role_proj_a) deletes
        //    BOTH tenant_a copies and leaves tenant_b's identical (trace_id, span_id) untouched!
        assert_eq!(
            exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", Some("role_proj_a")),
            1
        );
        assert_eq!(
            db.query_as_role(
                &format!("SELECT COUNT(*) FROM spans WHERE span_id = '{shared_sid}'"),
                Some("role_proj_a"),
            )
            .unwrap()
            .rows[0][0]
                .as_i64(),
            Some(0)
        );
        let tb_after = db
            .query_as_role(
                &format!("SELECT name, status FROM spans WHERE span_id = '{shared_sid}'"),
                Some("role_proj_b"),
            )
            .unwrap();
        assert_eq!(tb_after.rows.len(), 1);
        assert_eq!(tb_after.rows[0][0].as_str(), Some("b_step"));
        assert_eq!(tb_after.rows[0][1].as_str(), Some("OK"));

        // 3. role_user_a (policy user_id='u1' only on part 1) deleting combined fields:
        assert_eq!(
            exec_delete(&db, "DELETE FROM spans WHERE status = 'OK'", Some("role_user_a")),
            0
        );
        assert_eq!(
            exec_delete(
                &db,
                "ALTER TABLE spans DELETE WHERE status = 'ERROR' AND name = 'x'",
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
    assert_eq!(tb_reopened.rows[0][1].as_str(), Some("OK"));
    assert_eq!(count_spans(&reopened, Some(&format!("span_id = '{user_sid}'"))), 0);
}

/// Test 6: Inside scoped Multi-Raft apply levels 1 and 2, DELETE keeps pre-change per-row
/// behavior so rolling upgrades never diverge; at apply level 3 (`LEVEL_DELETE_BY_VISIBLE_SPAN`)
/// and for standalone calls outside `ApplyLevelScope`, DELETE evaluates predicates on the merged
/// visible span.
#[test]
fn replicated_apply_levels_unchanged_while_standalone_merges() {
    let tid = "ffffffffffffffffffffffffffffffff";
    let sid = "fffffffffffffff1";

    for level in [1u32, 2u32, 3u32] {
        // Case A inside ApplyLevelScope(level):
        // - Levels 1 & 2: only the ERROR copy is deleted, OK remains.
        // - Level 3: merged visible span has status=ERROR, so both copies are deleted (0 rows left).
        let dir_a = TempDirGuard::new(&format!("scope_a_l{level}"));
        let db_a = TrajectDb::open(test_cfg(dir_a.path())).unwrap();
        ingest_two_parts(
            &db_a,
            StorageLayout::BothFlushedSeparateSegments,
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s_l{level}","status":"OK","start_ns":1700000001000000000}}"#
            ))],
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
            ))],
        );
        let deleted = {
            let _scope = ApplyLevelScope::enter(level);
            exec_delete(&db_a, "DELETE FROM spans WHERE status = 'ERROR'", None)
        };
        assert_eq!(deleted, 1, "level={level}");
        if level < 3 {
            assert_eq!(
                count_spans(&db_a, Some("status = 'OK'")),
                1,
                "ApplyLevelScope({level}) must preserve pre-change per-row behavior"
            );
        } else {
            assert_eq!(
                count_spans(&db_a, None),
                0,
                "ApplyLevelScope(3) must delete both parts of matching visible span"
            );
        }

        // Case B inside ApplyLevelScope(level):
        // - Levels 1 & 2: older OK copy is removed per pre-change behavior (answers 1).
        // - Level 3: merged visible span has status=ERROR, so status='OK' answers 0.
        let dir_b = TempDirGuard::new(&format!("scope_b_l{level}"));
        let db_b = TrajectDb::open(test_cfg(dir_b.path())).unwrap();
        ingest_two_parts(
            &db_b,
            StorageLayout::BothFlushedSeparateSegments,
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"s_l{level}","status":"OK","start_ns":1700000001000000000}}"#
            ))],
            vec![parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
            ))],
        );
        let deleted_b = {
            let _scope = ApplyLevelScope::enter(level);
            exec_delete(&db_b, "DELETE FROM spans WHERE status = 'OK'", None)
        };
        if level < 3 {
            assert_eq!(
                deleted_b, 1,
                "ApplyLevelScope({level}) must preserve pre-change per-row Case B behavior"
            );
        } else {
            assert_eq!(
                deleted_b, 0,
                "ApplyLevelScope(3) must answer 0 when visible span status is ERROR"
            );
            assert_eq!(
                count_spans(&db_b, Some("status = 'ERROR'")),
                1,
                "ApplyLevelScope(3) must preserve the span when visible status is ERROR"
            );
        }
    }

    // Outside ApplyLevelScope (single-server default): visible-span semantics apply.
    let dir_standalone = TempDirGuard::new("standalone_merged");
    let db = TrajectDb::open(test_cfg(dir_standalone.path())).unwrap();
    ingest_two_parts(
        &db,
        StorageLayout::BothFlushedSeparateSegments,
        vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"standalone","status":"OK","start_ns":1700000001000000000}}"#
        ))],
        vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"ERROR"}}"#
        ))],
    );
    assert_eq!(exec_delete(&db, "DELETE FROM spans WHERE status = 'OK'", None), 0);
    assert_eq!(exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None), 1);
    assert_eq!(count_spans(&db, None), 0);
}

/// Plain forms (`WHERE user_id = '...'`, `WHERE trace_id = '...'`, and unfiltered
/// `DELETE FROM spans`) MUST keep their existing fast paths and WAL selector tags even when
/// `lww_read_dedup_needed` is true, so WAL followers (with differently compacted segments)
/// and `RESTORE PITR` always replay them accurately. Compound predicates like
/// `trace_id = '...' AND status = '...'` use visible-span selection.
#[test]
fn plain_forms_preserve_wal_selectors_follower_and_pitr_when_lww_active() {
    let root = TempDirGuard::new("plain_forms_pitr");
    let src_dir = root.path().join("src");
    let follower_dir = root.path().join("follower");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&follower_dir).unwrap();

    let mut src_cfg = test_cfg(&src_dir);
    src_cfg.copy_allowed_dir = Some(root.path().to_path_buf());
    let src = TrajectDb::open(src_cfg).unwrap();
    let follower = TrajectDb::open(test_cfg(&follower_dir)).unwrap();

    let tid_dup = "88888888888888888888888888888881";
    let sid_dup = "8888888888888881";
    let tid_user = "88888888888888888888888888888882";
    let sid_user = "8888888888888882";
    let tid_trace = "88888888888888888888888888888883";
    let sid_trace = "8888888888888883";
    let tid_rem = "88888888888888888888888888888884";
    let sid_rem = "8888888888888884";

    // Trigger lww_read_dedup_needed = true by ingesting a re-sent span alongside target spans.
    src.ingest_spans(vec![
        parse_span(&format!(
            r#"{{"trace_id":"{tid_dup}","span_id":"{sid_dup}","name":"dup_span","model":"gpt-4o","status":"OK","user_id":"u_keep","start_ns":1700000001000000000}}"#
        )),
        parse_span(&format!(
            r#"{{"trace_id":"{tid_user}","span_id":"{sid_user}","name":"user_span","status":"OK","user_id":"u_plain_del","start_ns":1700000001100000000}}"#
        )),
        parse_span(&format!(
            r#"{{"trace_id":"{tid_trace}","span_id":"{sid_trace}","name":"trace_span","status":"OK","user_id":"u_other","start_ns":1700000001200000000}}"#
        )),
        parse_span(&format!(
            r#"{{"trace_id":"{tid_rem}","span_id":"{sid_rem}","name":"rem_span","status":"OK","user_id":"u_rem","start_ns":1700000001300000000}}"#
        )),
    ])
    .unwrap();
    src.flush().unwrap();
    // Second copy activates lww_read_dedup_needed = true.
    src.ingest_spans(vec![parse_span(&format!(
        r#"{{"trace_id":"{tid_dup}","span_id":"{sid_dup}","status":"ERROR"}}"#
    ))])
    .unwrap();
    src.flush().unwrap();

    // Sync follower and flush (keeping different compaction state than src).
    let lsn0 = src.wal_last_lsn();
    follower
        .apply_replicated_wal_entries(src.wal_entries_since(0, 10_000).unwrap())
        .unwrap();
    follower.flush().unwrap();

    // Compound predicate (not a plain form!) uses visible-span evaluation:
    assert_eq!(
        exec_delete(
            &src,
            &format!("DELETE FROM spans WHERE trace_id = '{tid_dup}' AND status = 'OK'"),
            None,
        ),
        0
    );
    let dup_check = src
        .query(&format!(
            "SELECT name, model, status FROM spans WHERE trace_id = '{tid_dup}'"
        ))
        .unwrap();
    assert_eq!(dup_check.rows.len(), 1);
    assert_eq!(dup_check.rows[0][0].as_str(), Some("dup_span"));
    assert_eq!(dup_check.rows[0][1].as_str(), Some("gpt-4o"));
    assert_eq!(dup_check.rows[0][2].as_str(), Some("ERROR"));

    // 1. Plain `WHERE user_id = '...'` MUST log DELETE_USER selector (tag 1 or 4), NOT DELETE_ROWS (tag 3).
    let before_uid = src.wal_last_lsn();
    assert_eq!(
        exec_delete(&src, "DELETE FROM spans WHERE user_id = 'u_plain_del'", None),
        1
    );
    let uid_entries: Vec<_> = src
        .wal_entries_since(before_uid, 100)
        .unwrap()
        .into_iter()
        .filter(|e| e.record_type == WalRecordType::SpanDelete)
        .collect();
    assert_eq!(uid_entries.len(), 1, "plain user_id delete must write 1 selector WAL record");
    assert!(
        matches!(uid_entries[0].payload.first().copied(), Some(1 | 4)),
        "plain user_id delete must emit DELETE_USER selector tag, got {:?}",
        uid_entries[0].payload.first()
    );
    let lsn_after_uid = src.wal_last_lsn();

    // 2. Plain `WHERE trace_id = '...'` MUST log DELETE_TRACE selector (tag 2).
    let before_tid = src.wal_last_lsn();
    assert_eq!(
        exec_delete(
            &src,
            &format!("ALTER TABLE spans DELETE WHERE trace_id = '{tid_trace}'"),
            None,
        ),
        1
    );
    let tid_entries: Vec<_> = src
        .wal_entries_since(before_tid, 100)
        .unwrap()
        .into_iter()
        .filter(|e| e.record_type == WalRecordType::SpanDelete)
        .collect();
    assert_eq!(tid_entries.len(), 1, "plain trace_id delete must write 1 selector WAL record");
    assert_eq!(
        tid_entries[0].payload.first().copied(),
        Some(2),
        "plain trace_id delete must emit DELETE_TRACE selector tag"
    );
    let lsn_after_tid = src.wal_last_lsn();

    // Apply both selector deletes to follower and verify PITR at lsn_after_tid!
    follower
        .apply_replicated_wal_entries(src.wal_entries_since(lsn0, 10_000).unwrap())
        .unwrap();
    assert_eq!(count_spans(&follower, Some("user_id = 'u_plain_del'")), 0);
    assert_eq!(
        count_spans(&follower, Some(&format!("trace_id = '{tid_trace}'"))),
        0
    );
    assert_eq!(count_spans(&follower, None), 2);

    let pitr_uid_dir = root.path().join("pitr_uid");
    src.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        pitr_uid_dir.display(),
        lsn_after_uid
    ))
    .expect("PITR after plain user_id delete must succeed");
    let pitr_uid = TrajectDb::open(test_cfg(&pitr_uid_dir)).unwrap();
    assert_eq!(count_spans(&pitr_uid, Some("user_id = 'u_plain_del'")), 0);
    assert_eq!(
        count_spans(&pitr_uid, Some(&format!("trace_id = '{tid_trace}'"))),
        1
    );
    assert_eq!(count_spans(&pitr_uid, None), 3);

    let pitr_tid_dir = root.path().join("pitr_tid");
    src.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        pitr_tid_dir.display(),
        lsn_after_tid
    ))
    .expect("PITR after plain trace_id delete must succeed");
    let pitr_tid = TrajectDb::open(test_cfg(&pitr_tid_dir)).unwrap();
    assert_eq!(count_spans(&pitr_tid, Some("user_id = 'u_plain_del'")), 0);
    assert_eq!(
        count_spans(&pitr_tid, Some(&format!("trace_id = '{tid_trace}'"))),
        0
    );
    assert_eq!(count_spans(&pitr_tid, None), 2);

    // 3. Unfiltered `DELETE FROM spans` MUST log DELETE_ALL selector (single byte [0]).
    let before_all = src.wal_last_lsn();
    src.query("DELETE FROM spans").unwrap();
    let all_entries: Vec<_> = src
        .wal_entries_since(before_all, 100)
        .unwrap()
        .into_iter()
        .filter(|e| e.record_type == WalRecordType::SpanDelete)
        .collect();
    assert_eq!(all_entries.len(), 1, "unfiltered DELETE must write 1 selector WAL record");
    assert_eq!(
        all_entries[0].payload,
        vec![0u8],
        "unfiltered DELETE must emit DELETE_ALL ([0]) selector"
    );
    let lsn_after_all = src.wal_last_lsn();

    follower
        .apply_replicated_wal_entries(src.wal_entries_since(lsn_after_tid, 10_000).unwrap())
        .unwrap();
    assert_eq!(count_spans(&follower, None), 0);

    let pitr_all_dir = root.path().join("pitr_all");
    src.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {}",
        src_dir.display(),
        pitr_all_dir.display(),
        lsn_after_all
    ))
    .expect("PITR after unfiltered DELETE FROM spans must succeed");
    let pitr_all = TrajectDb::open(test_cfg(&pitr_all_dir)).unwrap();
    assert_eq!(count_spans(&pitr_all, None), 0);
}

/// Bounded memory proof: with 200,000 distinct spans plus a small set of duplicated spans,
/// the two bit tables keep the multi-occurrence buffered row count tiny while still accurately
/// applying visible-span Case A and Case B semantics.
#[test]
fn delete_spans_lww_200k_distinct_spans_keeps_buffered_rows_small() {
    let dir = TempDirGuard::new("200k_bounded");
    let db = TrajectDb::open(test_cfg(dir.path())).unwrap();

    let total_unique = 200_000usize;
    let batch_size = 50_000usize;
    let mut seq = 1u64;
    for batch_idx in 0..(total_unique / batch_size) {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            let mut tid_bytes = [0u8; 16];
            tid_bytes[..8].copy_from_slice(&seq.to_le_bytes());
            tid_bytes[8..16].copy_from_slice(&(batch_idx as u64 + 1).to_le_bytes());
            let mut sid_bytes = [0u8; 8];
            sid_bytes.copy_from_slice(&seq.to_le_bytes());
            let is_err = seq.is_multiple_of(50_000); // 4 unique ERROR spans across 200,000
            let sp = Span {
                trace_id: TraceId(tid_bytes),
                span_id: SpanId(sid_bytes),
                name: "bulk_span".into(),
                kind: SpanKind::Llm,
                status: if is_err { SpanStatus::Error } else { SpanStatus::Ok },
                start_ns: 1_700_000_000_000_000_000 + seq,
                end_ns: 1_700_000_000_000_000_100 + seq,
                ..Span::default()
            };
            batch.push(sp);
            seq += 1;
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // Add 2 duplicated spans (Case A: OK -> ERROR, Case B: full OK -> partial ERROR)
    // to activate lww_read_dedup_needed and verify both cases at 200k scale.
    let tid_a = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let sid_a = "a1a1a1a1a1a1a1a1";
    let tid_b = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    let sid_b = "b2b2b2b2b2b2b2b2";
    db.ingest_spans(vec![
        parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","name":"dup_case_a","status":"OK","start_ns":1700000005000000001}}"#
        )),
        parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","name":"dup_case_b","model":"gpt-4o","input":"keep me","status":"OK","start_ns":1700000005000000002}}"#
        )),
    ])
    .unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![
        parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","name":"dup_case_a","status":"ERROR","start_ns":1700000005000000003}}"#
        )),
        parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","status":"ERROR"}}"#
        )),
    ])
    .unwrap();

    // Case B check across 200k spans: stale status='OK' on dup_case_b must delete 0.
    let del_case_b = exec_delete(
        &db,
        &format!("DELETE FROM spans WHERE trace_id = '{tid_b}' AND status = 'OK'"),
        None,
    );
    assert_eq!(del_case_b, 0);
    let buffered_b = db.last_visible_delete_buffered_rows_for_test();
    assert!(
        buffered_b < 200,
        "two-bit-table prefilter must buffer only repeated rows out of 200k spans, buffered={buffered_b}"
    );

    // General WHERE status = 'ERROR' deletes the 4 unique ERROR spans + dup_case_a + dup_case_b = 6.
    let del_err = exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None);
    assert_eq!(del_err, 6);
    let buffered_err = db.last_visible_delete_buffered_rows_for_test();
    assert!(
        buffered_err < 200,
        "two-bit-table prefilter must keep buffered multi-occurrence rows tiny at 200k scale, buffered={buffered_err}"
    );
    assert_eq!(count_spans(&db, Some("status = 'ERROR'")), 0);
    assert_eq!(count_spans(&db, Some(&format!("span_id = '{sid_a}'"))), 0);
    assert_eq!(count_spans(&db, Some(&format!("span_id = '{sid_b}'"))), 0);
    assert_eq!(count_spans(&db, None), (total_unique - 4) as i64);
}

/// Hydrated offloaded partial payload predicates resolve against the merged visible span.
#[test]
fn delete_spans_lww_hydrated_partial_payload() {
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
        // Merged span carries both the inherited offloaded payload and updated status='ERROR'.
        assert_eq!(
            exec_delete(
                &db,
                "DELETE FROM spans WHERE input_text LIKE '%offloaded_needle_98765%' AND status = 'ERROR'",
                None,
            ),
            1
        );
        assert_eq!(count_spans(&db, Some(&format!("span_id = '{sid}'"))), 0);
    }
    let reopened = TrajectDb::open(test_cfg(dir.path())).unwrap();
    assert_eq!(count_spans(&reopened, Some(&format!("span_id = '{sid}'"))), 0);
}

fn count_segment_files(data_dir: &Path) -> usize {
    let seg_dir = data_dir.join("segments");
    let Ok(rd) = fs::read_dir(&seg_dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tseg"))
        .count()
}

/// Deleting with `is_deleted`, flushing the span and delete row separately so `VACUUM` merges
/// them away completely (0 stored rows), resending the same span without `_version`, and running
/// `DELETE` either AFTER or BEFORE a second `VACUUM` leaves 0 visible rows both immediately and
/// after another `VACUUM`. Also verifies multi-part cleanup under a stored delete mark when a
/// newer partial span without a name stays visible.
#[test]
fn delete_spans_lww_is_deleted_vacuum_reinsert_before_and_after_second_vacuum() {
    let tid = "78787878787878787878787878787878";
    let sid = "7878787878787871";
    let other_tid = "79797979797979797979797979797979";
    let other_sid = "7979797979797971";
    let extra_tid = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";
    let extra_sid = "7a7a7a7a7a7a7a71";

    // Case 1: DELETE runs AFTER the second VACUUM.
    {
        let dir = TempDirGuard::new("tomb_vac_delete_after");
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();

        let v1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"phoenix","status":"OK","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let del = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
        ));
        // Flush span and delete row separately into two segment files so VACUUM compacts them.
        db.ingest_spans(vec![v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![del]).unwrap();
        db.flush().unwrap();
        assert_eq!(count_segment_files(dir.path()), 2);

        db.query("VACUUM").unwrap();
        assert_eq!(count_spans(&db, None), 0);
        assert_eq!(
            count_segment_files(dir.path()),
            0,
            "first VACUUM must compact away both segments, leaving 0 stored rows"
        );

        // Resend the span without `_version`, flush one unrelated span, then run second VACUUM.
        let resent = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"phoenix","status":"OK","start_ns":1700000001200000000}}"#
        ));
        let other = parse_span(&format!(
            r#"{{"trace_id":"{other_tid}","span_id":"{other_sid}","name":"other","status":"OK","start_ns":1700000001300000000}}"#
        ));
        db.ingest_spans(vec![resent]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![other]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();

        assert_eq!(
            count_spans(&db, Some("name = 'phoenix'")),
            0,
            "second VACUUM must drop phoenix against the active LWW delete mark"
        );
        let deleted = exec_delete(&db, "DELETE FROM spans WHERE name = 'phoenix'", None);
        assert_eq!(
            deleted, 0,
            "DELETE must report 0 after second VACUUM removed phoenix"
        );
        assert_eq!(count_spans(&db, Some("name = 'phoenix'")), 0);

        // One more VACUUM (with a second segment so compaction runs) must keep phoenix absent.
        let extra = parse_span(&format!(
            r#"{{"trace_id":"{extra_tid}","span_id":"{extra_sid}","name":"extra","status":"OK","start_ns":1700000001400000000}}"#
        ));
        db.ingest_spans(vec![extra]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();
        assert_eq!(count_spans(&db, Some("name = 'phoenix'")), 0);
    }

    // Case 2: DELETE runs BEFORE the second VACUUM while phoenix is hidden solely by the stored
    // durable LWW delete mark (0 inline `is_deleted` rows exist anywhere).
    {
        let dir = TempDirGuard::new("tomb_vac_delete_before");
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();

        let v1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"phoenix","status":"OK","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let del = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
        ));
        db.ingest_spans(vec![v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![del]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();
        assert_eq!(count_segment_files(dir.path()), 0);

        let resent = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"phoenix","status":"OK","start_ns":1700000001200000000}}"#
        ));
        let other = parse_span(&format!(
            r#"{{"trace_id":"{other_tid}","span_id":"{other_sid}","name":"other","status":"OK","start_ns":1700000001300000000}}"#
        ));
        db.ingest_spans(vec![resent]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![other]).unwrap();
        db.flush().unwrap();

        assert_eq!(
            count_spans(&db, Some("name = 'phoenix'")),
            0,
            "phoenix must be hidden solely by the stored LWW delete mark before second VACUUM"
        );
        let deleted = exec_delete(&db, "DELETE FROM spans WHERE name = 'phoenix'", None);
        assert_eq!(deleted, 0, "hidden row removal must report 0 visible spans deleted");
        assert_eq!(count_spans(&db, Some("name = 'phoenix'")), 0);

        // Second VACUUM must NOT bring phoenix back, nor a third VACUUM.
        db.query("VACUUM").unwrap();
        assert_eq!(count_spans(&db, Some("name = 'phoenix'")), 0);
        let extra = parse_span(&format!(
            r#"{{"trace_id":"{extra_tid}","span_id":"{extra_sid}","name":"extra","status":"OK","start_ns":1700000001400000000}}"#
        ));
        db.ingest_spans(vec![extra]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();
        assert_eq!(count_spans(&db, Some("name = 'phoenix'")), 0);
        assert_eq!(count_spans(&db, Some("name = 'other'")), 1);
    }

    // Case 3: Stored durable LWW delete mark (0 stored rows after first VACUUM) separates TWO
    // older parts (`v0` carrying `model='old_model'`, `v1` carrying `name='old_barrier'`) from a
    // newer partial row (`v3`, `status='ERROR'`, NO `name` field).
    // - The delete mark prevents `v3` from inheriting `old_barrier` or `old_model`.
    // - `DELETE WHERE name = 'old_barrier'` reports 0, removes BOTH older parts (`v0` and `v1`,
    //   all rows `<= tv=2`), and keeps `v3` untouched so even after VACUUM neither old part returns.
    {
        let dir = TempDirGuard::new("tomb_stored_barrier_multi");
        let db = TrajectDb::open(test_cfg(dir.path())).unwrap();
        let m_tid = "80808080808080808080808080808080";
        let m_sid = "8080808080808081";

        let m_seed = parse_span(&format!(
            r#"{{"trace_id":"{m_tid}","span_id":"{m_sid}","name":"seed","status":"OK","start_ns":1700000000900000000,"_version":1}}"#
        ));
        let m_del = parse_span(&format!(
            r#"{{"trace_id":"{m_tid}","span_id":"{m_sid}","start_ns":1700000001000000000,"_version":2,"is_deleted":true}}"#
        ));
        db.ingest_spans(vec![m_seed]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![m_del]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();
        assert_eq!(count_segment_files(dir.path()), 0);

        let m_v0 = parse_span(&format!(
            r#"{{"trace_id":"{m_tid}","span_id":"{m_sid}","name":"old_part_a","model":"old_model","status":"OK","start_ns":1700000001100000000}}"#
        ));
        let m_v1 = parse_span(&format!(
            r#"{{"trace_id":"{m_tid}","span_id":"{m_sid}","name":"old_barrier","status":"OK","start_ns":1700000001150000000,"_version":1}}"#
        ));
        // Newer partial span above the delete mark with NO `name` field.
        let m_v3 = parse_span(&format!(
            r#"{{"trace_id":"{m_tid}","span_id":"{m_sid}","status":"ERROR","start_ns":1700000001200000000,"_version":3}}"#
        ));
        db.ingest_spans(vec![m_v0]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![m_v1]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![m_v3]).unwrap();
        db.flush().unwrap();

        assert_eq!(count_spans(&db, Some("name = 'old_barrier'")), 0);
        assert_eq!(count_spans(&db, Some("name = 'old_part_a'")), 0);
        let live_before = db
            .query(&format!(
                "SELECT name, model, status FROM spans WHERE span_id = '{m_sid}'"
            ))
            .unwrap();
        assert_eq!(live_before.rows.len(), 1);
        assert_ne!(live_before.rows[0][0].as_str(), Some("old_barrier"));
        assert_ne!(live_before.rows[0][0].as_str(), Some("old_part_a"));
        assert_ne!(live_before.rows[0][1].as_str(), Some("old_model"));
        assert_eq!(live_before.rows[0][2].as_str(), Some("ERROR"));

        // Matching `v1` removes ALL rows at or below tv=2 (both `v0` and `v1`), keeps `v3`, reports 0.
        let del_old = exec_delete(&db, "DELETE FROM spans WHERE name = 'old_barrier'", None);
        assert_eq!(del_old, 0);

        let other = parse_span(&format!(
            r#"{{"trace_id":"{other_tid}","span_id":"{other_sid}","name":"other","status":"OK","start_ns":1700000001300000000}}"#
        ));
        db.ingest_spans(vec![other]).unwrap();
        db.flush().unwrap();
        db.query("VACUUM").unwrap();

        let live_after = db
            .query(&format!(
                "SELECT name, model, status FROM spans WHERE span_id = '{m_sid}'"
            ))
            .unwrap();
        assert_eq!(live_after.rows.len(), 1);
        assert_ne!(live_after.rows[0][0].as_str(), Some("old_barrier"));
        assert_ne!(live_after.rows[0][0].as_str(), Some("old_part_a"));
        assert_ne!(live_after.rows[0][1].as_str(), Some("old_model"));
        assert_eq!(live_after.rows[0][2].as_str(), Some("ERROR"));
    }
}


#[test]
fn e2e_delete_spans_lww_merged_hidden_cleanup_preserves_delete_mark_for_follower() {
    let leader_dir = TempDirGuard::new("hidden_mark_leader");
    let follower_dir = TempDirGuard::new("hidden_mark_follower");
    let tid = "91919191919191919191919191919191";
    let sid = "9191919191919191";

    let query = format!(
        "SELECT name, model, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    );

    {
        let leader = TrajectDb::open(test_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_cfg(follower_dir.path())).unwrap();

        // Span in two parts, flushed separately on the first server.
        let part1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"x","status":"OK","start_ns":1700000001000000000}}"#
        ));
        let part2 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","model":"old_model","start_ns":1700000001050000000}}"#
        ));
        leader.ingest_spans(vec![part1]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![part2]).unwrap();
        leader.flush().unwrap();

        // Replicate both parts to follower and flush follower without running VACUUM on follower.
        let entries_1 = leader.wal_entries_since(0, 10_000).unwrap();
        let lsn_1 = entries_1.last().map_or(0, |e| e.lsn);
        follower.apply_replicated_wal_entries(entries_1).unwrap();
        follower.flush().unwrap();

        // VACUUM ONLY on the first server so leader compacts part1 + part2 into one combined row
        // whose row hash does not match the two separate parts retained on follower.
        leader.query("VACUUM").unwrap();

        // Ingest `is_deleted` with version 2 and a new part with version 3 without a `name`.
        let del_v2 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","start_ns":1700000001100000000,"_version":2,"is_deleted":true}}"#
        ));
        let part_v3 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"v3_out","status":"ERROR","start_ns":1700000001200000000,"_version":3}}"#
        ));
        leader.ingest_spans(vec![del_v2]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![part_v3]).unwrap();
        leader.flush().unwrap();

        let entries_2 = leader.wal_entries_since(lsn_1, 10_000).unwrap();
        let lsn_2 = entries_2.last().map_or(lsn_1, |e| e.lsn);
        follower.apply_replicated_wal_entries(entries_2).unwrap();
        follower.flush().unwrap();

        // Hidden-row cleanup on `name = 'x'` must remove the compacted older row on leader while
        // preserving the v2 delete mark itself so the follower keeps part1/part2 hidden.
        let deleted = exec_delete(&leader, "DELETE FROM spans WHERE name = 'x'", None);
        assert_eq!(deleted, 0);

        let entries_3 = leader.wal_entries_since(lsn_2, 10_000).unwrap();
        follower.apply_replicated_wal_entries(entries_3).unwrap();

        for (label, db) in [("leader", &leader), ("follower_live", &follower)] {
            let rows = db.query(&query).unwrap().rows;
            assert_eq!(rows.len(), 1, "{label} must keep v3 visible");
            assert_eq!(
                rows[0][0].as_str(),
                Some(""),
                "{label} must keep v3 without deleted name 'x': {:?}",
                rows[0]
            );
            assert_eq!(
                rows[0][1].as_str(),
                Some(""),
                "{label} must keep older model hidden: {:?}",
                rows[0]
            );
            assert_eq!(rows[0][2].as_str(), Some("v3_out"));
            assert_eq!(rows[0][3].as_str(), Some("ERROR"));
        }
    }

    // Reopening the follower from disk (and after VACUUM) must continue showing v3 without a name.
    {
        let reopened_follower = TrajectDb::open(test_cfg(follower_dir.path())).unwrap();
        let rows = reopened_follower.query(&query).unwrap().rows;
        assert_eq!(rows.len(), 1, "reopened follower must keep v3 visible");
        assert_eq!(
            rows[0][0].as_str(),
            Some(""),
            "reopened follower must keep v3 without deleted name 'x': {:?}",
            rows[0]
        );
        assert_eq!(
            rows[0][1].as_str(),
            Some(""),
            "reopened follower must keep older model hidden: {:?}",
            rows[0]
        );
        assert_eq!(rows[0][2].as_str(), Some("v3_out"));
        assert_eq!(rows[0][3].as_str(), Some("ERROR"));

        reopened_follower.query("VACUUM").unwrap();
        let after_vac = reopened_follower.query(&query).unwrap().rows;
        assert_eq!(after_vac.len(), 1);
        assert_eq!(after_vac[0][0].as_str(), Some(""));
        assert_eq!(after_vac[0][1].as_str(), Some(""));
        assert_eq!(after_vac[0][2].as_str(), Some("v3_out"));
        assert_eq!(after_vac[0][3].as_str(), Some("ERROR"));
    }

    // When the visible span itself matches (`status = 'ERROR'`), all its rows go including the mark.
    {
        let leader = TrajectDb::open(test_cfg(leader_dir.path())).unwrap();
        let deleted = exec_delete(&leader, "DELETE FROM spans WHERE status = 'ERROR'", None);
        assert_eq!(deleted, 1);
        assert_eq!(count_spans(&leader, None), 0);
    }
}

/// Verify that general `DELETE FROM spans WHERE ...` orders segments by write order
/// (`in_write_order_or_id()`), matching `SELECT`, when `VACUUM` rewrites an older full
/// segment (>= 131,072 rows) to a higher `segment_id` while preserving its lower `max_lsn`.
#[test]
fn delete_spans_uses_write_order_after_partial_vacuum_reclaim() {
    let dir = TempDirGuard::new("write_order_vacuum_reclaim");
    let tid_x = TraceId::new_random();
    let sid_x = SpanId::new_random();
    let tid_d = TraceId::new_random();
    let sid_d = SpanId::new_random();

    let db = TrajectDb::open(test_cfg(dir.path())).unwrap();

    // File 1: >= 131,072 rows containing span X (ERROR), victim trace D, and filler spans (OK).
    let mut file1_spans = Vec::with_capacity(131_072);
    file1_spans.push(Span {
        trace_id: tid_x,
        span_id: sid_x,
        name: "span_x".to_string(),
        status: SpanStatus::Error,
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_002_000_000_000,
        ..Span::default()
    });
    file1_spans.push(Span {
        trace_id: tid_d,
        span_id: sid_d,
        name: "trace_d".to_string(),
        status: SpanStatus::Ok,
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_002_000_000_000,
        ..Span::default()
    });

    for i in 0u64..131_070 {
        let mut t_bytes = [0u8; 16];
        t_bytes[0..8].copy_from_slice(&(i + 100).to_le_bytes());
        t_bytes[8..16].copy_from_slice(&0x55aa_1234_5678_9abcu64.to_le_bytes());
        let mut s_bytes = [0u8; 8];
        s_bytes.copy_from_slice(&(i + 100).to_le_bytes());
        file1_spans.push(Span {
            trace_id: TraceId(t_bytes),
            span_id: SpanId(s_bytes),
            name: "filler".to_string(),
            status: SpanStatus::Ok,
            start_ns: 1_700_000_001_000_000_000,
            end_ns: 1_700_000_002_000_000_000,
            ..Span::default()
        });
    }
    db.ingest_spans(file1_spans).unwrap();
    db.flush().unwrap();

    // File 2 (higher LSN): newer copy of span X with status = OK.
    let x_new = Span {
        trace_id: tid_x,
        span_id: sid_x,
        name: "span_x".to_string(),
        status: SpanStatus::Ok,
        start_ns: 1_700_000_003_000_000_000,
        end_ns: 1_700_000_004_000_000_000,
        ..Span::default()
    };
    db.ingest_spans(vec![x_new]).unwrap();
    db.flush().unwrap();

    // Soft-delete trace D in file 1, then VACUUM so file 1 is rewritten alone with a higher
    // segment_id while keeping its original lower max_lsn.
    let del_d = exec_delete(
        &db,
        &format!("DELETE FROM spans WHERE trace_id = '{}'", tid_d.to_hex()),
        None,
    );
    assert_eq!(del_d, 1, "DELETE by trace_id must remove trace D");
    db.query("VACUUM").unwrap();

    // Confirm segment_id vs max_lsn inversion occurred: the older LSN segment now has a higher
    // segment_id than the newer LSN segment.
    {
        let store =
            trajectdb::storage::columnar_seg::ColumnarStore::open(dir.path().join("segments"))
                .unwrap();
        assert_eq!(
            store.segments.len(),
            2,
            "expected 2 segments after partial VACUUM reclaim, got {}",
            store.segments.len()
        );
        let older_lsn_seg = store
            .segments
            .iter()
            .min_by_key(|s| s.zonemap.max_lsn)
            .unwrap();
        let newer_lsn_seg = store
            .segments
            .iter()
            .max_by_key(|s| s.zonemap.max_lsn)
            .unwrap();
        assert!(
            older_lsn_seg.zonemap.max_lsn < newer_lsn_seg.zonemap.max_lsn,
            "expected distinct max_lsn across the two segments"
        );
        assert!(
            older_lsn_seg.zonemap.segment_id > newer_lsn_seg.zonemap.segment_id,
            "rewritten older segment must have higher segment_id ({}) than newer segment ({})",
            older_lsn_seg.zonemap.segment_id,
            newer_lsn_seg.zonemap.segment_id
        );
    }

    let select_x = format!(
        "SELECT status FROM spans WHERE trace_id = '{}' AND span_id = '{}'",
        tid_x.to_hex(),
        sid_x.to_hex()
    );
    let before = db.query(&select_x).unwrap().rows;
    assert_eq!(before.len(), 1);
    assert_eq!(before[0][0].as_str(), Some("OK"));

    // General DELETE on status = ERROR must use write order, match 0 rows, and leave span X as OK.
    let deleted_err = exec_delete(&db, "DELETE FROM spans WHERE status = 'ERROR'", None);
    assert_eq!(
        deleted_err, 0,
        "DELETE WHERE status = ERROR must not delete span X whose visible status is OK"
    );

    let after = db.query(&select_x).unwrap().rows;
    assert_eq!(
        after.len(),
        1,
        "span X must still be visible after DELETE WHERE status = ERROR"
    );
    assert_eq!(after[0][0].as_str(), Some("OK"));
}


fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst dir");
    for entry in fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).expect("copy file");
        }
    }
}

/// Visible-span DELETE spanning multiple WAL frames must keep all stored copies of each
/// span in the same WAL delete frame so replaying only the first frame after a crash and
/// re-applying the DELETE leaves zero orphaned part-two rows. Level-2 replicated apply
/// keeps its per-row semantics (leaving all 9,000 part-two rows untouched).
#[test]
fn delete_spans_lww_9000_two_part_spans_first_wal_frame_crash_replay_keeps_copies_together() {
    let src_dir = TempDirGuard::new("keep_copies_src");
    let copy_dir = TempDirGuard::new("keep_copies_crash_copy");
    let level2_dir = TempDirGuard::new("keep_copies_level2");

    const NUM_SPANS: u64 = 9_000;
    const DELETE_ROW_BYTES: usize = 24 + 32;
    const DELETE_FRAME_ROWS: usize = 8_192;

    let part1_tmpl = parse_span(
        r#"{"trace_id":"11111111111111111111111111111111","span_id":"1111111111111111","name":"chat","start_ns":1700000001000000000}"#,
    );
    let part2_tmpl = parse_span(
        r#"{"trace_id":"11111111111111111111111111111111","span_id":"1111111111111111","output":"4","status":"OK"}"#,
    );
    let mut part1_spans = Vec::with_capacity(NUM_SPANS as usize);
    let mut part2_spans = Vec::with_capacity(NUM_SPANS as usize);
    for i in 1..=NUM_SPANS {
        let mut t_bytes = [0u8; 16];
        t_bytes[..8].copy_from_slice(&i.to_be_bytes());
        t_bytes[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        let trace_id = TraceId(t_bytes);
        let span_id = SpanId(i.to_be_bytes());
        let mut p1 = part1_tmpl.clone();
        p1.trace_id = trace_id;
        p1.span_id = span_id;
        part1_spans.push(p1);
        let mut p2 = part2_tmpl.clone();
        p2.trace_id = trace_id;
        p2.span_id = span_id;
        part2_spans.push(p2);
    }

    let before_delete_lsn;
    {
        let db = TrajectDb::open(test_cfg(src_dir.path())).unwrap();
        db.ingest_spans(part1_spans).unwrap();
        db.flush().unwrap();
        db.ingest_spans(part2_spans).unwrap();
        db.flush().unwrap();
        assert_eq!(count_spans(&db, None), NUM_SPANS as i64);
        before_delete_lsn = db.wal_last_lsn();
    }

    // Snapshot untouched copies before running DELETE.
    copy_dir_recursive(src_dir.path(), copy_dir.path());
    copy_dir_recursive(src_dir.path(), level2_dir.path());

    // Run visible-span DELETE on src_dir and collect its WAL SpanDelete frames.
    let first_frame;
    {
        let db = TrajectDb::open(test_cfg(src_dir.path())).unwrap();
        let deleted = exec_delete(&db, "DELETE FROM spans WHERE name = 'chat'", None);
        assert_eq!(deleted, NUM_SPANS as i64);
        assert_eq!(count_spans(&db, None), 0);

        let frames: Vec<_> = db
            .wal_entries_since(before_delete_lsn, 100)
            .unwrap()
            .into_iter()
            .filter(|e| e.record_type == WalRecordType::SpanDelete)
            .collect();
        // 9,000 two-part spans = 18,000 physical rows -> 8,192 + 8,192 + 1,616 = 3 frames.
        assert_eq!(frames.len(), 3, "expected 3 WAL SpanDelete frames");

        let mut seen_ids = std::collections::HashMap::<[u8; 24], usize>::new();
        let mut total_rows = 0usize;
        for (frame_idx, frame) in frames.iter().enumerate() {
            let len = frame.payload.len();
            assert!(len > 1, "frame {frame_idx} must not be empty");
            assert_eq!((len - 1) % DELETE_ROW_BYTES, 0);
            let n_rows = (len - 1) / DELETE_ROW_BYTES;
            assert!(n_rows <= DELETE_FRAME_ROWS);
            total_rows += n_rows;
            for row in frame.payload[1..].as_chunks::<DELETE_ROW_BYTES>().0 {
                let mut id = [0u8; 24];
                id.copy_from_slice(&row[..24]);
                if let Some(&prev) = seen_ids.get(&id) {
                    assert_eq!(
                        prev, frame_idx,
                        "copies of a span must stay in the same WAL frame (saw {prev} and {frame_idx})"
                    );
                } else {
                    seen_ids.insert(id, frame_idx);
                }
            }
        }
        assert_eq!(total_rows, (NUM_SPANS * 2) as usize);
        assert_eq!(seen_ids.len(), NUM_SPANS as usize);
        first_frame = frames[0].clone();
    }

    // Deliver ONLY the first WAL SpanDelete frame to the untouched copy, simulating a crash
    // between frame 0 and frame 1.
    {
        let (mut wal, _, _) = WriteAheadLog::open(
            copy_dir.path().join("wal"),
            64 * 1024 * 1024,
            SyncMode::Always,
        )
        .unwrap();
        wal.fast_forward_lsn(before_delete_lsn);
        let lsn = wal
            .append(WalRecordType::SpanDelete, &first_frame.payload)
            .unwrap();
        assert_eq!(lsn, first_frame.lsn);
    }

    // Reopen the untouched copy: startup replay applies only frame 0 (4,096 complete spans),
    // leaving 4,904 complete spans and zero orphaned part-two rows.
    {
        let db = TrajectDb::open(test_cfg(copy_dir.path())).unwrap();
        let remaining = (NUM_SPANS - 4_096) as i64;
        let orphaned = db
            .query("SELECT span_id FROM spans WHERE name != 'chat'")
            .unwrap()
            .rows
            .len();
        assert_eq!(
            orphaned, 0,
            "replaying frame 0 must not orphan any part-two rows"
        );
        assert_eq!(count_spans(&db, None), remaining);
        // Verify segment-level symmetry too: frame 0 removed 4,096 part-one rows AND
        // 4,096 part-two rows (0 skew between the two flushed segments).
        {
            let store = trajectdb::storage::columnar_seg::ColumnarStore::open(
                copy_dir.path().join("segments"),
            )
            .unwrap();
            assert_eq!(store.segments.len(), 2);
            for seg in &store.segments {
                assert_eq!(
                    seg.live_row_count(),
                    remaining as u64,
                    "both part-1 and part-2 segments must keep exactly {remaining} live rows after frame 0"
                );
            }
        }

        // Re-applying the DELETE must remove all remaining spans with zero part-two survivors.
        let deleted_retry = exec_delete(&db, "DELETE FROM spans WHERE name = 'chat'", None);
        assert_eq!(deleted_retry, remaining);
        assert_eq!(count_spans(&db, None), 0);
    }

    // Reopen once more and also verify zero live physical rows remain in segments.
    {
        let db = TrajectDb::open(test_cfg(copy_dir.path())).unwrap();
        assert_eq!(count_spans(&db, None), 0);
        let store =
            trajectdb::storage::columnar_seg::ColumnarStore::open(copy_dir.path().join("segments"))
                .unwrap();
        let live_physical: u64 = store.segments.iter().map(|s| s.live_row_count()).sum();
        assert_eq!(live_physical, 0, "no physical part-two rows may survive");
    }

    // Level 2 keeps per-row evaluation: DELETE WHERE name = 'chat' removes only the 9,000
    // part-one rows and leaves all 9,000 part-two rows untouched.
    {
        let db = TrajectDb::open(test_cfg(level2_dir.path())).unwrap();
        let deleted_l2 = {
            let _l2 = ApplyLevelScope::enter(2);
            exec_delete(&db, "DELETE FROM spans WHERE name = 'chat'", None)
        };
        assert_eq!(deleted_l2, NUM_SPANS as i64);
        assert_eq!(count_spans(&db, None), NUM_SPANS as i64);
        assert_eq!(
            count_spans(&db, Some("output_text = '4' AND status = 'OK'")),
            NUM_SPANS as i64
        );
    }
}
