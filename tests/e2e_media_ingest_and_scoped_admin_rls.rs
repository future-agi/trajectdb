//! Integration tests verifying tenant policy scoping on media ingest endpoints
//! (`POST /api/v1/media`, `POST /api/v1/media/image`) and policy-bound delegated admin roles
//! across HTTP, engine helpers, materialized views, and ClickHouse Native TCP dictionary writes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_media_admin_rls_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(tid: TraceId, project_id: &str, name: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("project_id".into(), JsonValue::String(project_id.into()));
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        parent_span_id: None,
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: now_unix_nanos(),
        end_ns: now_unix_nanos() + 1_000_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn http_call(
    db: &TrajectDb,
    method: &str,
    path: &str,
    query: &str,
    api_key: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> HttpResponse {
    let mut headers = HashMap::new();
    headers.insert("authorization".into(), format!("Bearer {api_key}"));
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), (*v).into());
    }
    let req = HttpRequest {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers,
        body: body.as_bytes().to_vec(),
    };
    handle_request(db, &req)
}

fn create_role_with_project_policy(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    can_admin: bool,
    table_name: &str,
    project_id: &str,
) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write: true,
        can_admin,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key(role_name, Some(api_key)).unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        table_name: table_name.into(),
        role_name: role_name.into(),
        filter_column: "project_id".into(),
        filter_value: project_id.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

#[test]
fn media_ingest_enforces_table_acl_rls_trace_ownership_and_asset_overwrite() {
    let dir = TempDirGuard::new("media_ingest");
    let su_key = "su-media-key-0123456789";
    let ta_key = "ta-media-key-0123456789";
    let tb_key = "tb-media-key-0123456789";
    let spans_only_key = "spans-only-key-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    create_role_with_project_policy(&db, "tenant_a", ta_key, false, "*", "proj_a");
    create_role_with_project_policy(&db, "tenant_b", tb_key, false, "*", "proj_b");

    // Role with write grant only on `spans` (no write grant on `media_assets`).
    db.query("CREATE ROLE spans_only API_KEY 'spans-only-key-0123456789'")
        .unwrap();
    db.query("GRANT WRITE ON spans TO spans_only").unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_spans_only".into(),
        table_name: "spans".into(),
        role_name: "spans_only".into(),
        filter_column: "project_id".into(),
        filter_value: "proj_a".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let trace_a = TraceId::new_random();
    let trace_b = TraceId::new_random();
    let trace_media_only = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(trace_a, "proj_a", "a-span"),
        make_span(trace_b, "proj_b", "b-span"),
    ])
    .unwrap();

    // 1. Role without `media_assets` write grant is denied (403).
    let no_grant_body = format!(
        r#"{{"asset_id":"a0","trace_id":"{}","data_text":"hello"}}"#,
        trace_a.to_hex()
    );
    let resp = http_call(
        &db,
        "POST",
        "/api/v1/media",
        "",
        spans_only_key,
        &[],
        &no_grant_body,
    );
    assert_eq!(resp.status, 403, "expected 403 without media_assets grant");

    // 2. Foreign attributes.project_id, top-level project_id, and foreign trace_id are rejected.
    let foreign_attr = format!(
        r#"{{"asset_id":"b1","trace_id":"{}","data_text":"x","attributes":{{"project_id":"proj_a"}}}}"#,
        trace_b.to_hex()
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media", "", tb_key, &[], &foreign_attr).status,
        403
    );

    let foreign_top = format!(
        r#"{{"asset_id":"b2","trace_id":"{}","project_id":"proj_a","data_text":"x"}}"#,
        trace_b.to_hex()
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media", "", tb_key, &[], &foreign_top).status,
        403
    );

    let foreign_trace = format!(
        r#"{{"asset_id":"b3","trace_id":"{}","data_text":"x"}}"#,
        trace_a.to_hex()
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media", "", tb_key, &[], &foreign_trace).status,
        403
    );

    // 3. Tenant A uploads an asset on a media-only trace with omitted project_id -> stamped to proj_a.
    let asset_a = format!(
        r#"{{"asset_id":"shared_id","trace_id":"{}","data_text":"tenant-a-content","caption":"cap-a"}}"#,
        trace_media_only.to_hex()
    );
    let resp_a = http_call(&db, "POST", "/api/v1/media", "", ta_key, &[], &asset_a);
    assert_eq!(
        resp_a.status,
        201,
        "tenant A upload failed: {}",
        String::from_utf8_lossy(&resp_a.body)
    );
    let saved_a = json::parse(std::str::from_utf8(&resp_a.body).unwrap()).unwrap();
    assert_eq!(
        saved_a
            .get("attributes")
            .and_then(|v| v.get("project_id"))
            .and_then(|v| v.as_str()),
        Some("proj_a"),
        "media asset must be stamped with caller tenant policy attribute"
    );

    // Tenant A's stamped attribute is persisted on the MediaAsset row; an asset attached to
    // trace_a is visible to Tenant A via SQL and invisible to Tenant B.
    let asset_a_traced = format!(
        r#"{{"asset_id":"traced_a","trace_id":"{}","data_text":"traced-content"}}"#,
        trace_a.to_hex()
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media", "", ta_key, &[], &asset_a_traced).status,
        201
    );
    let res_a = db
        .query_as_role(
            "SELECT asset_id FROM media_assets ORDER BY asset_id",
            Some("tenant_a"),
        )
        .unwrap();
    let ids_a: Vec<&str> = res_a
        .rows
        .iter()
        .filter_map(|r| r[0].as_str())
        .collect();
    assert_eq!(ids_a, vec!["shared_id", "traced_a"]);
    let res_b = db
        .query_as_role("SELECT asset_id FROM media_assets", Some("tenant_b"))
        .unwrap();
    assert_eq!(res_b.rows.len(), 0);

    // 4. Tenant B cannot overwrite Tenant A's existing asset with the same asset_id/trace_id.
    let overwrite_b = format!(
        r#"{{"asset_id":"shared_id","trace_id":"{}","data_text":"tenant-b-overwrite","caption":"cap-b"}}"#,
        trace_media_only.to_hex()
    );
    let resp_ow = http_call(&db, "POST", "/api/v1/media", "", tb_key, &[], &overwrite_b);
    assert_eq!(
        resp_ow.status,
        403,
        "cross-tenant media asset overwrite must be refused: {}",
        String::from_utf8_lossy(&resp_ow.body)
    );

    // Tenant A's original caption and stamped tenant attribute remain intact, and Tenant A can
    // update its own asset.
    let check_a = db
        .query("SELECT caption, attributes FROM media_assets WHERE asset_id = 'shared_id'")
        .unwrap();
    assert_eq!(
        check_a.rows[0][0].as_str(),
        Some("cap-a"),
        "existing media asset must remain unmodified after denied overwrite"
    );
    assert_eq!(
        check_a.rows[0][1]
            .get("project_id")
            .and_then(|v| v.as_str()),
        Some("proj_a"),
        "stamped project_id attribute must be persisted on media_assets row"
    );

    let update_a = format!(
        r#"{{"asset_id":"shared_id","trace_id":"{}","data_text":"tenant-a-v2","caption":"cap-a-v2"}}"#,
        trace_media_only.to_hex()
    );
    let resp_upd = http_call(&db, "POST", "/api/v1/media", "", ta_key, &[], &update_a);
    assert_eq!(resp_upd.status, 201);
}

#[test]
fn raw_image_ingest_enforces_full_rls_stamps_attrs_and_gates_physical_stats() {
    let dir = TempDirGuard::new("raw_image_rls");
    let su_key = "su-img-key-0123456789";
    let ta_key = "ta-img-key-0123456789";
    let tb_key = "tb-img-key-0123456789";
    let tadmin_a_key = "tadmin-a-img-key-012345";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    create_role_with_project_policy(&db, "tenant_a", ta_key, false, "*", "proj_a");
    create_role_with_project_policy(&db, "tenant_b", tb_key, false, "*", "proj_b");
    create_role_with_project_policy(&db, "tadmin_a", tadmin_a_key, true, "spans", "proj_a");

    let trace_a = TraceId::new_random();
    db.ingest_spans(vec![make_span(trace_a, "proj_a", "a-span")])
        .unwrap();

    let width = 32usize;
    let height = 32usize;
    let mut px0 = vec![0u8; width * height * 4];
    for (idx, chunk) in px0.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        chunk[0] = (idx % 251) as u8;
        chunk[1] = ((idx * 3) % 251) as u8;
        chunk[2] = ((idx * 7) % 251) as u8;
        chunk[3] = 255;
    }
    let mut px1 = px0.clone();
    for y in 4..10 {
        for x in 4..10 {
            let off = (y * width + x) * 4;
            px1[off] ^= 0x5A;
        }
    }
    let px0_b64 = base64_encode(&px0);
    let px1_b64 = base64_encode(&px1);

    // 1. Tenant B cannot attach an image to Tenant A's trace or supply Tenant A's project_id.
    let bad_trace = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px0_b64}","trace_id":"{}"}}"#,
        trace_a.to_hex()
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media/image", "", tb_key, &[], &bad_trace).status,
        403
    );

    let bad_attr = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px0_b64}","attributes":{{"project_id":"proj_a"}}}}"#
    );
    assert_eq!(
        http_call(&db, "POST", "/api/v1/media/image", "", tb_key, &[], &bad_attr).status,
        403
    );

    // 2. Tenant A uploads keyframe + delta frame without explicit user_id/trace_id/attributes.
    //    Attributes are stamped with project_id='proj_a' and physical stats are masked.
    let body0 = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px0_b64}"}}"#
    );
    let resp_a0 = http_call(&db, "POST", "/api/v1/media/image", "", ta_key, &[], &body0);
    assert_eq!(
        resp_a0.status,
        201,
        "tenant A keyframe upload failed: {}",
        String::from_utf8_lossy(&resp_a0.body)
    );
    let j_a0 = json::parse(std::str::from_utf8(&resp_a0.body).unwrap()).unwrap();
    let h0 = j_a0.get("media_hash").unwrap().as_str().unwrap().to_string();
    assert_eq!(
        j_a0.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(px0.len() as i64)
    );
    assert_eq!(j_a0.get("is_delta").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(
        j_a0.get("compression_ratio").and_then(|v| v.as_f64()),
        Some(1.0)
    );

    let body1_delta = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px1_b64}","prev_frame_hash":"{h0}"}}"#
    );
    let resp_a1 = http_call(
        &db,
        "POST",
        "/api/v1/media/image",
        "",
        ta_key,
        &[],
        &body1_delta,
    );
    assert_eq!(resp_a1.status, 201);
    let j_a1 = json::parse(std::str::from_utf8(&resp_a1.body).unwrap()).unwrap();
    assert_eq!(
        j_a1.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(px1.len() as i64)
    );
    assert_eq!(j_a1.get("is_delta").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(
        j_a1.get("compression_ratio").and_then(|v| v.as_f64()),
        Some(1.0)
    );

    // Policy-bound admin also receives masked physical stats.
    let resp_tadmin = http_call(
        &db,
        "POST",
        "/api/v1/media/image",
        "",
        tadmin_a_key,
        &[],
        &body1_delta,
    );
    assert_eq!(resp_tadmin.status, 201);
    let j_ta = json::parse(std::str::from_utf8(&resp_tadmin.body).unwrap()).unwrap();
    assert_eq!(
        j_ta.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(px1.len() as i64)
    );
    assert_eq!(j_ta.get("is_delta").and_then(|v| v.as_bool()), Some(false));

    // 3. Tenant B uploads the identical px1 pixels without prev_frame_hash:
    //    gets an independent MediaAsset stamped with proj_b and identical masked stats.
    let body1_plain = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px1_b64}"}}"#
    );
    let resp_b1 = http_call(
        &db,
        "POST",
        "/api/v1/media/image",
        "",
        tb_key,
        &[],
        &body1_plain,
    );
    assert_eq!(resp_b1.status, 201);
    let j_b1 = json::parse(std::str::from_utf8(&resp_b1.body).unwrap()).unwrap();
    assert_eq!(
        j_b1.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(px1.len() as i64)
    );
    assert_eq!(j_b1.get("is_delta").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(
        j_b1.get("compression_ratio").and_then(|v| v.as_f64()),
        Some(1.0)
    );

    // Stored media_assets rows carry stamped tenant attributes without cross-tenant collisions:
    // 2 distinct rows for proj_a (px0 and px1; tadmin_a also stamped proj_a on px1) and 1 for proj_b.
    let all_assets = db
        .query("SELECT asset_id, attributes FROM media_assets")
        .unwrap();
    let proj_a_count = all_assets
        .rows
        .iter()
        .filter(|r| r[1].get("project_id").and_then(|v| v.as_str()) == Some("proj_a"))
        .count();
    let proj_b_count = all_assets
        .rows
        .iter()
        .filter(|r| r[1].get("project_id").and_then(|v| v.as_str()) == Some("proj_b"))
        .count();
    assert_eq!(proj_a_count, 2, "expected 2 stamped media_assets rows for proj_a");
    assert_eq!(proj_b_count, 1, "expected 1 stamped media_assets row for proj_b");

    // Tenant B cannot read Tenant A's keyframe h0 via GET /api/v1/media/image/{h0}.
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/media/image/{h0}"), "", tb_key, &[], "").status,
        403
    );
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/media/image/{h0}"), "", ta_key, &[], "").status,
        200
    );

    // 4. Control: superuser sees physical delta statistics on its own delta upload.
    let mut px2 = px0.clone();
    px2[0] ^= 0x33;
    let px2_b64 = base64_encode(&px2);
    let su_delta = format!(
        r#"{{"width":{width},"height":{height},"pixel_format":"rgba8","pixels_b64":"{px2_b64}","prev_frame_hash":"{h0}"}}"#
    );
    let resp_su = http_call(&db, "POST", "/api/v1/media/image", "", su_key, &[], &su_delta);
    assert_eq!(resp_su.status, 201);
    let j_su = json::parse(std::str::from_utf8(&resp_su.body).unwrap()).unwrap();
    assert_eq!(j_su.get("is_delta").and_then(|v| v.as_bool()), Some(true));
    assert!(
        j_su.get("stored_bytes").and_then(|v| v.as_i64()).unwrap() < px2.len() as i64,
        "superuser upload should report physical compressed stored_bytes"
    );
    assert!(
        j_su.get("compression_ratio")
            .and_then(|v| v.as_f64())
            .unwrap()
            > 1.0
    );
}

#[test]
fn policy_bound_admin_role_is_scoped_across_http_engine_mv_and_clickhouse_tcp() {
    let dir = TempDirGuard::new("scoped_admin");
    let su_key = "su-admin-key-0123456789";
    let uadmin_key = "uadmin-key-0123456789";
    let tadmin_a_key = "tadmin-a-key-0123456789";
    let tadmin_b_key = "tadmin-b-key-0123456789";
    let ta_key = "ta-admin-key-0123456789";
    let tb_key = "tb-admin-key-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "uadmin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("uadmin", Some(uadmin_key)).unwrap();

    create_role_with_project_policy(&db, "tadmin_a", tadmin_a_key, true, "spans", "proj_a");
    create_role_with_project_policy(&db, "tadmin_b", tadmin_b_key, true, "spans", "proj_b");
    create_role_with_project_policy(&db, "tenant_a", ta_key, false, "spans", "proj_a");
    create_role_with_project_policy(&db, "tenant_b", tb_key, false, "spans", "proj_b");

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid_a, "proj_a", "span-a"),
        make_span(tid_b, "proj_b", "span-b"),
    ])
    .unwrap();

    // 1. Engine `is_admin_authorized`: superuser and unscoped admin pass; policy-bound admin does not.
    assert!(db.is_admin_authorized(Some(su_key)));
    assert!(db.is_admin_authorized(Some(uadmin_key)));
    assert!(!db.is_admin_authorized(Some(tadmin_a_key)));
    assert!(!db.is_admin_authorized(Some(ta_key)));

    // 2. Media/blob ACL scoping for policy-bound admins vs pre-upgrade `scope:admin` blobs.
    let blob_b_body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(b"tenant-b-blob"));
    let resp_b = http_call(&db, "POST", "/api/v1/blobs", "", tb_key, &[], &blob_b_body);
    assert_eq!(resp_b.status, 201);
    let hash_b = json::parse(std::str::from_utf8(&resp_b.body).unwrap())
        .unwrap()
        .get("blob_hash")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/blobs/{hash_b}"), "", tadmin_a_key, &[], "").status,
        403,
        "policy-bound admin A must not read tenant B blob"
    );
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/blobs/{hash_b}"), "", uadmin_key, &[], "").status,
        200,
        "unscoped admin retains read access to all blobs"
    );

    let blob_ta_body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(b"tadmin-a-new-blob"));
    let resp_ta = http_call(
        &db,
        "POST",
        "/api/v1/blobs",
        "",
        tadmin_a_key,
        &[],
        &blob_ta_body,
    );
    assert_eq!(resp_ta.status, 201);
    let hash_ta = json::parse(std::str::from_utf8(&resp_ta.body).unwrap())
        .unwrap()
        .get("blob_hash")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/blobs/{hash_ta}"), "", tadmin_b_key, &[], "").status,
        403,
        "policy-bound admin B must not read policy-bound admin A's new blob"
    );
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/blobs/{hash_ta}"), "", ta_key, &[], "").status,
        200,
        "tenant A can read policy-bound admin A's blob"
    );

    let legacy_blob = db.put_blob_fastcdc(b"pre-upgrade-admin-blob").unwrap();
    let legacy_hash = legacy_blob.blob_hash.to_hex();
    db.media_acl()
        .grant_owners(&legacy_hash, &["scope:admin".to_string()])
        .unwrap();
    assert_eq!(
        http_call(&db, "GET", &format!("/api/v1/blobs/{legacy_hash}"), "", tadmin_a_key, &[], "")
            .status,
        200,
        "policy-bound admin retains read compatibility for pre-upgrade scope:admin blobs"
    );

    // 3. Materialized view ownership (`role_admin_info`): policy-bound admin cannot drop/refresh
    //    another role's materialized view.
    db.create_materialized_view_as_role(
        "mv_tenant_b",
        "SELECT count(*) AS cnt FROM spans",
        Some("tenant_b"),
    )
    .unwrap();
    assert!(
        db.drop_materialized_view_as_role("mv_tenant_b", Some("tadmin_a"))
            .is_err(),
        "policy-bound admin must not drop another role's materialized view"
    );
    assert!(
        db.refresh_materialized_view_as_role("mv_tenant_b", Some("tadmin_a"))
            .is_err(),
        "policy-bound admin must not refresh another role's materialized view"
    );

    // 4. Whole-store internal/admin/replication/vector-build HTTP endpoints reject `tadmin_a` (403)
    //    while unscoped `uadmin` retains access (200).
    for (method, path, query, body) in [
        ("GET", "/api/v1/admin/queries", "", ""),
        ("GET", "/api/v1/audit/logs", "", ""),
        ("GET", "/api/v1/replication/wal", "from_lsn=0&limit=10", ""),
        ("GET", "/api/v1/stream", "channel=errs&format=json", ""),
        ("GET", "/api/v1/internal/shard/export", "offset=0&limit=10", ""),
        ("GET", "/api/v1/internal/shard/export_scores", "", ""),
        (
            "POST",
            "/api/v1/internal/shard/prune_traces",
            "",
            &format!(r#"{{"trace_ids":["{}"]}}"#, tid_b.to_hex()),
        ),
        (
            "POST",
            "/api/v1/internal/shard/import",
            "",
            &format!(
                "[{}]",
                make_span(TraceId::new_random(), "proj_b", "imp")
                    .to_internal_json()
                    .to_canonical_string()
            ),
        ),
        (
            "POST",
            "/api/v1/vectors/build",
            "",
            r#"{"dim":2,"items":[{"tenant_id":"proj_a","vector":[1.0,0.0]}]}"#,
        ),
    ] {
        let r = http_call(&db, method, path, query, tadmin_a_key, &[], body);
        assert_eq!(
            r.status,
            403,
            "policy-bound admin must receive 403 on {method} {path}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // Internal dremel query, route fence, and cross-tenant trace delete also reject policy-bound admin.
    let dremel_resp = http_call(
        &db,
        "POST",
        "/api/v1/internal/dremel/query",
        "",
        tadmin_a_key,
        &[("X-TrajectDB-Internal-Dremel", "1")],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(
        dremel_resp.status,
        403,
        "policy-bound admin must be refused on /api/v1/internal/dremel/query: {}",
        String::from_utf8_lossy(&dremel_resp.body)
    );
    let dremel_uadmin = http_call(
        &db,
        "POST",
        "/api/v1/internal/dremel/query",
        "",
        uadmin_key,
        &[("X-TrajectDB-Internal-Dremel", "1")],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(
        dremel_uadmin.status,
        200,
        "unscoped admin must succeed on /api/v1/internal/dremel/query: {}",
        String::from_utf8_lossy(&dremel_uadmin.body)
    );

    let fence_resp = http_call(
        &db,
        "POST",
        "/api/v1/internal/shard/route_fence",
        "",
        tadmin_a_key,
        &[],
        r#"{"min_epoch":1}"#,
    );
    assert_eq!(
        fence_resp.status,
        403,
        "policy-bound admin must be refused on route_fence: {}",
        String::from_utf8_lossy(&fence_resp.body)
    );

    let del_foreign = http_call(
        &db,
        "DELETE",
        &format!("/api/v1/traces/{}", tid_b.to_hex()),
        "",
        tadmin_a_key,
        &[],
        "",
    );
    assert_eq!(
        del_foreign.status,
        403,
        "policy-bound admin must be refused on cross-tenant DELETE /api/v1/traces: {}",
        String::from_utf8_lossy(&del_foreign.body)
    );

    let p_tadmin_a = db.authenticate_http_bearer(Some(tadmin_a_key)).unwrap();

    // Control: unscoped `uadmin` retains access to whole-store endpoints.
    for (method, path, query, body) in [
        ("GET", "/api/v1/admin/queries", "", ""),
        ("GET", "/api/v1/replication/wal", "from_lsn=0&limit=10", ""),
        ("GET", "/api/v1/internal/shard/export", "offset=0&limit=10", ""),
        ("GET", "/api/v1/internal/shard/export_scores", "", ""),
        (
            "POST",
            "/api/v1/vectors/build",
            "",
            r#"{"dim":2,"items":[{"tenant_id":"proj_a","vector":[1.0,0.0]}]}"#,
        ),
    ] {
        let r = http_call(&db, method, path, query, uadmin_key, &[], body);
        assert_eq!(
            r.status,
            200,
            "unscoped admin must succeed on {method} {path}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }

    // 5. ClickHouse Native TCP dictionary insert enforces policy-bound admin ownership and RLS scope.
    db.query(
        "CREATE DICTIONARY global_admin_dict (k String, project_id String, val String) \
         PRIMARY KEY k LAYOUT(HASHED())",
    )
    .unwrap();
    let ch_handler = LocalDbClickHouseHandler::new(db.clone());
    let unowned_row = json::parse(r#"{"k":"k0","project_id":"proj_a","val":"v0"}"#).unwrap();
    assert!(
        ch_handler
            .execute_insert("global_admin_dict", vec![unowned_row.clone()], &p_tadmin_a)
            .is_err(),
        "policy-bound admin A must not write into unowned global dictionary via ClickHouse TCP"
    );
    let p_uadmin = db.authenticate_http_bearer(Some(uadmin_key)).unwrap();
    assert_eq!(
        ch_handler
            .execute_insert("global_admin_dict", vec![unowned_row], &p_uadmin)
            .unwrap(),
        1,
        "unscoped admin retains write access to global dictionary via ClickHouse TCP"
    );

    db.query_as_role(
        "CREATE DICTIONARY tenant_b_dict (k String, project_id String, val String) \
         PRIMARY KEY k LAYOUT(HASHED())",
        Some("tenant_b"),
    )
    .unwrap();
    let foreign_dict_row = json::parse(r#"{"k":"kb","project_id":"proj_b","val":"vb"}"#).unwrap();
    assert!(
        ch_handler
            .execute_insert("tenant_b_dict", vec![foreign_dict_row], &p_tadmin_a)
            .is_err(),
        "policy-bound admin A must not write into tenant B's dictionary via ClickHouse TCP"
    );

    use trajectdb::storage::dictionaries::{
        DictValue, DictionaryAttrDef, DictionaryAttrType, DictionaryDef, DictionaryLayout,
        DictionarySource,
    };
    let tadmin_a_dict = DictionaryDef::new(
        "tadmin_a_dict",
        DictionaryLayout::Hashed,
        vec!["k".into()],
        vec![
            DictionaryAttrDef::new(
                "project_id",
                DictionaryAttrType::String,
                DictValue::from_json(&JsonValue::String(String::new())),
            ),
            DictionaryAttrDef::new(
                "val",
                DictionaryAttrType::String,
                DictValue::from_json(&JsonValue::String(String::new())),
            ),
        ],
        DictionarySource::Inline,
        0,
    )
    .with_owner_role(Some("tadmin_a".into()))
    .with_tenant_scope(Some("proj_a".into()));
    db.dictionaries()
        .create_dictionary(tadmin_a_dict, false)
        .unwrap();

    let foreign_row = json::parse(r#"{"k":"k1","project_id":"proj_b","val":"v1"}"#).unwrap();
    assert!(
        ch_handler
            .execute_insert("tadmin_a_dict", vec![foreign_row], &p_tadmin_a)
            .is_err(),
        "policy-bound admin A must not write proj_b rows into dictionary via ClickHouse TCP"
    );
    let own_row = json::parse(r#"{"k":"k2","project_id":"proj_a","val":"v2"}"#).unwrap();
    assert_eq!(
        ch_handler
            .execute_insert("tadmin_a_dict", vec![own_row], &p_tadmin_a)
            .unwrap(),
        1,
        "policy-bound admin A can write its own proj_a rows into its dictionary via ClickHouse TCP"
    );
}

#[test]
fn voice_and_media_api_only_rows_visible_to_owning_tenant_and_isolated() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let dir = TempDirGuard::new("voice_media_stamped_rls");
    let su_key = "su-voice-rls-0123456789";
    let acme_key = "acme-voice-rls-0123456789";
    let globex_key = "globex-voice-rls-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    create_role_with_project_policy(&db, "voice_acme", acme_key, false, "spans", "acme");
    create_role_with_project_policy(&db, "voice_globex", globex_key, false, "spans", "globex");

    // 1. Tenant acme writes a voice session, voice turn (explicit trace with no spans),
    //    another voice turn (no trace_id at all), a media track, and a media asset.
    let trace_no_spans = TraceId::new_random();
    let r_sess = http_call(
        &db,
        "POST",
        "/api/v1/voice/sessions",
        "",
        acme_key,
        &[],
        &format!(r#"{{"session_id":"vs_acme_1","trace_id":"{}"}}"#, trace_no_spans.to_hex()),
    );
    assert_eq!(r_sess.status, 201, "voice session failed: {}", String::from_utf8_lossy(&r_sess.body));

    let r_turn1 = http_call(
        &db,
        "POST",
        "/api/v1/voice/turns",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"turn_id":"vt_acme_1","session_id":"vs_acme_1","trace_id":"{}","speaker":"user","spoken_text":"hello"}}"#,
            trace_no_spans.to_hex()
        ),
    );
    assert_eq!(r_turn1.status, 201, "voice turn 1 failed: {}", String::from_utf8_lossy(&r_turn1.body));

    let r_turn2 = http_call(
        &db,
        "POST",
        "/api/v1/voice/turns",
        "",
        acme_key,
        &[],
        r#"{"turn_id":"vt_acme_notrace","speaker":"agent","spoken_text":"hi there"}"#,
    );
    assert_eq!(r_turn2.status, 201, "voice turn 2 failed: {}", String::from_utf8_lossy(&r_turn2.body));

    let r_track = http_call(
        &db,
        "POST",
        "/api/v1/media/tracks",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"track_id":"mt_acme_1","session_id":"vs_acme_1","trace_id":"{}","modality":"audio"}}"#,
            trace_no_spans.to_hex()
        ),
    );
    assert_eq!(r_track.status, 201, "media track failed: {}", String::from_utf8_lossy(&r_track.body));

    let r_asset = http_call(
        &db,
        "POST",
        "/api/v1/media",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"asset_id":"ma_acme_1","trace_id":"{}","data_text":"audio-clip"}}"#,
            trace_no_spans.to_hex()
        ),
    );
    assert_eq!(r_asset.status, 201, "media asset failed: {}", String::from_utf8_lossy(&r_asset.body));

    // Negative control 1: admin writes an UNSTAMPED voice turn on an empty trace -> must stay
    // hidden from both acme and globex (no row becomes visible merely because a trace has no spans).
    let r_unstamped = http_call(
        &db,
        "POST",
        "/api/v1/voice/turns",
        "",
        su_key,
        &[],
        &format!(
            r#"{{"turn_id":"vt_admin_unstamped","trace_id":"{}","speaker":"user","spoken_text":"secret"}}"#,
            TraceId::new_random().to_hex()
        ),
    );
    assert_eq!(r_unstamped.status, 201);

    // Negative control 2 (cross-tenant stamp conflict): trace_shared has a globex span,
    // and admin writes a turn stamped project_id='acme' on trace_shared -> globex must NOT see it!
    let trace_shared = TraceId::new_random();
    db.ingest_spans(vec![make_span(trace_shared, "globex", "g_span")]).unwrap();
    let r_foreign_stamp = http_call(
        &db,
        "POST",
        "/api/v1/voice/turns",
        "",
        su_key,
        &[],
        &format!(
            r#"{{"turn_id":"vt_stamped_acme_on_globex_trace","trace_id":"{}","speaker":"user","attributes":{{"project_id":"acme"}}}}"#,
            trace_shared.to_hex()
        ),
    );
    assert_eq!(r_foreign_stamp.status, 201);

    // Tenant acme MUST see its own API-only voice session, turns, track, and asset.
    let sess_acme = db
        .query_as_role("SELECT session_id FROM voice_sessions ORDER BY session_id", Some("voice_acme"))
        .unwrap();
    assert_eq!(
        sess_acme.rows,
        vec![vec![JsonValue::String("vs_acme_1".into())]],
        "tenant acme must see its own voice session without spans"
    );
    let turns_acme = db
        .query_as_role("SELECT turn_id FROM voice_turns ORDER BY turn_id", Some("voice_acme"))
        .unwrap();
    assert_eq!(
        turns_acme.rows,
        vec![
            vec![JsonValue::String("vt_acme_1".into())],
            vec![JsonValue::String("vt_acme_notrace".into())],
            vec![JsonValue::String("vt_stamped_acme_on_globex_trace".into())],
        ],
        "tenant acme must see its stamped voice turns and never unstamped admin rows"
    );
    let tracks_acme = db
        .query_as_role("SELECT track_id FROM media_tracks ORDER BY track_id", Some("voice_acme"))
        .unwrap();
    assert_eq!(tracks_acme.rows, vec![vec![JsonValue::String("mt_acme_1".into())]]);
    let assets_acme = db
        .query_as_role("SELECT asset_id FROM media_assets ORDER BY asset_id", Some("voice_acme"))
        .unwrap();
    assert_eq!(assets_acme.rows, vec![vec![JsonValue::String("ma_acme_1".into())]]);

    // Tenant globex MUST see ZERO of acme's rows (including vt_stamped_acme_on_globex_trace!).
    for sql in [
        "SELECT session_id FROM voice_sessions",
        "SELECT turn_id FROM voice_turns",
        "SELECT track_id FROM media_tracks",
        "SELECT asset_id FROM media_assets",
    ] {
        let rows = db.query_as_role(sql, Some("voice_globex")).unwrap().rows;
        assert!(
            rows.is_empty(),
            "tenant globex must see 0 rows for `{sql}`, got {rows:?}"
        );
    }

    // Rolling-upgrade parity: under apply level 2, linked RLS falls back to pure span visibility.
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let l2_rows = db
            .query_as_role("SELECT session_id FROM voice_sessions", Some("voice_acme"))
            .unwrap()
            .rows;
        assert!(l2_rows.is_empty(), "level-2 parity must preserve pure span-linked RLS");
    }
}

#[test]
fn from_table_column_aliases_apply_after_linked_rls() {
    let dir = TempDirGuard::new("linked_rls_col_alias");
    let su_key = "su-alias-rls-0123456789";
    let key_a = "key-alias-owner-a-0123456789";
    let key_b = "key-alias-owner-b-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    let create_user_role = |role_name: &str, api_key: Option<&str>, user_val: &str| {
        db.create_role(RoleDef {
            role_name: role_name.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        if let Some(k) = api_key {
            db.set_role_api_key(role_name, Some(k)).unwrap();
        }
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role_name}"),
            table_name: "spans".into(),
            role_name: role_name.into(),
            filter_column: "user_id".into(),
            filter_value: user_val.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    };

    create_user_role("role_user_one", None, "1");
    create_user_role("role_owner_a", Some(key_a), "owner_a");
    create_user_role("role_owner_b", Some(key_b), "owner_b");

    let r_a = http_call(
        &db,
        "POST",
        "/api/v1/voice/sessions",
        "",
        key_a,
        &[],
        r#"{"session_id":"vs_alias_a","channels":1}"#,
    );
    assert_eq!(r_a.status, 201, "owner_a voice session write failed: {}", String::from_utf8_lossy(&r_a.body));
    let r_b = http_call(
        &db,
        "POST",
        "/api/v1/voice/sessions",
        "",
        key_b,
        &[],
        r#"{"session_id":"vs_alias_b","channels":1}"#,
    );
    assert_eq!(r_b.status, 201, "owner_b voice session write failed: {}", String::from_utf8_lossy(&r_b.body));

    // Renaming `channels` (index 9, value 1) to `user_id` via FROM-table column aliases must NOT
    // match `user_id = '1'` because linked RLS evaluates on stored columns before alias renaming.
    let aliased_sql = "SELECT v.c0 FROM voice_sessions AS v(c0, c1, c2, c3, c4, c5, c6, c7, c8, user_id, c10, c11, c12, c13, c14, c15, c16, c17, c18, c19, c20, c21, c22, c23, c24, c25, c26, c27, c28, c29, c30) ORDER BY v.c0";
    let denied_rows = db.query_as_role(aliased_sql, Some("role_user_one")).unwrap().rows;
    assert!(
        denied_rows.is_empty(),
        "role_user_one must see 0 rows when aliasing channels to user_id, got {denied_rows:?}"
    );

    // Positive control: owning tenant still sees its own row with the renamed output column.
    let owner_a_rows = db.query_as_role(aliased_sql, Some("role_owner_a")).unwrap().rows;
    assert_eq!(
        owner_a_rows,
        vec![vec![JsonValue::String("vs_alias_a".into())]],
        "owner_a must see only its own session through column aliases"
    );
}

#[test]
fn mcap_and_voice_payload_client_attrs_do_not_grant_cross_tenant_visibility() {
    use std::collections::BTreeMap;
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::ingest::mcap::{
        McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
    };
    use trajectdb::model::ids::ATTR_LINKED_RLS_STAMP;

    let dir = TempDirGuard::new("mcap_voice_client_attrs_rls");
    let su_key = "su-mcap-rls-0123456789";
    let bob_key = "bob-mcap-rls-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Role bob is scoped by project_id = 'bob'; role alice is scoped by user_id = 'alice'.
    create_role_with_project_policy(&db, "role_bob", bob_key, false, "spans", "bob");
    db.create_role(RoleDef {
        role_name: "role_alice".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_role_alice".into(),
        table_name: "spans".into(),
        role_name: "role_alice".into(),
        filter_column: "user_id".into(),
        filter_value: "alice".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Build an MCAP episode whose JSON message payload includes user_id='alice' and an internal stamp key.
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2".into(),
            library: "tdb-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::None,
            ..McapWriteOptions::default()
        },
    );
    let schema_id = writer.add_schema("telemetry", "jsonschema", b"{}").unwrap();
    let ch = writer
        .add_channel(schema_id, "/planner/state", "json", BTreeMap::new())
        .unwrap();
    let payload = format!(
        r#"{{"user_id":"alice","{ATTR_LINKED_RLS_STAMP}":{{"user_id":"alice"}},"temp":42.0}}"#
    );
    writer
        .write_message(&McapMessage {
            channel_id: ch,
            sequence: 0,
            log_time: 1_700_000_000_000_000_000,
            publish_time: 1_700_000_000_000_000_000,
            data: payload.into_bytes(),
        })
        .unwrap();
    let mcap_bytes = writer.finish().unwrap();
    let mcap_body = format!(
        r#"{{"mcap_base64":"{}","tenant_id":"bob"}}"#,
        base64_encode(&mcap_bytes)
    );
    let r_mcap = http_call(
        &db,
        "POST",
        "/api/v1/robotics/mcap",
        "",
        bob_key,
        &[],
        &mcap_body,
    );
    assert_eq!(
        r_mcap.status,
        201,
        "MCAP ingest by bob failed: {}",
        String::from_utf8_lossy(&r_mcap.body)
    );

    // Alice (user_id='alice') must see 0 sensor_frames and 0 spans from bob's MCAP upload.
    let alice_sf = db
        .query_as_role("SELECT frame_id FROM sensor_frames", Some("role_alice"))
        .unwrap()
        .rows;
    assert!(
        alice_sf.is_empty(),
        "alice must see 0 sensor_frames from bob's MCAP upload, got {alice_sf:?}"
    );
    let alice_spans = db
        .query_as_role("SELECT span_id FROM spans", Some("role_alice"))
        .unwrap()
        .rows;
    assert!(
        alice_spans.is_empty(),
        "alice must see 0 spans from bob's MCAP upload, got {alice_spans:?}"
    );

    // Bob sees the ingested sensor_frame and its attributes omit both the internal stamp and client user_id.
    let bob_sf = db
        .query_as_role("SELECT frame_id, attributes FROM sensor_frames", Some("role_bob"))
        .unwrap()
        .rows;
    assert_eq!(bob_sf.len(), 1, "bob must see its own MCAP sensor frame");
    let sf_attrs_str = bob_sf[0][1].to_canonical_string();
    assert!(
        !sf_attrs_str.contains(ATTR_LINKED_RLS_STAMP) && !sf_attrs_str.contains("\"user_id\""),
        "MCAP sensor_frame attributes must omit internal stamp and reserved user_id: {sf_attrs_str}"
    );

    // Voice session written by bob containing client user_id='alice' and internal stamp key:
    let voice_body = format!(
        r#"{{"session_id":"vs_bob_client_attr","attributes":{{"user_id":"alice","{ATTR_LINKED_RLS_STAMP}":{{"user_id":"alice"}},"note":"ok"}}}}"#
    );
    let r_vs = http_call(
        &db,
        "POST",
        "/api/v1/voice/sessions",
        "",
        bob_key,
        &[],
        &voice_body,
    );
    assert_eq!(
        r_vs.status,
        201,
        "bob voice session write failed: {}",
        String::from_utf8_lossy(&r_vs.body)
    );
    let vs_resp_str = String::from_utf8_lossy(&r_vs.body);
    assert!(
        !vs_resp_str.contains(ATTR_LINKED_RLS_STAMP),
        "HTTP 201 voice session response must not expose internal stamp: {vs_resp_str}"
    );

    let alice_vs = db
        .query_as_role("SELECT session_id FROM voice_sessions", Some("role_alice"))
        .unwrap()
        .rows;
    assert!(
        alice_vs.is_empty(),
        "alice must see 0 voice_sessions from bob's write with client user_id attr, got {alice_vs:?}"
    );
    let bob_vs = db
        .query_as_role("SELECT session_id, attributes FROM voice_sessions", Some("role_bob"))
        .unwrap()
        .rows;
    assert_eq!(bob_vs.len(), 1);
    assert_eq!(bob_vs[0][0], JsonValue::String("vs_bob_client_attr".into()));
    assert!(
        !bob_vs[0][1].to_canonical_string().contains(ATTR_LINKED_RLS_STAMP),
        "SQL voice_sessions attributes must not expose internal stamp"
    );
}

#[test]
fn timeline_and_voice_cdc_omit_internal_rls_stamp() {
    use trajectdb::model::ids::ATTR_LINKED_RLS_STAMP;
    use trajectdb::streaming::TriggerDef;

    let dir = TempDirGuard::new("timeline_cdc_strip_stamp");
    let su_key = "su-tl-cdc-0123456789";
    let acme_key = "acme-tl-cdc-0123456789";

    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec![su_key.into()];
    let db = TrajectDb::open(cfg).unwrap();

    create_role_with_project_policy(&db, "tl_acme", acme_key, false, "spans", "acme");
    db.create_trigger(TriggerDef {
        trigger_name: "trig_voice_interrupted".into(),
        table_name: "voice_turns".into(),
        field_name: "interrupted".into(),
        expected_value: "true".into(),
        notify_channel: "voice_cdc_ch".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let tid = TraceId::new_random();
    db.ingest_spans(vec![make_span(tid, "acme", "root_call")]).unwrap();

    // Write a voice turn, computer action, media asset, and sensor frame as scoped tenant acme.
    let r_turn = http_call(
        &db,
        "POST",
        "/api/v1/voice/turns",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"turn_id":"vt_tl_1","trace_id":"{}","speaker":"user","spoken_text":"stop","interrupted":true}}"#,
            tid.to_hex()
        ),
    );
    assert_eq!(r_turn.status, 201, "voice turn failed: {}", String::from_utf8_lossy(&r_turn.body));

    let r_act = http_call(
        &db,
        "POST",
        "/api/v1/computer-use",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"action_id":"ca_tl_1","trace_id":"{}","action_type":"click","x":10,"y":20,"succeeded":true}}"#,
            tid.to_hex()
        ),
    );
    assert_eq!(r_act.status, 201, "computer action failed: {}", String::from_utf8_lossy(&r_act.body));

    let r_media = http_call(
        &db,
        "POST",
        "/api/v1/media",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"asset_id":"ma_tl_1","trace_id":"{}","data_text":"clip"}}"#,
            tid.to_hex()
        ),
    );
    assert_eq!(r_media.status, 201, "media asset failed: {}", String::from_utf8_lossy(&r_media.body));

    let r_sf = http_call(
        &db,
        "POST",
        "/api/v1/robotics/frames",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"frame_id":"sf_tl_1","trace_id":"{}","embodiment_id":"arm1","episode_id":"ep1","step_index":0,"joint_positions":[0.1]}}"#,
            tid.to_hex()
        ),
    );
    assert_eq!(r_sf.status, 201, "sensor frame failed: {}", String::from_utf8_lossy(&r_sf.body));

    // 1. CDC event published for the interrupted voice turn must omit the internal stamp.
    let cdc_events = db.poll_events(Some("voice_cdc_ch"), 0, 10).unwrap();
    assert_eq!(cdc_events.len(), 1, "expected 1 voice CDC event");
    assert!(
        !cdc_events[0].payload.contains(ATTR_LINKED_RLS_STAMP),
        "voice CDC payload must omit internal RLS stamp: {}",
        cdc_events[0].payload
    );

    // 2. Multimodal timeline JSON (voice turn, computer action, media asset, sensor frame)
    // must omit the internal stamp on every event detail.
    let timeline = db.get_multimodal_timeline(&tid).unwrap();
    assert!(
        timeline.len() >= 4,
        "expected >= 4 timeline events (span + voice + computer + media + robotics), got {}",
        timeline.len()
    );
    for ev in &timeline {
        let detail_str = ev.detail.to_canonical_string();
        assert!(
            !detail_str.contains(ATTR_LINKED_RLS_STAMP),
            "timeline event {} ({}) must omit internal RLS stamp: {detail_str}",
            ev.category,
            ev.entity_id
        );
    }
}


#[test]
fn top_level_rls_stamp_ignores_attribute_key_covers_plans_and_gates_level2() {
    use trajectdb::model::ids::{ATTR_LINKED_RLS_STAMP, ROW_INTERNAL_RLS_STAMP};
    use trajectdb::multimodal::voice::VoiceSession;

    let tmp = TempDirGuard::new("top_level_stamp_plans_l2");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    let acme_key = "tdb_acme_plans_key";
    let beta_key = "tdb_beta_plans_key";
    for (role_name, key, tenant) in [
        ("r_acme_plans", acme_key, "acme"),
        ("r_beta_plans", beta_key, "beta"),
    ] {
        let mut allowed = HashSet::new();
        for t in [
            "spans",
            "voice_sessions",
            "voice_turns",
            "media_tracks",
            "media_assets",
            "computer_actions",
            "sensor_frames",
            "plans",
            "plan_graphs",
        ] {
            allowed.insert(t.to_string());
        }
        db.create_role(RoleDef {
            role_name: role_name.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: allowed,
            api_key: Some(key.into()),
            created_ns: 1,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role_name}"),
            table_name: "spans".into(),
            role_name: role_name.into(),
            filter_column: "project_id".into(),
            filter_value: tenant.into(),
            created_ns: 1,
        })
        .unwrap();
    }

    // 1. A pre-upgrade row carrying `__trajectdb_rls_stamp` inside `attributes` (with no dedicated
    // top-level `rls_stamp` and no matching span) must NOT be trusted as a policy stamp.
    let mut legacy_vs = VoiceSession {
        session_id: "vs_legacy_attr_only".into(),
        trace_id: TraceId::new_random(),
        ..Default::default()
    };
    let mut nested = BTreeMap::new();
    nested.insert("project_id".into(), JsonValue::String("acme".into()));
    legacy_vs
        .attributes
        .insert(ATTR_LINKED_RLS_STAMP.into(), JsonValue::Object(nested));
    legacy_vs.rls_stamp = None;
    db.put_voice_session(legacy_vs).unwrap();

    let acme_vs = db
        .query_as_role(
            "SELECT session_id FROM voice_sessions WHERE session_id = 'vs_legacy_attr_only'",
            Some("r_acme_plans"),
        )
        .unwrap();
    assert!(
        acme_vs.rows.is_empty(),
        "pre-upgrade attribute key must be ignored when evaluating linked RLS: {:?}",
        acme_vs.rows
    );

    // 2. `POST /api/v1/robotics/plans` without any prior span must succeed with 201 and be
    // visible to the owning tenant in `SELECT * FROM plans` while hidden from other tenants.
    let plan_tid = TraceId::new_random();
    let r_plan = http_call(
        &db,
        "POST",
        "/api/v1/robotics/plans",
        "",
        acme_key,
        &[],
        &format!(
            r#"{{"plan_id":"plan_acme_1","trace_id":"{}","agent_name":"arm_bot","goal":"pick cube","steps":[{{"node_id":"s1","description":"grasp","status":"DONE"}}]}}"#,
            plan_tid.to_hex()
        ),
    );
    assert_eq!(
        r_plan.status,
        201,
        "plan ingest failed: {}",
        String::from_utf8_lossy(&r_plan.body)
    );

    let acme_plans = db
        .query_as_role("SELECT * FROM plans ORDER BY plan_id", Some("r_acme_plans"))
        .unwrap();
    assert_eq!(acme_plans.rows.len(), 1, "owning tenant must see its plan");
    assert!(
        !acme_plans.columns.iter().any(|c| c == ROW_INTERNAL_RLS_STAMP || c == ATTR_LINKED_RLS_STAMP),
        "internal stamp column must never appear in projected columns: {:?}",
        acme_plans.columns
    );
    let beta_plans = db
        .query_as_role("SELECT plan_id FROM plans", Some("r_beta_plans"))
        .unwrap();
    assert!(
        beta_plans.rows.is_empty(),
        "other tenant must not see acme plan: {:?}",
        beta_plans.rows
    );

}
