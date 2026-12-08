//! Comprehensive Phase 3 Integration Test:
//! 1) Multimodal Media (Screenshots, Audio, Video, DOM) + BLAKE3 Dedup + Computer-Use Clicks/Typing + Unified Timeline
//! 2) Cold/Warm/Tape (`.ttape`) Storage Tiering, Offload, Restore & Retention TTL
//! 3) Postgres/ClickHouse Features: Materialized Views, Rich SQL (DISTINCT, BETWEEN, ILIKE, CASE, UNIQ, STDDEV,
//!    TIME_BUCKET, DATE_TRUNC, EXPLAIN ANALYZE, SHOW TABLES, DESCRIBE), Query Cache + `query_log`,
//!    BLAKE3-Verified Hot Backup & Restore, GDPR `DELETE USER` + `VACUUM`, and HTTP API Key Auth.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::base64;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::multimodal::{ComputerAction, ComputerActionType, MediaAsset, MediaModality};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::{DbConfig, TrajectDb};

fn http_req_auth(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    api_key: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let auth_hdr = match api_key {
        Some(k) => format!("Authorization: Bearer {k}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

#[test]
fn test_multimodal_computer_use_cold_tape_and_enterprise_sql() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_phase3_{}",
        SpanId::new_random().to_hex()
    ));
    let data_dir = base.join("data");
    let _ = fs::remove_dir_all(&base);

    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("open db");
    let base_ns = 1_735_000_000_000_000_000u64;

    // =========================================================================
    // 1. MULTIMODAL MEDIA (SCREENSHOTS + AUDIO + VIDEO) & COMPUTER-USE CLICKS
    // =========================================================================
    let tid = TraceId::new_random();
    let sid_llm = SpanId::new_random();
    let sid_tool = SpanId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid,
            span_id: sid_llm,
            user_id: "u_keep_me".into(),
            conversation_id: "conv_cu_1".into(),
            agent_name: "OperatorAgent".into(),
            name: "plan_browser_checkout".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            start_ns: base_ns,
            end_ns: base_ns + 200_000_000,
            status: SpanStatus::Ok,
            input_tokens: 1200,
            output_tokens: 180,
            cost_usd: 0.025,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sid_tool,
            parent_span_id: Some(sid_llm),
            user_id: "u_keep_me".into(),
            conversation_id: "conv_cu_1".into(),
            agent_name: "OperatorAgent".into(),
            name: "gui_click_approve".into(),
            kind: SpanKind::Tool,
            tool_name: "computer_use".into(),
            model: "gpt-4o".into(),
            start_ns: base_ns + 250_000_000,
            end_ns: base_ns + 400_000_000,
            status: SpanStatus::Ok,
            input_tokens: 600,
            output_tokens: 90,
            cost_usd: 0.008,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    // Store two identical PNG screenshots -> MUST deduplicate to exact same BLAKE3 blob_hash!
    let fake_png = b"\x89PNG\r\n\x1a\nSCREENSHOT_FRAME_PIXELS_1920x1080".repeat(25);
    let shot_before = db
        .put_media_blob(
            &fake_png,
            MediaAsset {
                asset_id: "shot_before".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 1,
                timestamp_ns: base_ns + 260_000_000,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: String::new(),
                caption: "Banking portal showing Approve Wire Transfer button".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let shot_dup = db
        .put_media_blob(
            &fake_png,
            MediaAsset {
                asset_id: "shot_after_static".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 2,
                timestamp_ns: base_ns + 350_000_000,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: String::new(),
                caption: "Static confirmation view".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    assert_eq!(
        shot_before.blob_hash, shot_dup.blob_hash,
        "identical screenshots must deduplicate to exact BLAKE3 hash"
    );
    assert_eq!(db.get_media_blob(shot_before.blob_hash).unwrap(), fake_png);

    // Store voice audio clip + video recording linked to same trace
    let audio_bytes = b"RIFF_PCM_VOICE_AUDIO_48KHZ_CLIP".repeat(10);
    let audio_asset = db
        .put_media_blob(
            &audio_bytes,
            MediaAsset {
                asset_id: "voice_cmd_1".into(),
                trace_id: tid,
                span_id: Some(sid_llm),
                user_id: "u_keep_me".into(),
                step_index: 0,
                timestamp_ns: base_ns + 10_000_000,
                modality: MediaModality::AudioChunk,
                mime_type: "audio/wav".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: None,
                height: None,
                duration_ms: Some(3200),
                sample_rate_hz: Some(48000),
                fps: None,
                codec: "pcm_s16le".into(),
                transcript: "Please approve wire transfer invoice 9842 immediately".into(),
                caption: "User voice instruction".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();
    let video_bytes = b"FTYP_MP4_H265_SCREEN_RECORDING_CLIP".repeat(15);
    let _video_asset = db
        .put_media_blob(
            &video_bytes,
            MediaAsset {
                asset_id: "vid_session_1".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 2,
                timestamp_ns: base_ns + 380_000_000,
                modality: MediaModality::VideoClip,
                mime_type: "video/mp4".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: Some(12500),
                sample_rate_hz: None,
                fps: Some(30.0),
                codec: "h265".into(),
                transcript: String::new(),
                caption: "Full screen video capture of checkout flow".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
            },
        )
        .unwrap();

    // Record linked computer-use GUI click + text input
    db.put_computer_action(ComputerAction {
        action_id: "act_click_approve".into(),
        trace_id: tid,
        span_id: Some(sid_tool),
        user_id: "u_keep_me".into(),
        step_index: 1,
        timestamp_ns: base_ns + 300_000_000,
        action_type: ComputerActionType::Click,
        x: Some(640),
        y: Some(420),
        end_x: None,
        end_y: None,
        button: "left".into(),
        text_input: String::new(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: "#approve-wire-btn".into(),
        app_name: "Chromium".into(),
        window_title: "Treasury Portal".into(),
        url: "https://bank.internal/wires/9842".into(),
        viewport_w: Some(1920),
        viewport_h: Some(1080),
        before_media_id: Some(shot_before.asset_id.clone()),
        after_media_id: Some(shot_dup.asset_id.clone()),
        audio_media_id: Some(audio_asset.asset_id.clone()),
        latency_ms: 24.5,
        succeeded: true,
        attributes: BTreeMap::new(),
    })
    .unwrap();

    // Verify full-text search finds spoken audio transcript & click selector!
    let voice_hits = db.search_fulltext("invoice 9842", 5).unwrap();
    assert!(!voice_hits.is_empty(), "audio transcript must be searchable via BM25");
    let click_hits = db.search_fulltext("approve-wire-btn", 5).unwrap();
    assert!(!click_hits.is_empty(), "computer-use selector must be searchable via BM25");

    // Verify SHOW TIMELINE reconstructs unified chronological multimodal timeline!
    let tl = db
        .query(&format!("SHOW TIMELINE '{}'", tid.to_hex()))
        .expect("SHOW TIMELINE");
    assert_eq!(tl.rows.len(), 7, "2 spans + 4 media assets + 1 computer action = 7 timeline events");
    // Ensure timestamps are monotonically non-decreasing
    for win in tl.rows.windows(2) {
        assert!(win[0][0].as_i64().unwrap() <= win[1][0].as_i64().unwrap());
    }

    // Query SQL tables media_assets & computer_actions
    let ma_res = db
        .query("SELECT asset_id, modality, byte_len FROM media_assets WHERE modality = 'AUDIO_CHUNK'")
        .unwrap();
    assert_eq!(ma_res.rows.len(), 1);
    let cu_res = db
        .query("SELECT action_id, x, y, before_media_id FROM computer_actions WHERE action_type = 'CLICK'")
        .unwrap();
    assert_eq!(cu_res.rows.len(), 1);
    assert_eq!(cu_res.rows[0][3].as_str(), Some("shot_before"));

    // =========================================================================
    // 2. POSTGRES & CLICKHOUSE SQL FEATURES + MATERIALIZED VIEWS + QUERY CACHE
    // =========================================================================
    // Add spans for a second user (`u_forget_me`) to test GDPR deletion later too
    let forget_tid = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: forget_tid,
        span_id: SpanId::new_random(),
        user_id: "u_forget_me".into(),
        conversation_id: "conv_forget".into(),
        agent_name: "OperatorAgent".into(),
        name: "sensitive_call".into(),
        kind: SpanKind::Llm,
        model: "claude-4-sonnet".into(),
        start_ns: base_ns + 500_000_000,
        end_ns: base_ns + 650_000_000,
        status: SpanStatus::Ok,
        cost_usd: 0.050,
        ..Span::default()
    })
    .unwrap();
    db.put_memory(MemoryRecord {
        memory_id: "mem_forget".into(),
        tier: MemoryTier::Episodic,
        agent_name: "OperatorAgent".into(),
        user_id: "u_forget_me".into(),
        conversation_id: "conv_forget".into(),
        content: "Private user address 123 Secret St".into(),
        edges: Vec::new(),
        confidence: 0.9,
        salience: 0.8,
        valid_from_ns: base_ns,
        valid_until_ns: None,
        recorded_ns: base_ns,
        superseded_by: None,
        source_trace_id: Some(forget_tid),
        source_span_id: None,
        tags: Vec::new(),
        attributes: BTreeMap::new(),
    })
    .unwrap();
    db.flush().unwrap();

    // DISTINCT, ILIKE, BETWEEN, CASE WHEN, COALESCE, COUNT(DISTINCT), UNIQ, STDDEV, TIME_BUCKET, DATE_TRUNC, OFFSET
    let r_dist = db
        .query("SELECT DISTINCT model FROM spans ORDER BY model ASC")
        .unwrap();
    assert_eq!(r_dist.rows.len(), 2);
    assert_eq!(r_dist.rows[0][0].as_str(), Some("claude-4-sonnet"));
    assert_eq!(r_dist.rows[1][0].as_str(), Some("gpt-4o"));

    let r_ilike = db
        .query("SELECT name FROM spans WHERE model ILIKE '%CLAUDE%' AND cost_usd BETWEEN 0.01 AND 0.06 ORDER BY cost_usd DESC LIMIT 1 OFFSET 1")
        .unwrap();
    assert_eq!(r_ilike.rows.len(), 1);
    assert_eq!(r_ilike.rows[0][0].as_str(), Some("plan_browser_checkout"));

    let r_case = db
        .query("SELECT name, CASE WHEN cost_usd >= 0.02 THEN 'HIGH' ELSE 'LOW' END AS bucket, UPPER(SUBSTR(model, 1, 6)) AS mprefix, ROUND(cost_usd, 2) AS rcost FROM spans ORDER BY cost_usd DESC")
        .unwrap();
    assert_eq!(r_case.rows[0][1].as_str(), Some("HIGH"));
    assert_eq!(r_case.rows[2][1].as_str(), Some("LOW"));
    assert_eq!(r_case.rows[0][2].as_str(), Some("CLAUDE"));

    let r_stats = db
        .query("SELECT COUNT(DISTINCT user_id) AS uniq_users, UNIQ(model) AS uniq_models, STDDEV(cost_usd) AS sd_cost, VAR(cost_usd) AS var_cost FROM spans")
        .unwrap();
    assert_eq!(r_stats.rows[0][0].as_i64(), Some(2));
    assert_eq!(r_stats.rows[0][1].as_i64(), Some(2));
    assert!(r_stats.rows[0][2].as_f64().unwrap() > 0.0);

    let r_tb = db
        .query("SELECT DATE_TRUNC('hour', start_ns) AS hr, TIME_BUCKET(60000, start_ns) AS min_bkt FROM spans LIMIT 1")
        .unwrap();
    assert!(r_tb.rows[0][0].as_i64().unwrap() > 0);
    assert!(r_tb.rows[0][1].as_i64().unwrap() > 0);

    // SHOW TABLES, DESCRIBE, EXPLAIN ANALYZE
    let tables = db.query("SHOW TABLES").unwrap();
    assert!(tables.rows.len() >= 18);
    let desc = db.query("DESCRIBE media_assets").unwrap();
    assert!(desc.rows.len() >= 6);
    let ea = db
        .query("EXPLAIN ANALYZE SELECT model, COUNT(*) FROM spans GROUP BY model")
        .unwrap();
    assert!(ea.text_output.unwrap().contains("ActualExecution:"));

    // Materialized View lifecycle: CREATE -> QUERY -> SHOW VIEWS -> REFRESH -> DROP
    let mv_create = db
        .query("CREATE MATERIALIZED VIEW mv_model_spend AS SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(mv_create.rows[0][1].as_str(), Some("CREATED"));
    let mv_q = db
        .query("SELECT model, calls, spend FROM mv_model_spend ORDER BY spend DESC")
        .unwrap();
    assert_eq!(mv_q.rows.len(), 2);
    assert_eq!(mv_q.rows[0][0].as_str(), Some("claude-4-sonnet"));
    assert_eq!(mv_q.rows[0][1].as_i64(), Some(2));
    assert_eq!(db.query("SHOW VIEWS").unwrap().rows.len(), 1);
    let mv_ref = db
        .query("REFRESH MATERIALIZED VIEW mv_model_spend")
        .unwrap();
    assert_eq!(mv_ref.rows[0][1].as_str(), Some("REFRESHED"));

    // Query Result Cache + `query_log` verification!
    let q_cache_sql = "SELECT model, SUM(cost_usd) FROM spans GROUP BY model";
    let _ = db.query(q_cache_sql).unwrap();
    let hits_before = db.stats().unwrap().query_cache_hits;
    let _ = db.query(q_cache_sql).unwrap();
    let hits_after = db.stats().unwrap().query_cache_hits;
    assert!(
        hits_after > hits_before,
        "repeat SELECT must hit automatic query result cache"
    );
    let qlog = db
        .query("SELECT sql, cache_hit FROM query_log WHERE cache_hit = true")
        .unwrap();
    assert!(!qlog.rows.is_empty());

    // Drop materialized view
    db.query("DROP MATERIALIZED VIEW mv_model_spend").unwrap();
    assert_eq!(db.query("SHOW VIEWS").unwrap().rows.len(), 0);

    // =========================================================================
    // 3. COLD / SEQUENTIAL `.ttape` ARCHIVE, OFFLOAD, RESTORE & RETENTION TTL
    // =========================================================================
    let tiers_before = db.query("SHOW TIERS").unwrap();
    assert!(!tiers_before.rows.is_empty());
    assert_eq!(tiers_before.rows[0][2].as_str(), Some("HOT"));

    let tape_file = base.join("archive_2026.ttape");
    let arch_sql = format!("ARCHIVE TO TAPE '{}' OFFLOAD", tape_file.display());
    let arch_res = db.query(&arch_sql).unwrap();
    assert_eq!(arch_res.rows[0][4], JsonValue::Bool(true));
    assert!(tape_file.exists());

    // After OFFLOAD, hot spans = 0 and tier = ARCHIVE_TAPE!
    let hot_after_offload = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(hot_after_offload.rows[0][0].as_i64(), Some(0));
    let tiers_tape = db.query("SELECT tier FROM storage_tiers").unwrap();
    assert_eq!(tiers_tape.rows[0][0].as_str(), Some("ARCHIVE_TAPE"));

    // RESTORE FROM TAPE -> verifies BLAKE3 hashes & restores all 3 spans back to HOT!
    let rest_sql = format!("RESTORE FROM TAPE '{}'", tape_file.display());
    let rest_res = db.query(&rest_sql).unwrap();
    assert_eq!(rest_res.rows[0][3], JsonValue::Bool(true));
    let hot_after_restore = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(hot_after_restore.rows[0][0].as_i64(), Some(3));

    // Verify RetentionPolicy Cold ObjectStore offload
    let cold_store = InMemoryObjectStore::new();
    db.set_retention_policy(RetentionPolicy {
        policy_id: "test_cold_30d".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let future_ns = base_ns + 7200 * 1_000_000_000; // 2 hours later -> qualifies for Cold!
    let ret_out = db
        .apply_retention(Some(&cold_store), None, Some(future_ns))
        .unwrap();
    assert_eq!(ret_out.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    assert!(!cold_store.list("cold/").unwrap().is_empty());

    // Restore from tape again so we have active hot spans for Backup & GDPR tests!
    db.restore_from_tape(&tape_file).unwrap();
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(3));

    // =========================================================================
    // 4. BLAKE3-VERIFIED HOT BACKUP & RESTORE
    // =========================================================================
    let bkp_dir = base.join("hot_backup");
    let bkp_res = db
        .query(&format!("BACKUP TO '{}'", bkp_dir.display()))
        .unwrap();
    assert!(bkp_res.rows[0][1].as_i64().unwrap() >= 3);

    let restored_dir = base.join("restored_db");
    TrajectDb::restore_from_backup(&bkp_dir, &restored_dir).expect("verified backup restore");
    let db_restored = TrajectDb::open_path(&restored_dir).expect("open restored db");
    assert_eq!(
        db_restored.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3)
    );
    drop(db_restored);

    // =========================================================================
    // 5. GDPR RIGHT-TO-BE-FORGOTTEN (`DELETE USER`) + `VACUUM`
    // =========================================================================
    let gdpr = db.query("DELETE USER 'u_forget_me'").unwrap();
    assert_eq!(gdpr.rows[0][1].as_i64(), Some(1), "1 span purged");
    assert_eq!(gdpr.rows[0][3].as_i64(), Some(1), "1 memory purged");
    let vac = db.query("VACUUM").unwrap();
    assert_eq!(vac.rows[0][2], JsonValue::Bool(true));
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE user_id = 'u_forget_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM memories WHERE user_id = 'u_forget_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE user_id = 'u_keep_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    drop(db);

    // =========================================================================
    // 6. HTTP API KEY AUTH + LIVE MULTIMODAL UPLOAD/DOWNLOAD + TIMELINE ROUTES
    // =========================================================================
    let auth_dir = base.join("auth_db");
    let mut cfg = DbConfig::new(&auth_dir);
    cfg.api_keys = vec!["trj_live_secret_2026".into()];
    let auth_db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(auth_db, "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.clone();

    // K8s healthz stays open; API requires Bearer token
    let (st, _) = http_req_auth(&addr, "GET", "/healthz", &[], None);
    assert_eq!(st, 200);
    let (st, _) = http_req_auth(&addr, "GET", "/api/v1/stats", &[], None);
    assert_eq!(st, 401);
    let (st, _) = http_req_auth(&addr, "GET", "/api/v1/stats", &[], Some("wrong_key"));
    assert_eq!(st, 401);
    let (st, _) = http_req_auth(
        &addr,
        "GET",
        "/api/v1/stats",
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);

    // Upload raw PNG via POST /api/v1/media -> download raw binary via GET /api/v1/media/<hash>
    let b64 = base64::base64_encode(b"LIVE_HTTP_SCREENSHOT_BYTES");
    let tid_http = TraceId::new_random().to_hex();
    let media_body = format!(
        r#"{{"asset_id":"http_shot_1","trace_id":"{tid_http}","modality":"SCREENSHOT","mime_type":"image/png","data_base64":"{b64}","caption":"Login screen"}}"#
    );
    let (st, resp_bytes) = http_req_auth(
        &addr,
        "POST",
        "/api/v1/media",
        media_body.as_bytes(),
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 201);
    let mv = json::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
    let hash_hex = mv.get("blob_hash").and_then(|x| x.as_str()).unwrap();
    let (st, raw_dl) = http_req_auth(
        &addr,
        "GET",
        &format!("/api/v1/media/{hash_hex}"),
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);
    assert_eq!(raw_dl, b"LIVE_HTTP_SCREENSHOT_BYTES");

    // Record computer-use action & fetch live timeline!
    let cu_body = format!(
        r#"{{"action_id":"http_click_1","trace_id":"{tid_http}","action_type":"CLICK","x":120,"y":88,"before_media_id":"http_shot_1"}}"#
    );
    let (st, _) = http_req_auth(
        &addr,
        "POST",
        "/api/v1/computer-use",
        cu_body.as_bytes(),
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 201);
    let (st, tl_bytes) = http_req_auth(
        &addr,
        "GET",
        &format!("/api/v1/traces/{tid_http}/timeline"),
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);
    let tl_arr = json::parse(&String::from_utf8_lossy(&tl_bytes)).unwrap();
    assert_eq!(tl_arr.as_array().unwrap().len(), 2);

    srv.stop();
    let _ = fs::remove_dir_all(&base);
}
