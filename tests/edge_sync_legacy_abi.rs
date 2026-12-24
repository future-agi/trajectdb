//! A legacy request must opt into paging before the ABI returns partial data.
use std::ffi::CStr;
use trajectdb::codec::json;
use trajectdb::edge::{EdgeSyncDelta, TrajectEdgeDb};
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str, traject_edge_last_error,
    traject_edge_open_bytes,
};

#[test]
fn missing_legacy_cursor_reports_incomplete_exchange_and_explicit_cursor_finishes() {
    let mut source = TrajectEdgeDb::new();
    // 90 × 4096-dimensional vectors cross the conservative JSON page estimate.
    for i in 0..90 {
        source
            .remember(&format!("id-{i}"), "u", "sample", Some(vec![1.0; 4096]), 1, 0.7)
            .unwrap();
    }
    let bytes = source.to_bytes().unwrap();
    // SAFETY: the snapshot and request slices outlive all calls. The handle
    // and each successful response are owned here and released exactly once.
    unsafe {
        let handle = traject_edge_open_bytes(bytes.as_ptr(), bytes.len());
        assert!(!handle.is_null());
        let exec = |req: &str| {
            let ptr = traject_edge_exec_json(handle, req.as_ptr().cast(), req.len());
            if ptr.is_null() {
                let reason = traject_edge_last_error();
                assert!(!reason.is_null());
                return Err(CStr::from_ptr(reason).to_string_lossy().into_owned());
            }
            let result = json::parse(CStr::from_ptr(ptr).to_str().unwrap()).unwrap();
            traject_edge_free_str(ptr);
            Ok(result)
        };
        let legacy = r#"{"op":"build_sync_delta","known_chunk_hashes":[],"since_span_count":5}"#;
        let error = exec(legacy).expect_err("legacy one-shot request returned a partial page");
        assert!(error.contains("cursor") && error.contains("manifest"), "{error}");

        let mut peer = TrajectEdgeDb::new();
        let mut cursor = 0;
        let mut pages = 0;
        loop {
            let response = exec(&format!(
                r#"{{"op":"build_sync_delta","remote_known_chunk_hashes":[],"cursor":{cursor}}}"#
            )).unwrap();
            let page = EdgeSyncDelta::from_json(&response).unwrap();
            peer.apply_sync_delta(&page).unwrap();
            pages += 1;
            if !page.has_more {
                break;
            }
            let next = page.next_cursor.unwrap();
            assert!(next > cursor);
            cursor = next;
        }
        assert!(pages > 1);
        assert_eq!(peer.stats().memories, 90);
        let manifest = peer.sync_manifest().to_json().to_canonical_string();
        assert!(exec(&format!(
            r#"{{"op":"build_sync_delta","remote_manifest":{manifest}}}"#
        )).is_ok());
        traject_edge_close(handle);
    }
}
