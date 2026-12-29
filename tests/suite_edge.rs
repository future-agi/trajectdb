//! Consolidated integration test harness: edge, embedded, and sensor suites.

#[path = "support/edge_exec.rs"]
mod edge_exec;
#[path = "support/require.rs"]
mod require;

#[cfg(not(target_arch = "wasm32"))]
#[path = "e2e_edge_set_encryption_key.rs"]
mod e2e_edge_set_encryption_key;
#[cfg(not(target_arch = "wasm32"))]
#[path = "e2e_edge_wal_append_errors.rs"]
mod e2e_edge_wal_append_errors;
#[cfg(not(target_arch = "wasm32"))]
#[path = "owner_only_compaction_wal.rs"]
mod owner_only_compaction_wal;
#[path = "e2e_v110_native_edge_sdks.rs"]
mod e2e_v110_native_edge_sdks;
#[path = "e2e_v190_edge_flight_recorder_hardening.rs"]
mod e2e_v190_edge_flight_recorder_hardening;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_cli_arguments.rs"]
mod edge_cli_arguments;
#[path = "edge_clip_window.rs"]
mod edge_clip_window;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_cpp_telemetry_validation.rs"]
mod edge_cpp_telemetry_validation;
#[path = "edge_memory_clock.rs"]
mod edge_memory_clock;
#[path = "edge_quiet_stream.rs"]
mod edge_quiet_stream;
#[path = "edge_recorder_recovery.rs"]
mod edge_recorder_recovery;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_search_reopen.rs"]
mod edge_search_reopen;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_search_shared_blob.rs"]
mod edge_search_shared_blob;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_sensor_accounting.rs"]
mod edge_sensor_accounting;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_sensor_budget.rs"]
mod edge_sensor_budget;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_sensor_wal_compat.rs"]
mod edge_sensor_wal_compat;
#[path = "edge_store_budget.rs"]
mod edge_store_budget;
#[path = "edge_store_capacity.rs"]
mod edge_store_capacity;
#[path = "edge_sync_compat.rs"]
mod edge_sync_compat;
#[path = "edge_sync_legacy_abi.rs"]
mod edge_sync_legacy_abi;
#[path = "edge_sync_pages.rs"]
mod edge_sync_pages;
#[cfg(all(not(target_arch = "wasm32"), any(unix, windows)))]
#[path = "edge_writer_lock.rs"]
mod edge_writer_lock;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_snapshot_temps_regression.rs"]
mod edge_snapshot_temps_regression;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_cli_regression.rs"]
mod edge_cli_regression;
#[cfg(not(target_arch = "wasm32"))]
#[path = "edge_recorder_wal_regression.rs"]
mod edge_recorder_wal_regression;
#[path = "edge_camera_regression.rs"]
mod edge_camera_regression;
#[path = "edge_sync_regression.rs"]
mod edge_sync_regression;
#[path = "edge_metric_regression.rs"]
mod edge_metric_regression;
#[path = "edge_zero_vector_regression.rs"]
mod edge_zero_vector_regression;
#[path = "edge_sq8_range_regression.rs"]
mod edge_sq8_range_regression;
#[path = "edge_trajectory_regression.rs"]
mod edge_trajectory_regression;
#[path = "edge_prompt_head_regression.rs"]
mod edge_prompt_head_regression;
#[path = "edge_sql_regression.rs"]
mod edge_sql_regression;
