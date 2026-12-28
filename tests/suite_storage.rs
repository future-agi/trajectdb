//! Consolidated integration test harness: storage, WAL, recovery, backup, and compaction suites.

#[allow(dead_code)]
mod view_lww;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[cfg(feature = "full")]
#[path = "columnar_open_ranges.rs"]
mod columnar_open_ranges;
#[path = "crash_recovery.rs"]
mod crash_recovery;
#[path = "custom_table_delete_rows_and_cleanup.rs"]
mod custom_table_delete_rows_and_cleanup;
#[path = "custom_table_post_manifest_wal_reset.rs"]
mod custom_table_post_manifest_wal_reset;
#[path = "custom_table_recovery_fail_closed.rs"]
mod custom_table_recovery_fail_closed;
#[path = "fulltext_tombstone_compaction.rs"]
mod fulltext_tombstone_compaction;
#[path = "sql_tx_staging_and_savepoints.rs"]
mod sql_tx_staging_and_savepoints;
#[path = "e2e_seg_stats_and_bloom.rs"]
mod e2e_seg_stats_and_bloom;
#[path = "e2e_backup_tape_and_query_regressions.rs"]
mod e2e_backup_tape_and_query_regressions;
#[path = "e2e_embedded_memory_symlink_and_cli_jsonl.rs"]
mod e2e_embedded_memory_symlink_and_cli_jsonl;
#[path = "e2e_lww_equal_version_tiebreak.rs"]
mod e2e_lww_equal_version_tiebreak;
#[path = "e2e_merkle_lww_reclaim.rs"]
mod e2e_merkle_lww_reclaim;
#[path = "e2e_merkle_remote_watermark_and_windowing.rs"]
mod e2e_merkle_remote_watermark_and_windowing;
#[path = "e2e_merkle_crash_gap_ram_cap_multipart.rs"]
mod e2e_merkle_crash_gap_ram_cap_multipart;
#[path = "e2e_merkle_pack_rotation_fault.rs"]
mod e2e_merkle_pack_rotation_fault;
#[path = "e2e_gc_retired_segments_delete_errors.rs"]
mod e2e_gc_retired_segments_delete_errors;
#[path = "e2e_unreferenced_segment_gc.rs"]
mod e2e_unreferenced_segment_gc;
#[path = "e2e_gcs_conditional_create_keepalive.rs"]
mod e2e_gcs_conditional_create_keepalive;
#[path = "e2e_non_finite_float_preservation.rs"]
mod e2e_non_finite_float_preservation;
#[path = "e2e_object_store_timed_publisher.rs"]
mod e2e_object_store_timed_publisher;
#[path = "e2e_optimize_spans_under_lww_updates.rs"]
mod e2e_optimize_spans_under_lww_updates;
#[path = "e2e_relational_wal_row_delta.rs"]
mod e2e_relational_wal_row_delta;
#[path = "e2e_remote_ctseg_mount_round_trips.rs"]
mod e2e_remote_ctseg_mount_round_trips;
#[path = "e2e_remote_ctseg_refresh_parallel.rs"]
mod e2e_remote_ctseg_refresh_parallel;
#[path = "e2e_span_hydration_errors.rs"]
mod e2e_span_hydration_errors;
#[path = "e2e_stateless_custom_insert_durability.rs"]
mod e2e_stateless_custom_insert_durability;
#[path = "e2e_stateless_retired_segment_queue.rs"]
mod e2e_stateless_retired_segment_queue;
#[path = "e2e_stateless_s3_versioned_rollback.rs"]
mod e2e_stateless_s3_versioned_rollback;
#[path = "e2e_stateless_vector_insert_defaults_and_unpack.rs"]
mod e2e_stateless_vector_insert_defaults_and_unpack;
#[path = "e2e_storage_pack_manifest_and_compression.rs"]
mod e2e_storage_pack_manifest_and_compression;
#[path = "e2e_storage_retention_mv_migrations.rs"]
mod e2e_storage_retention_mv_migrations;
#[path = "e2e_custom_table_ttl.rs"]
mod e2e_custom_table_ttl;
#[path = "e2e_fsync_power_loss.rs"]
mod e2e_fsync_power_loss;
#[path = "e2e_backup_paths.rs"]
mod e2e_backup_paths;
#[path = "e2e_wal_lsn_fast_forward.rs"]
mod e2e_wal_lsn_fast_forward;
#[path = "e2e_restore_from_tape.rs"]
mod e2e_restore_from_tape;
#[path = "e2e_score_lww_version_export.rs"]
mod e2e_score_lww_version_export;
#[path = "e2e_hidden_revisions.rs"]
mod e2e_hidden_revisions;
#[path = "e2e_archive_backup.rs"]
mod e2e_archive_backup;
#[path = "e2e_reclaim_dependencies.rs"]
mod e2e_reclaim_dependencies;
#[path = "e2e_stateless_gc_grace.rs"]
mod e2e_stateless_gc_grace;
#[path = "e2e_vacuum_gc_old_repro.rs"]
mod e2e_vacuum_gc_old_repro;
#[path = "e2e_stateless_streaming.rs"]
mod e2e_stateless_streaming;
#[path = "e2e_wal_rotation.rs"]
mod e2e_wal_rotation;
#[path = "e2e_online_backup.rs"]
mod e2e_online_backup;
#[cfg(unix)]
#[path = "e2e_restore_mount.rs"]
mod e2e_restore_mount;
#[path = "e2e_backup_repeat.rs"]
mod e2e_backup_repeat;
#[path = "e2e_oversize_snapshot_row.rs"]
mod e2e_oversize_snapshot_row;
#[path = "e2e_flight_snapshots.rs"]
mod e2e_flight_snapshots;
#[path = "e2e_stateless_compaction.rs"]
mod e2e_stateless_compaction;
#[path = "e2e_iceberg_snapshots.rs"]
mod e2e_iceberg_snapshots;
#[path = "e2e_stateless_group_commit.rs"]
mod e2e_stateless_group_commit;
#[path = "e2e_sync_recovery.rs"]
mod e2e_sync_recovery;
#[path = "e2e_lww_tombstone_mv_retraction.rs"]
mod e2e_lww_tombstone_mv_retraction;
#[path = "e2e_rollup_retention_and_checkpointing.rs"]
mod e2e_rollup_retention_and_checkpointing;
#[path = "e2e_rollup_and_alerts_lww.rs"]
mod e2e_rollup_and_alerts_lww;
// Asserts the lock is free as soon as CLOSE replies; Unix releases flock on close.
#[cfg(unix)]
#[path = "e2e_embedded_session.rs"]
mod e2e_embedded_session;
#[path = "e2e_score_mv_lww.rs"]
mod e2e_score_mv_lww;
#[path = "e2e_grpo_checkpoint_isolation.rs"]
mod e2e_grpo_checkpoint_isolation;
#[path = "e2e_matches_lockfree_pruned_budget.rs"]
mod e2e_matches_lockfree_pruned_budget;
#[path = "e2e_stateless_s3_matches.rs"]
mod e2e_stateless_s3_matches;
#[path = "e2e_compactor_gc_prefix.rs"]
mod e2e_compactor_gc_prefix;
#[path = "e2e_stateless_s3_errors_metric.rs"]
mod e2e_stateless_s3_errors_metric;
#[path = "e2e_stateless_s3_scrub.rs"]
mod e2e_stateless_s3_scrub;
#[path = "e2e_scrub_cancel_shutdown.rs"]
mod e2e_scrub_cancel_shutdown;
#[path = "e2e_compactor_daemon_health.rs"]
mod e2e_compactor_daemon_health;
#[path = "e2e_compactor_stall_and_prefix_faults.rs"]
mod e2e_compactor_stall_and_prefix_faults;
#[path = "e2e_s3_endpoint_region_guard.rs"]
mod e2e_s3_endpoint_region_guard;
#[path = "e2e_custom_table_compact_continues.rs"]
mod e2e_custom_table_compact_continues;
#[path = "e2e_columnar_ingest_crash.rs"]
mod e2e_columnar_ingest_crash;
#[path = "e2e_compactor_tombstone_no_resurrection.rs"]
mod e2e_compactor_tombstone_no_resurrection;
#[path = "e2e_lww_tombstone_wal.rs"]
mod e2e_lww_tombstone_wal;
#[path = "e2e_wal_pitr_exact.rs"]
mod e2e_wal_pitr_exact;
#[path = "e2e_restore_pitr.rs"]
mod e2e_restore_pitr;
#[path = "e2e_span_delete_wal.rs"]
mod e2e_span_delete_wal;
#[path = "e2e_streaming_custom_table_snapshot.rs"]
mod e2e_streaming_custom_table_snapshot;
#[path = "e2e_sync_autoflush_bg_race.rs"]
mod e2e_sync_autoflush_bg_race;
// Matches LockedBundle's OS-lock cfg; the marker fallback unlinks its sidecar.
#[cfg(any(unix, windows))]
#[path = "e2e_embedded_tdb_lock_portable.rs"]
mod e2e_embedded_tdb_lock_portable;
#[cfg(unix)]
#[path = "e2e_embedded_tdb_lock_recovery.rs"]
mod e2e_embedded_tdb_lock_recovery;
#[path = "e2e_lww_ivf_persistence.rs"]
mod e2e_lww_ivf_persistence;
#[path = "e2e_ivf_post_build_flush.rs"]
mod e2e_ivf_post_build_flush;
#[path = "e2e_eval_lsm_compaction_storage.rs"]
mod e2e_eval_lsm_compaction_storage;
#[path = "e2e_v06_prod_parity_and_petabyte.rs"]
mod e2e_v06_prod_parity_and_petabyte;
#[path = "e2e_v07_petabyte_storage.rs"]
mod e2e_v07_petabyte_storage;
#[path = "e2e_v08_stateless_s3_ingest.rs"]
mod e2e_v08_stateless_s3_ingest;
#[path = "e2e_v09_lossless_ids_and_lww_isolation.rs"]
mod e2e_v09_lossless_ids_and_lww_isolation;
#[path = "e2e_v09_stateless_s3_server.rs"]
mod e2e_v09_stateless_s3_server;
#[path = "e2e_v104_ctseg_filter_pushdown.rs"]
mod e2e_v104_ctseg_filter_pushdown;
#[path = "e2e_v104_gcs_and_bulk_convert.rs"]
mod e2e_v104_gcs_and_bulk_convert;
#[path = "e2e_v105_cold_gcs_keepalive_and_parallel.rs"]
mod e2e_v105_cold_gcs_keepalive_and_parallel;
#[path = "e2e_v10_disk_custom_tables_and_schema_evolution.rs"]
mod e2e_v10_disk_custom_tables_and_schema_evolution;
#[path = "e2e_v10_unified_backup_and_spans_schema.rs"]
mod e2e_v10_unified_backup_and_spans_schema;
#[path = "e2e_v112_stateless_readers_cutover.rs"]
mod e2e_v112_stateless_readers_cutover;
#[path = "e2e_v113_ctidx_cold_object_store_bench.rs"]
mod e2e_v113_ctidx_cold_object_store_bench;
#[path = "e2e_v113_ctidx_lifecycle.rs"]
mod e2e_v113_ctidx_lifecycle;
#[path = "e2e_v113_ctidx_pushdown.rs"]
mod e2e_v113_ctidx_pushdown;
#[path = "e2e_v122_asof_ttl_and_bi_cert.rs"]
mod e2e_v122_asof_ttl_and_bi_cert;
#[path = "e2e_v123_adaptive_codecs_and_plan_feedback.rs"]
mod e2e_v123_adaptive_codecs_and_plan_feedback;
#[path = "e2e_v160_vectorized_ctseg.rs"]
mod e2e_v160_vectorized_ctseg;
#[path = "e2e_v170_pipelined_ctseg_joins.rs"]
mod e2e_v170_pipelined_ctseg_joins;
#[path = "e2e_join_kernel_parity.rs"]
mod e2e_join_kernel_parity;
#[path = "e2e_storage_manifest_chunk_zidx_hardening.rs"]
mod e2e_storage_manifest_chunk_zidx_hardening;
#[path = "e2e_v181_lww_compaction_flag.rs"]
mod e2e_v181_lww_compaction_flag;
#[path = "e2e_v181_lww_full_reconcile_operator_only.rs"]
mod e2e_v181_lww_full_reconcile_operator_only;
#[path = "e2e_v190_compaction_dag.rs"]
mod e2e_v190_compaction_dag;
#[path = "e2e_encryption_and_compliance_gates.rs"]
mod e2e_encryption_and_compliance_gates;
#[path = "e2e_tls_flight_cluster_and_s3.rs"]
mod e2e_tls_flight_cluster_and_s3;
#[path = "e2e_wire_protocol_and_coordinator_parity.rs"]
mod e2e_wire_protocol_and_coordinator_parity;
#[path = "gdpr_purge_trace_linked_lsm.rs"]
mod gdpr_purge_trace_linked_lsm;
#[path = "manifest_wal_recovery.rs"]
mod manifest_wal_recovery;
#[path = "multimodal_tiering_enterprise.rs"]
mod multimodal_tiering_enterprise;
#[path = "shadow_diff_cutoff_engine.rs"]
mod shadow_diff_cutoff_engine;
#[path = "view_lww_budget_and_concurrency.rs"]
mod view_lww_budget_and_concurrency;
#[path = "sync_multimodal_track_clock.rs"]
mod sync_multimodal_track_clock;
#[path = "view_lww_old_reader_compat.rs"]
mod view_lww_old_reader_compat;
#[path = "media_slice_cap_and_lock.rs"]
mod media_slice_cap_and_lock;
#[path = "span_view_lww_replay.rs"]
mod span_view_lww_replay;
#[path = "e2e_object_store_primary_manifest_refresh.rs"]
mod e2e_object_store_primary_manifest_refresh;
#[path = "e2e_vector_hnsw_ivf_lww_erasure.rs"]
mod e2e_vector_hnsw_ivf_lww_erasure;
#[path = "iceberg_timestamp_monotonicity.rs"]
mod iceberg_timestamp_monotonicity;
#[path = "whole_row_lww_property.rs"]
mod whole_row_lww_property;
#[path = "e2e_mv_legacy_unsupported_expression_diagnostics.rs"]
mod e2e_mv_legacy_unsupported_expression_diagnostics;
#[path = "e2e_span_compaction_write_order_and_partial_merge.rs"]
mod e2e_span_compaction_write_order_and_partial_merge;
#[path = "e2e_delete_spans_lww_merged.rs"]
mod e2e_delete_spans_lww_merged;
#[path = "e2e_custom_table_reads_alters_and_flush.rs"]
mod e2e_custom_table_reads_alters_and_flush;
#[path = "ffi_save_regression.rs"]
mod ffi_save_regression;
#[path = "ffi_transaction_regression.rs"]
mod ffi_transaction_regression;
