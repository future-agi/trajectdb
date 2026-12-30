//! Consolidated integration test harness: cluster, Raft, coordinator, DST, and CDC suites.

mod cluster_http_common;
#[path = "support/pg_mirror_live.rs"]
mod pg_mirror_live;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/postgres.rs"]
mod postgres_fixture;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[path = "distributed_cluster.rs"]
mod distributed_cluster;
#[path = "dst_fault_injection.rs"]
mod dst_fault_injection;
#[path = "e2e_apply_level_2_adoption.rs"]
mod e2e_apply_level_2_adoption;
#[path = "e2e_apply_level_3_rolling_upgrade.rs"]
mod e2e_apply_level_3_rolling_upgrade;
#[path = "e2e_client_input_4xx_and_apply_permits.rs"]
mod e2e_client_input_4xx_and_apply_permits;
#[path = "e2e_compaction_limits_and_apply_parity.rs"]
mod e2e_compaction_limits_and_apply_parity;
#[path = "e2e_multiraft_legacy_alter_action_index.rs"]
mod e2e_multiraft_legacy_alter_action_index;
#[path = "e2e_cdc_live_backslash_pk_lookup.rs"]
mod e2e_cdc_live_backslash_pk_lookup;
#[path = "e2e_cdc_live_invalidated_slot_fail_closed.rs"]
mod e2e_cdc_live_invalidated_slot_fail_closed;
#[path = "e2e_cdc_live_alter_column_type_and_readd.rs"]
mod e2e_cdc_live_alter_column_type_and_readd;
#[path = "e2e_cdc_live_copy_cancel_and_abort.rs"]
mod e2e_cdc_live_copy_cancel_and_abort;
#[path = "e2e_cdc_live_replica_identity_index.rs"]
mod e2e_cdc_live_replica_identity_index;
#[path = "e2e_cdc_live_wal_lag_metrics.rs"]
mod e2e_cdc_live_wal_lag_metrics;
#[path = "e2e_cdc_live_pinned_gucs_parity.rs"]
mod e2e_cdc_live_pinned_gucs_parity;
#[path = "e2e_cdc_live_rename_column_attnum.rs"]
mod e2e_cdc_live_rename_column_attnum;
#[path = "e2e_cdc_live_keys_and_schema_history.rs"]
mod e2e_cdc_live_keys_and_schema_history;
#[path = "e2e_cdc_live_start_checks.rs"]
mod e2e_cdc_live_start_checks;
#[path = "e2e_cdc_live_table_copies.rs"]
mod e2e_cdc_live_table_copies;
#[path = "e2e_cdc_live_partitions.rs"]
mod e2e_cdc_live_partitions;
#[path = "e2e_cdc_live_replay.rs"]
mod e2e_cdc_live_replay;
#[path = "e2e_cdc_live_oversize_rows.rs"]
mod e2e_cdc_live_oversize_rows;
#[path = "e2e_cdc_sink_versioned_deletes.rs"]
mod e2e_cdc_sink_versioned_deletes;
#[path = "e2e_cluster_bench_node_metrics.rs"]
mod e2e_cluster_bench_node_metrics;
// Compiles examples/multinode_cluster_bench.rs, which requires the `full` feature.
#[cfg(feature = "full")]
#[path = "e2e_cluster_bench_require_uncached.rs"]
mod e2e_cluster_bench_require_uncached;
#[path = "e2e_coordinator_distributed_agg_merge.rs"]
mod e2e_coordinator_distributed_agg_merge;
#[path = "e2e_coordinator_limit_by_array_agg_nulls.rs"]
mod e2e_coordinator_limit_by_array_agg_nulls;
#[path = "e2e_geo_residency_and_wan_lww_convergence.rs"]
mod e2e_geo_residency_and_wan_lww_convergence;
#[path = "e2e_mixed_version_matrix.rs"]
mod e2e_mixed_version_matrix;
#[path = "e2e_multiraft_analyze_table_rls.rs"]
mod e2e_multiraft_analyze_table_rls;
#[path = "e2e_multiraft_apply_hydration_and_cold_halt.rs"]
mod e2e_multiraft_apply_hydration_and_cold_halt;
#[path = "e2e_multiraft_shard_snapshot_keyed_scope.rs"]
mod e2e_multiraft_shard_snapshot_keyed_scope;
#[path = "e2e_multiraft_statement_rights.rs"]
mod e2e_multiraft_statement_rights;
#[path = "e2e_pg_mirror_metadata_column_collision.rs"]
mod e2e_pg_mirror_metadata_column_collision;
#[path = "e2e_pg_mirror_pub_filters_and_ddl_recovery.rs"]
mod e2e_pg_mirror_pub_filters_and_ddl_recovery;
#[path = "e2e_pg_mirror_streaming_throughput_and_wal_lag.rs"]
mod e2e_pg_mirror_streaming_throughput_and_wal_lag;
#[path = "e2e_multiraft_auth_before_decompression.rs"]
mod e2e_multiraft_auth_before_decompression;
#[path = "e2e_coordinator_clickhouse_funcs.rs"]
mod e2e_coordinator_clickhouse_funcs;
#[path = "e2e_multiraft_peer_auth.rs"]
mod e2e_multiraft_peer_auth;
#[path = "e2e_multiraft_wiring_and_transfer.rs"]
mod e2e_multiraft_wiring_and_transfer;
#[path = "e2e_keyed_snapshot.rs"]
mod e2e_keyed_snapshot;
#[path = "e2e_multiraft_replication.rs"]
mod e2e_multiraft_replication;
#[path = "e2e_coord_single_shard_offset.rs"]
mod e2e_coord_single_shard_offset;
#[path = "e2e_coord_multiline_from.rs"]
mod e2e_coord_multiline_from;
#[path = "e2e_migration_history.rs"]
mod e2e_migration_history;
#[path = "e2e_cdc_idempotency_reset.rs"]
mod e2e_cdc_idempotency_reset;
#[path = "e2e_cdc_readd_table.rs"]
mod e2e_cdc_readd_table;
#[path = "e2e_coord_cache_counter.rs"]
mod e2e_coord_cache_counter;
#[path = "e2e_automatic_span_split.rs"]
mod e2e_automatic_span_split;
#[path = "e2e_coord_consistent_row_shape.rs"]
mod e2e_coord_consistent_row_shape;
#[path = "e2e_coord_route_parity.rs"]
mod e2e_coord_route_parity;
#[path = "e2e_coordinator_alias_lists_and_per_sample.rs"]
mod e2e_coordinator_alias_lists_and_per_sample;
#[path = "e2e_coordinator_voice_turn_arrays.rs"]
mod e2e_coordinator_voice_turn_arrays;
#[path = "e2e_coordinator_lerobot_export.rs"]
mod e2e_coordinator_lerobot_export;
#[path = "e2e_coordinator_arrow_schema_merge.rs"]
mod e2e_coordinator_arrow_schema_merge;
#[path = "e2e_pass_pow_k_and_leaderboard.rs"]
mod e2e_pass_pow_k_and_leaderboard;
#[path = "e2e_raft_replay_granularity.rs"]
mod e2e_raft_replay_granularity;
#[path = "e2e_coord_query_cache_stale.rs"]
mod e2e_coord_query_cache_stale;
#[path = "e2e_multiraft_apply_divergence.rs"]
mod e2e_multiraft_apply_divergence;
#[path = "e2e_raft_term_overflow.rs"]
mod e2e_raft_term_overflow;
#[path = "e2e_columnar_regexp_replace.rs"]
mod e2e_columnar_regexp_replace;
#[path = "e2e_wan_replication_binary.rs"]
mod e2e_wan_replication_binary;
#[path = "e2e_v07_distributed_shuffle_and_hotspots.rs"]
mod e2e_v07_distributed_shuffle_and_hotspots;
#[path = "e2e_v07_multi_raft_failover.rs"]
mod e2e_v07_multi_raft_failover;
#[path = "e2e_v08_multiraft_cli_and_migration.rs"]
mod e2e_v08_multiraft_cli_and_migration;
#[path = "e2e_v104_40migrations_and_sharding.rs"]
mod e2e_v104_40migrations_and_sharding;
#[path = "e2e_v104_coordinator_dremel_full.rs"]
mod e2e_v104_coordinator_dremel_full;
#[path = "e2e_v111_dist_shuffle_spill.rs"]
mod e2e_v111_dist_shuffle_spill;
#[path = "e2e_v111_geo_wan_replication.rs"]
mod e2e_v111_geo_wan_replication;
#[path = "e2e_v111_shuffle_split_and_helm_hardening.rs"]
mod e2e_v111_shuffle_split_and_helm_hardening;
#[path = "e2e_v111_shard_split_rebalance.rs"]
mod e2e_v111_shard_split_rebalance;
#[path = "e2e_wan_geo_default_allow_and_policy_backfill.rs"]
mod e2e_wan_geo_default_allow_and_policy_backfill;
#[cfg(feature = "full")]
#[path = "e2e_v111_sql_engine_coordinator_integration.rs"]
mod e2e_v111_sql_engine_coordinator_integration;
#[path = "e2e_v120_pg_cdc_wire_hardening.rs"]
mod e2e_v120_pg_cdc_wire_hardening;
#[path = "e2e_v180_cluster_wal_hardening.rs"]
mod e2e_v180_cluster_wal_hardening;
#[path = "e2e_v181_lww_dedup_marker_and_replication.rs"]
mod e2e_v181_lww_dedup_marker_and_replication;
#[path = "e2e_partial_span_merge_and_raft_sql_insert.rs"]
mod e2e_partial_span_merge_and_raft_sql_insert;
#[path = "enterprise_protocols_cdc_rls.rs"]
mod enterprise_protocols_cdc_rls;
#[path = "e2e_derived_attrs_string_limit_by_and_coordinator.rs"]
mod e2e_derived_attrs_string_limit_by_and_coordinator;
#[path = "e2e_coordinator_cross_shard_dml_subquery.rs"]
mod e2e_coordinator_cross_shard_dml_subquery;
#[path = "e2e_multiraft_export_invalid_filename.rs"]
mod e2e_multiraft_export_invalid_filename;

#[path = "e2e_coordinator_clock_merge.rs"]
mod e2e_coordinator_clock_merge;
#[path = "e2e_rights_refusal_text_matching.rs"]
mod e2e_rights_refusal_text_matching;

#[path = "coordinator_span_batch_validation.rs"]
mod coordinator_span_batch_validation;
