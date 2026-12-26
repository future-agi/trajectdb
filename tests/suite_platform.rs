//! Consolidated integration test harness: HTTP, gRPC, OTLP, Flight, SDK, CLI, and platform suites.

#[path = "support/ports.rs"]
mod ports;
#[path = "support/postgres.rs"]
mod postgres_fixture;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[path = "adversarial_fuzz.rs"]
mod adversarial_fuzz;
#[path = "ci_required_gate.rs"]
mod ci_required_gate;
#[path = "concurrency_stress.rs"]
mod concurrency_stress;
#[path = "e2e_alerts_cdc_atql_pgwire_pricing.rs"]
mod e2e_alerts_cdc_atql_pgwire_pricing;
#[path = "e2e_edge_sql_recall_and_sync_blobs.rs"]
mod e2e_edge_sql_recall_and_sync_blobs;
#[cfg(unix)]
#[path = "e2e_http_scale_admission.rs"]
mod e2e_http_scale_admission;
#[path = "e2e_stateless_reader_sql_insert_promote_and_ui.rs"]
mod e2e_stateless_reader_sql_insert_promote_and_ui;
#[path = "e2e_branch_writes_lake_refresh_retention.rs"]
mod e2e_branch_writes_lake_refresh_retention;
#[path = "e2e_mcap_robotics_pgwire_experiments_geo.rs"]
mod e2e_mcap_robotics_pgwire_experiments_geo;
#[cfg(feature = "full")]
#[path = "e2e_wire_flight_otlp_sdk_compat.rs"]
mod e2e_wire_flight_otlp_sdk_compat;
#[path = "e2e_streaming_kafka_compressed_and_nats_checkpoints.rs"]
mod e2e_streaming_kafka_compressed_and_nats_checkpoints;
#[path = "e2e_sdk_idempotency_routes.rs"]
mod e2e_sdk_idempotency_routes;
#[cfg(unix)]
#[path = "e2e_soak_vm_isolation.rs"]
mod e2e_soak_vm_isolation;
#[path = "e2e_stream_consumers.rs"]
mod e2e_stream_consumers;
#[path = "e2e_health_listener_concurrency.rs"]
mod e2e_health_listener_concurrency;
#[path = "e2e_cluster_bench_docs.rs"]
mod e2e_cluster_bench_docs;
#[path = "e2e_identity_consumers.rs"]
mod e2e_identity_consumers;
#[path = "e2e_count_distinct_exact.rs"]
mod e2e_count_distinct_exact;
#[path = "e2e_video_store_docs.rs"]
mod e2e_video_store_docs;
#[path = "e2e_native_tcp_variant_utf8_cast.rs"]
mod e2e_native_tcp_variant_utf8_cast;
#[path = "e2e_rustsec_claims_docs.rs"]
mod e2e_rustsec_claims_docs;
#[path = "e2e_tidx_binding_and_fuzzy_suggest.rs"]
mod e2e_tidx_binding_and_fuzzy_suggest;
#[path = "e2e_wire_hardening.rs"]
mod e2e_wire_hardening;
#[path = "e2e_named_key_persistence.rs"]
mod e2e_named_key_persistence;
#[cfg(unix)]
#[path = "e2e_wasm_opt_rejected_candidate.rs"]
mod e2e_wasm_opt_rejected_candidate;
#[cfg(feature = "full")]
#[path = "e2e_doc_runners.rs"]
mod e2e_doc_runners;
#[cfg(feature = "full")]
#[path = "e2e_native_tcp_insert_formats.rs"]
mod e2e_native_tcp_insert_formats;
#[cfg(feature = "full")]
#[path = "e2e_docs_ci.rs"]
mod e2e_docs_ci;
#[cfg(unix)]
#[path = "e2e_wasm_budget_gate.rs"]
mod e2e_wasm_budget_gate;
#[path = "e2e_dml_subqueries.rs"]
mod e2e_dml_subqueries;
#[path = "e2e_extract_greedy_captures.rs"]
mod e2e_extract_greedy_captures;
#[path = "e2e_unicode_ci_pruning.rs"]
mod e2e_unicode_ci_pruning;
#[path = "e2e_attr_mixed_int_float.rs"]
mod e2e_attr_mixed_int_float;
#[path = "e2e_rebalance_consistency.rs"]
mod e2e_rebalance_consistency;
#[path = "e2e_similarity_identity.rs"]
mod e2e_similarity_identity;
#[path = "e2e_custom_idempotency.rs"]
mod e2e_custom_idempotency;
#[path = "e2e_append_entries_size_cap.rs"]
mod e2e_append_entries_size_cap;
#[path = "e2e_duplicate_columns_http_cli.rs"]
mod e2e_duplicate_columns_http_cli;
#[path = "e2e_demo_args.rs"]
mod e2e_demo_args;
#[path = "e2e_cli_subcommand_help.rs"]
mod e2e_cli_subcommand_help;
#[path = "e2e_write_deadline.rs"]
mod e2e_write_deadline;
#[path = "e2e_rate_limit_principals.rs"]
mod e2e_rate_limit_principals;
#[path = "e2e_subscripts.rs"]
mod e2e_subscripts;
#[path = "e2e_sum_if_zero_matches.rs"]
mod e2e_sum_if_zero_matches;
#[path = "e2e_week_mode.rs"]
mod e2e_week_mode;
#[path = "e2e_quantile_exact_ch.rs"]
mod e2e_quantile_exact_ch;
#[path = "e2e_datediff.rs"]
mod e2e_datediff;
#[path = "e2e_hybrid_search_rrf.rs"]
mod e2e_hybrid_search_rrf;
#[path = "e2e_brand_asset_figures.rs"]
mod e2e_brand_asset_figures;
#[path = "e2e_with_rollup.rs"]
mod e2e_with_rollup;
#[path = "e2e_setop_precedence.rs"]
mod e2e_setop_precedence;
#[path = "e2e_cast_type_aliases.rs"]
mod e2e_cast_type_aliases;
#[path = "e2e_calendar_interval.rs"]
mod e2e_calendar_interval;
#[path = "e2e_api_keys_revocation.rs"]
mod e2e_api_keys_revocation;
#[path = "e2e_local_lake.rs"]
mod e2e_local_lake;
#[path = "e2e_iceberg_types.rs"]
mod e2e_iceberg_types;
#[path = "e2e_array_attr_paths.rs"]
mod e2e_array_attr_paths;
#[path = "e2e_dynamic_defaults.rs"]
mod e2e_dynamic_defaults;
#[cfg(feature = "full")]
#[path = "e2e_searchbench_scorecards.rs"]
mod e2e_searchbench_scorecards;
#[cfg(unix)]
#[path = "e2e_bundle_limit.rs"]
mod e2e_bundle_limit;
#[path = "e2e_container_text.rs"]
mod e2e_container_text;
#[path = "e2e_annotations_diff_pareto.rs"]
mod e2e_annotations_diff_pareto;
#[path = "e2e_experiment_diff_membership.rs"]
mod e2e_experiment_diff_membership;
#[path = "e2e_media_chunk_transcript_rebuild.rs"]
mod e2e_media_chunk_transcript_rebuild;
#[path = "e2e_attribute_types.rs"]
mod e2e_attribute_types;
#[path = "e2e_wide_attributes.rs"]
mod e2e_wide_attributes;
#[path = "e2e_fast_rows_end_ns.rs"]
mod e2e_fast_rows_end_ns;
#[path = "e2e_now_interval_and_buckets.rs"]
mod e2e_now_interval_and_buckets;
#[path = "e2e_branch_identity.rs"]
mod e2e_branch_identity;
#[path = "e2e_contamination_later_turn_prompts.rs"]
mod e2e_contamination_later_turn_prompts;
#[path = "e2e_rollout_forest_multiturn.rs"]
mod e2e_rollout_forest_multiturn;
#[path = "e2e_search_text_arity.rs"]
mod e2e_search_text_arity;
#[path = "e2e_search_text_field_parity.rs"]
mod e2e_search_text_field_parity;
#[path = "e2e_object_store_owner.rs"]
mod e2e_object_store_owner;
#[path = "e2e_startup_probe.rs"]
mod e2e_startup_probe;
#[path = "e2e_attribute_literals.rs"]
mod e2e_attribute_literals;
#[path = "e2e_interval_week_and_time_bucket.rs"]
mod e2e_interval_week_and_time_bucket;
#[path = "e2e_stream_cursor.rs"]
mod e2e_stream_cursor;
#[path = "e2e_raft_plain_control_bind.rs"]
mod e2e_raft_plain_control_bind;
#[path = "e2e_native_tcp_column_types.rs"]
mod e2e_native_tcp_column_types;
#[path = "e2e_clickbench_scorecard.rs"]
mod e2e_clickbench_scorecard;
#[path = "e2e_default_deny_table_acl.rs"]
mod e2e_default_deny_table_acl;
#[path = "e2e_float_to_text.rs"]
mod e2e_float_to_text;
#[path = "e2e_origin_host_cors.rs"]
mod e2e_origin_host_cors;
#[path = "e2e_oidc_no_local_role_escalation.rs"]
mod e2e_oidc_no_local_role_escalation;
#[path = "e2e_otlp_retry_status.rs"]
mod e2e_otlp_retry_status;
#[path = "e2e_otlp_drain_idempotency_and_enospc_metrics.rs"]
mod e2e_otlp_drain_idempotency_and_enospc_metrics;
#[path = "e2e_pcm16_lossless.rs"]
mod e2e_pcm16_lossless;
#[path = "e2e_percentile_disc.rs"]
mod e2e_percentile_disc;
#[path = "e2e_pgwire_scram_bare_keys.rs"]
mod e2e_pgwire_scram_bare_keys;
#[path = "e2e_wan_pii_redaction.rs"]
mod e2e_wan_pii_redaction;
#[path = "e2e_idempotent_apply.rs"]
mod e2e_idempotent_apply;
#[path = "e2e_live_rebalance.rs"]
mod e2e_live_rebalance;
#[path = "e2e_tseg_crc32c.rs"]
mod e2e_tseg_crc32c;
#[path = "e2e_upper_tidx_pruning.rs"]
mod e2e_upper_tidx_pruning;
#[path = "e2e_cohere_scorecard.rs"]
mod e2e_cohere_scorecard;
#[path = "e2e_min_max_int64.rs"]
mod e2e_min_max_int64;
#[path = "e2e_exact_quantiles.rs"]
mod e2e_exact_quantiles;
#[path = "e2e_3vl_and_falsy.rs"]
mod e2e_3vl_and_falsy;
#[path = "e2e_interval_aggregates.rs"]
mod e2e_interval_aggregates;
#[path = "e2e_live_pg_v2_suite.rs"]
mod e2e_live_pg_v2_suite;
#[path = "e2e_datasets_snapshots_and_routes.rs"]
mod e2e_datasets_snapshots_and_routes;
#[path = "e2e_tpch_stats_scripts.rs"]
mod e2e_tpch_stats_scripts;
#[path = "e2e_v05_papers.rs"]
mod e2e_v05_papers;
#[path = "e2e_v09_http_tcp_custom_tables.rs"]
mod e2e_v09_http_tcp_custom_tables;
#[path = "e2e_v103_solid_merkle_and_fast_queries.rs"]
mod e2e_v103_solid_merkle_and_fast_queries;
#[path = "e2e_v10_cli_migrate_and_admin.rs"]
mod e2e_v10_cli_migrate_and_admin;
#[path = "e2e_v10_http_ingest_builtin_extensions.rs"]
mod e2e_v10_http_ingest_builtin_extensions;
#[path = "e2e_v10_maintenance_and_types.rs"]
mod e2e_v10_maintenance_and_types;
#[path = "e2e_v10_real_futureagi_migrations.rs"]
mod e2e_v10_real_futureagi_migrations;
#[path = "e2e_v10_tcp_fuzz_and_schema_protocol.rs"]
mod e2e_v10_tcp_fuzz_and_schema_protocol;
#[path = "e2e_v110_dist_rlvr_per_grpo.rs"]
mod e2e_v110_dist_rlvr_per_grpo;
#[cfg(feature = "full")]
#[path = "e2e_v110_http_mcp_sdk_integration.rs"]
mod e2e_v110_http_mcp_sdk_integration;
#[path = "e2e_v110_flight_iceberg_sdks_hardening.rs"]
mod e2e_v110_flight_iceberg_sdks_hardening;
#[cfg(feature = "full")]
#[path = "e2e_v110_video_gop_spatial_4d.rs"]
mod e2e_v110_video_gop_spatial_4d;
#[path = "e2e_v111_external_lake_federation.rs"]
mod e2e_v111_external_lake_federation;
#[cfg(feature = "full")]
#[path = "e2e_v111_http_mcp_sdk_integration.rs"]
mod e2e_v111_http_mcp_sdk_integration;
#[path = "e2e_v111_columnar_compression_and_morsel_exec.rs"]
mod e2e_v111_columnar_compression_and_morsel_exec;
#[path = "e2e_v112_ecosystem_ch_pg_wire.rs"]
mod e2e_v112_ecosystem_ch_pg_wire;
#[path = "e2e_v112_hybrid_search_cbo.rs"]
mod e2e_v112_hybrid_search_cbo;
#[path = "e2e_v112_cli_reader_drain.rs"]
mod e2e_v112_cli_reader_drain;
#[path = "e2e_v113_pg_mirror_cdc.rs"]
mod e2e_v113_pg_mirror_cdc;
#[path = "e2e_v113_ctseg_io_pruning_and_groupby_parity.rs"]
mod e2e_v113_ctseg_io_pruning_and_groupby_parity;
#[path = "e2e_v115_tpch_22q_regression.rs"]
mod e2e_v115_tpch_22q_regression;
#[path = "e2e_v116_jsonbench_regression.rs"]
mod e2e_v116_jsonbench_regression;
#[path = "e2e_v120_compressed_domain_execution.rs"]
mod e2e_v120_compressed_domain_execution;
#[path = "e2e_v121_tpch_22q_and_concurrent_soak.rs"]
mod e2e_v121_tpch_22q_and_concurrent_soak;
#[path = "e2e_v125_sql_ttl_regex_and_tx_regressions.rs"]
mod e2e_v125_sql_ttl_regex_and_tx_regressions;
#[path = "e2e_v126_rls_lww_mtls_and_dialect_regressions.rs"]
mod e2e_v126_rls_lww_mtls_and_dialect_regressions;
#[path = "e2e_v127_utf8_wal_tape_vacuum_and_ivf_regressions.rs"]
mod e2e_v127_utf8_wal_tape_vacuum_and_ivf_regressions;
#[path = "e2e_v128_pg_cdc_2pc_backfill_and_bm25_regressions.rs"]
mod e2e_v128_pg_cdc_2pc_backfill_and_bm25_regressions;
#[path = "e2e_v130_vectorized_indexes_and_mv_rewrite.rs"]
mod e2e_v130_vectorized_indexes_and_mv_rewrite;
#[path = "e2e_iceberg_rest_catalog_and_deflate.rs"]
mod e2e_iceberg_rest_catalog_and_deflate;
#[path = "e2e_v140_simd_cbo_rlvr_iceberg.rs"]
mod e2e_v140_simd_cbo_rlvr_iceberg;
#[path = "e2e_v170_analytics_engine.rs"]
mod e2e_v170_analytics_engine;
#[path = "e2e_v170_dag_algebra.rs"]
mod e2e_v170_dag_algebra;
#[path = "e2e_v180_multi_cipher_vault_apple.rs"]
mod e2e_v180_multi_cipher_vault_apple;
#[path = "e2e_v180_multibit_rabitq.rs"]
mod e2e_v180_multibit_rabitq;
#[path = "e2e_v190_cow_branching.rs"]
mod e2e_v190_cow_branching;
#[path = "e2e_v190_dlpack_training_feeder.rs"]
mod e2e_v190_dlpack_training_feeder;
#[path = "e2e_v190_flight_recorder.rs"]
mod e2e_v190_flight_recorder;
#[path = "e2e_v190_http_mcp_sdk_integration.rs"]
mod e2e_v190_http_mcp_sdk_integration;
#[path = "e2e_v190_post_quantum_proofs.rs"]
mod e2e_v190_post_quantum_proofs;
#[path = "e2e_v190_robotics_voice_mcap.rs"]
mod e2e_v190_robotics_voice_mcap;
#[path = "e2e_v190_streaming_alerts.rs"]
mod e2e_v190_streaming_alerts;
#[path = "e2e_zoned_datetime64_sql_native_parity.rs"]
mod e2e_zoned_datetime64_sql_native_parity;
#[path = "merkle_dedup.rs"]
mod merkle_dedup;
#[path = "no_silent_skip_lint.rs"]
mod no_silent_skip_lint;
#[path = "oidc_settings.rs"]
mod oidc_settings;
#[path = "otlp_ingest.rs"]
mod otlp_ingest;
#[path = "otlp_semantics.rs"]
mod otlp_semantics;
#[path = "regex_crate_differential.rs"]
mod regex_crate_differential;
#[path = "release_artifacts_manifest.rs"]
mod release_artifacts_manifest;
#[path = "rl_memory_robotics.rs"]
mod rl_memory_robotics;
#[path = "searchbench_v3_build_note.rs"]
mod searchbench_v3_build_note;
#[cfg(unix)]
#[path = "soak_script_guard.rs"]
mod soak_script_guard;
#[path = "table_write_grants.rs"]
mod table_write_grants;
#[path = "live_pg_ci_gate.rs"]
mod live_pg_ci_gate;
#[path = "cipher_suite_names.rs"]
mod cipher_suite_names;
#[path = "fuzz_matrix_check.rs"]
mod fuzz_matrix_check;
#[path = "ghcr_owner_lint.rs"]
mod ghcr_owner_lint;
#[path = "media_track_create_oracle.rs"]
mod media_track_create_oracle;
#[path = "metric_badge_writers.rs"]
mod metric_badge_writers;
#[path = "kdf_hardening.rs"]
mod kdf_hardening;
#[path = "crypto_hardening.rs"]
mod crypto_hardening;
#[path = "media_size_caps.rs"]
mod media_size_caps;
#[path = "release_assets_lint.rs"]
mod release_assets_lint;
#[path = "bench_table_checks.rs"]
mod bench_table_checks;
#[path = "typed_rows_write_scope.rs"]
mod typed_rows_write_scope;
#[path = "federated_read_isolation.rs"]
mod federated_read_isolation;
#[path = "sql_numeric_comparison_parity.rs"]
mod sql_numeric_comparison_parity;
#[path = "mv_seen_runs_write_amplification.rs"]
mod mv_seen_runs_write_amplification;
#[path = "custom_table_concurrent_wal_recovery.rs"]
mod custom_table_concurrent_wal_recovery;
#[path = "catalog_delta_metadata_bounds.rs"]
mod catalog_delta_metadata_bounds;
#[path = "media_track_id_prefix.rs"]
mod media_track_id_prefix;
#[path = "model_cost_estimation.rs"]
mod model_cost_estimation;
#[path = "out_of_order_media_chunks.rs"]
mod out_of_order_media_chunks;
#[path = "cli_role_grants_persistence.rs"]
mod cli_role_grants_persistence;
#[path = "cli_roles_reconciliation.rs"]
mod cli_roles_reconciliation;
#[path = "attestation_report_signatures.rs"]
mod attestation_report_signatures;
#[path = "named_key_retirement_catalog.rs"]
mod named_key_retirement_catalog;
#[path = "voice_and_multimodal_streams.rs"]
mod voice_and_multimodal_streams;
#[path = "e2e_wire_exports_shutdown_tidx_webui_otlp.rs"]
mod e2e_wire_exports_shutdown_tidx_webui_otlp;
#[path = "e2e_wire_native_params_int128_pgwire_types_and_414.rs"]
mod e2e_wire_native_params_int128_pgwire_types_and_414;
#[path = "e2e_mcp_ch_http_csv_params_and_correlated_subqueries.rs"]
mod e2e_mcp_ch_http_csv_params_and_correlated_subqueries;
#[path = "wide_attrs_and_multilevel.rs"]
mod wide_attrs_and_multilevel;
