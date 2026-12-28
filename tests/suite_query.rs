//! Consolidated integration test harness: SQL, ATQL, full-text, vector, and query engine suites.

#[allow(dead_code)]
#[path = "support/clickhouse_native.rs"]
mod clickhouse_native;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/require.rs"]
mod require;

#[path = "e2e_columnar_agg_extras.rs"]
mod e2e_columnar_agg_extras;
#[path = "e2e_columnar_storage_and_agg_parity.rs"]
mod e2e_columnar_storage_and_agg_parity;
#[path = "e2e_datetime64_instants_and_epochs.rs"]
mod e2e_datetime64_instants_and_epochs;
#[path = "e2e_clickhouse_tuple_function_types.rs"]
mod e2e_clickhouse_tuple_function_types;
#[path = "e2e_dictionaries_lifetime_atomic_cache_and_errors.rs"]
mod e2e_dictionaries_lifetime_atomic_cache_and_errors;
#[path = "e2e_hastoken_and_flush.rs"]
mod e2e_hastoken_and_flush;
#[path = "e2e_sql_planner_and_expression_semantics.rs"]
mod e2e_sql_planner_and_expression_semantics;
#[path = "e2e_ivf_delta_tenant_isolation.rs"]
mod e2e_ivf_delta_tenant_isolation;
#[path = "e2e_join_exact_integer_aggregates.rs"]
mod e2e_join_exact_integer_aggregates;
#[path = "e2e_pgwire_copy_relations_ndarrays_dates.rs"]
mod e2e_pgwire_copy_relations_ndarrays_dates;
#[path = "e2e_query_limits_cancel_and_arrayjoin_count.rs"]
mod e2e_query_limits_cancel_and_arrayjoin_count;
#[path = "e2e_quoted_keyword_identifiers.rs"]
mod e2e_quoted_keyword_identifiers;
#[path = "e2e_sql_trajectory_session_atql_scoping.rs"]
mod e2e_sql_trajectory_session_atql_scoping;
#[path = "e2e_clickhouse_native_utf8.rs"]
mod e2e_clickhouse_native_utf8;
#[path = "e2e_correlated_subquery_errors.rs"]
mod e2e_correlated_subquery_errors;
#[path = "e2e_hybrid_route_proof.rs"]
mod e2e_hybrid_route_proof;
#[path = "e2e_date_trunc.rs"]
mod e2e_date_trunc;
#[path = "e2e_like_escape_parity.rs"]
mod e2e_like_escape_parity;
#[path = "e2e_query_qualification.rs"]
mod e2e_query_qualification;
#[path = "e2e_bm25_exactness.rs"]
mod e2e_bm25_exactness;
#[path = "e2e_clickhouse_funcs.rs"]
mod e2e_clickhouse_funcs;
#[path = "e2e_regex_escapes.rs"]
mod e2e_regex_escapes;
#[path = "e2e_query_cache_volatile.rs"]
mod e2e_query_cache_volatile;
#[path = "e2e_stddev_overflow_where_agg.rs"]
mod e2e_stddev_overflow_where_agg;
#[path = "e2e_cache_pricing.rs"]
mod e2e_cache_pricing;
#[path = "e2e_score_tombstones.rs"]
mod e2e_score_tombstones;
#[path = "e2e_readme_trajectory_join.rs"]
mod e2e_readme_trajectory_join;
#[path = "e2e_http_keepalive_governor_fairness.rs"]
mod e2e_http_keepalive_governor_fairness;
#[path = "e2e_join_limits.rs"]
mod e2e_join_limits;
#[path = "e2e_clickhouse_dialect.rs"]
mod e2e_clickhouse_dialect;
#[path = "e2e_clickhouse_dialect_full_paths.rs"]
mod e2e_clickhouse_dialect_full_paths;
#[path = "e2e_query_limit_errors.rs"]
mod e2e_query_limit_errors;
#[path = "e2e_query_governor.rs"]
mod e2e_query_governor;
#[path = "e2e_ivf_maintenance.rs"]
mod e2e_ivf_maintenance;
#[path = "e2e_clickhouse_http_formats.rs"]
mod e2e_clickhouse_http_formats;
#[path = "e2e_vector_alias_order.rs"]
mod e2e_vector_alias_order;
#[path = "e2e_vector_dimensions.rs"]
mod e2e_vector_dimensions;
#[path = "e2e_tx_scope.rs"]
mod e2e_tx_scope;
#[path = "e2e_left_join_null_pad.rs"]
mod e2e_left_join_null_pad;
#[path = "e2e_window_limits_and_scaling.rs"]
mod e2e_window_limits_and_scaling;
#[path = "e2e_mv_ddl_validation.rs"]
mod e2e_mv_ddl_validation;
#[path = "e2e_custom_mv_datetime_bucket.rs"]
mod e2e_custom_mv_datetime_bucket;
#[path = "e2e_mv_rewrite_o1_coverage.rs"]
mod e2e_mv_rewrite_o1_coverage;
#[path = "e2e_bm25_score_spans.rs"]
mod e2e_bm25_score_spans;
#[path = "e2e_span_exports.rs"]
mod e2e_span_exports;
#[path = "e2e_query_idempotency.rs"]
mod e2e_query_idempotency;
#[path = "e2e_score_comment_metadata.rs"]
mod e2e_score_comment_metadata;
#[path = "e2e_query_url_decode.rs"]
mod e2e_query_url_decode;
#[path = "e2e_trace_media_error_codes.rs"]
mod e2e_trace_media_error_codes;
#[path = "e2e_unicode_cjk_bm25_matches.rs"]
mod e2e_unicode_cjk_bm25_matches;
#[path = "e2e_oidc_onboarding_timing.rs"]
mod e2e_oidc_onboarding_timing;
#[path = "e2e_stats_cardinality_and_eval_counts.rs"]
mod e2e_stats_cardinality_and_eval_counts;
#[path = "e2e_score_identity_docs.rs"]
mod e2e_score_identity_docs;
#[path = "e2e_span_mv_hardening.rs"]
mod e2e_span_mv_hardening;
#[path = "e2e_serve_query_cache_switch.rs"]
mod e2e_serve_query_cache_switch;
#[path = "e2e_q28_regex_ast.rs"]
mod e2e_q28_regex_ast;
#[path = "e2e_v06_lossless_codecs.rs"]
mod e2e_v06_lossless_codecs;
#[path = "e2e_v07_flight_sql_pgwire_and_chaos.rs"]
mod e2e_v07_flight_sql_pgwire_and_chaos;
#[path = "e2e_v08_clickhouse_compat_and_fst.rs"]
mod e2e_v08_clickhouse_compat_and_fst;
#[path = "e2e_v08_fst_inverted_index.rs"]
mod e2e_v08_fst_inverted_index;
#[path = "e2e_v09_clickhouse_native_tcp.rs"]
mod e2e_v09_clickhouse_native_tcp;
#[path = "e2e_v09_mv_dicts_custom_tables.rs"]
mod e2e_v09_mv_dicts_custom_tables;
#[path = "e2e_v09_sql_mv_dict_lossless.rs"]
mod e2e_v09_sql_mv_dict_lossless;
#[path = "e2e_v09_stateless_and_tcp_cli.rs"]
mod e2e_v09_stateless_and_tcp_cli;
#[path = "e2e_v104_eval_lsm_fast_scan.rs"]
mod e2e_v104_eval_lsm_fast_scan;
#[path = "e2e_v104_fulltext_and_trajectory_fast.rs"]
mod e2e_v104_fulltext_and_trajectory_fast;
#[path = "e2e_v104_sparse_sketch_and_governor.rs"]
mod e2e_v104_sparse_sketch_and_governor;
#[path = "e2e_v105_large_trace_and_hierarchy.rs"]
mod e2e_v105_large_trace_and_hierarchy;
#[path = "e2e_v10_real_futureagi_query_builders.rs"]
mod e2e_v10_real_futureagi_query_builders;
#[path = "e2e_v10_sql_schema_evolution.rs"]
mod e2e_v10_sql_schema_evolution;
#[path = "e2e_vector_and_embedded_bm25.rs"]
mod e2e_vector_and_embedded_bm25;
#[path = "e2e_v110_flight_sql_iceberg_v2.rs"]
mod e2e_v110_flight_sql_iceberg_v2;
#[cfg(feature = "full")]
#[path = "e2e_v110_sql_engine_integration.rs"]
mod e2e_v110_sql_engine_integration;
#[path = "e2e_v111_kafka_nats_mv_cdc.rs"]
mod e2e_v111_kafka_nats_mv_cdc;
#[path = "e2e_v112_otlp_flightsql_parity.rs"]
mod e2e_v112_otlp_flightsql_parity;
#[path = "e2e_v112_ctseg_sql_hotpath_execution.rs"]
mod e2e_v112_ctseg_sql_hotpath_execution;
#[path = "e2e_v112_engine_sql_integration.rs"]
mod e2e_v112_engine_sql_integration;
#[path = "e2e_v112_http_clickhouse_parity.rs"]
mod e2e_v112_http_clickhouse_parity;
#[path = "e2e_v113_hex32_codec.rs"]
mod e2e_v113_hex32_codec;
#[path = "e2e_v113_searchbench_sql_and_map.rs"]
mod e2e_v113_searchbench_sql_and_map;
#[path = "e2e_v114_sqlancer_and_clickbench_regression.rs"]
mod e2e_v114_sqlancer_and_clickbench_regression;
#[path = "e2e_v117_vectordbbench_hybrid_regression.rs"]
mod e2e_v117_vectordbbench_hybrid_regression;
#[path = "e2e_v180_learned_index.rs"]
mod e2e_v180_learned_index;
#[path = "e2e_sql_catalog_scores_and_atql_bounds.rs"]
mod e2e_sql_catalog_scores_and_atql_bounds;
#[path = "e2e_v180_sql_mcp_sdk_algebra_analytics.rs"]
mod e2e_v180_sql_mcp_sdk_algebra_analytics;
#[path = "e2e_v190_sql_engine_integration.rs"]
mod e2e_v190_sql_engine_integration;
#[path = "e2e_vectorized_h2o_and_shredded_minmax_parity.rs"]
mod e2e_vectorized_h2o_and_shredded_minmax_parity;
#[path = "eval_purge_versions.rs"]
mod eval_purge_versions;
#[path = "exact_rank_selection.rs"]
mod exact_rank_selection;
#[path = "flat_boolean_filters.rs"]
mod flat_boolean_filters;
#[path = "e2e_unversioned_span_rewrites_and_temporal_pgwire.rs"]
mod e2e_unversioned_span_rewrites_and_temporal_pgwire;
#[path = "function_inventory.rs"]
mod function_inventory;
#[path = "group_by_attr_agg_memory_budget.rs"]
mod group_by_attr_agg_memory_budget;
#[path = "postgres_clickhouse_sql.rs"]
mod postgres_clickhouse_sql;
#[path = "query_atql.rs"]
mod query_atql;
#[path = "residual_join_filters.rs"]
mod residual_join_filters;
#[path = "similar_to_filtered.rs"]
mod similar_to_filtered;
#[path = "span_ingest_validation.rs"]
mod span_ingest_validation;
#[path = "sql_tuple_in_orderby_window_double_precision.rs"]
mod sql_tuple_in_orderby_window_double_precision;
#[path = "statement_function_validation.rs"]
mod statement_function_validation;
#[path = "streaming_export_memory_budget.rs"]
mod streaming_export_memory_budget;
#[path = "ddl_create_if_not_exists_retry.rs"]
mod ddl_create_if_not_exists_retry;
#[path = "mv_ingest_incremental_index.rs"]
mod mv_ingest_incremental_index;
#[path = "e2e_lww_mixed_fast_count.rs"]
mod e2e_lww_mixed_fast_count;
#[path = "mv_work_stats.rs"]
mod mv_work_stats;
#[path = "e2e_regex_deadline_explain_and_guardrails.rs"]
mod e2e_regex_deadline_explain_and_guardrails;
#[path = "e2e_wide_int_optimize_legacy_and_groupby_topk.rs"]
mod e2e_wide_int_optimize_legacy_and_groupby_topk;
#[path = "e2e_derived_identity_merge_and_wide_int_fast_topk.rs"]
mod e2e_derived_identity_merge_and_wide_int_fast_topk;
#[path = "e2e_mv_map_missing_key_default_and_coalesce.rs"]
mod e2e_mv_map_missing_key_default_and_coalesce;
#[path = "e2e_radix_pass2_cancellation_and_deadline.rs"]
mod e2e_radix_pass2_cancellation_and_deadline;
#[path = "e2e_sql_edge_cases.rs"]
mod e2e_sql_edge_cases;
#[path = "e2e_sql_cbo_and_score_hardening.rs"]
mod e2e_sql_cbo_and_score_hardening;
#[path = "e2e_sql_result_and_memory_corrections.rs"]
mod e2e_sql_result_and_memory_corrections;
