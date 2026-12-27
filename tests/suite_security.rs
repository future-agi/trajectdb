//! Consolidated integration test harness: security, auth, RLS, TLS, compliance, and audit suites.

#[path = "support/ports.rs"]
mod ports;
#[path = "support/raft_snapshot.rs"]
mod raft_snapshot;
#[path = "support/require.rs"]
mod require;

#[path = "audit_configuration.rs"]
mod audit_configuration;
#[path = "audit_local.rs"]
mod audit_local;
#[path = "audit_recovery.rs"]
mod audit_recovery;
#[path = "audit_upgrade.rs"]
mod audit_upgrade;
#[path = "clickhouse_http_readonly_enforcement.rs"]
mod clickhouse_http_readonly_enforcement;
#[path = "e2e_compliance_strict_schema_and_shred.rs"]
mod e2e_compliance_strict_schema_and_shred;
#[path = "e2e_dictionary_access_control.rs"]
mod e2e_dictionary_access_control;
#[path = "e2e_gdpr_vacuum_purge_visibility.rs"]
mod e2e_gdpr_vacuum_purge_visibility;
#[path = "e2e_media_ingest_and_scoped_admin_rls.rs"]
mod e2e_media_ingest_and_scoped_admin_rls;
#[path = "e2e_role_rls_branch_blob_scoping.rs"]
mod e2e_role_rls_branch_blob_scoping;
#[cfg(feature = "full")]
#[path = "e2e_perf_compliance_sdk_regressions.rs"]
mod e2e_perf_compliance_sdk_regressions;
#[path = "e2e_prove_trace_index_lookup.rs"]
mod e2e_prove_trace_index_lookup;
#[path = "e2e_security_durability_cli.rs"]
mod e2e_security_durability_cli;
#[path = "e2e_shred_key_wal_coord_cache_and_score_rls.rs"]
mod e2e_shred_key_wal_coord_cache_and_score_rls;
#[path = "e2e_auth_before_decompression.rs"]
mod e2e_auth_before_decompression;
#[path = "e2e_span_lww_rls_isolation.rs"]
mod e2e_span_lww_rls_isolation;
#[path = "e2e_audit_outcomes.rs"]
mod e2e_audit_outcomes;
#[path = "e2e_audit_wires.rs"]
mod e2e_audit_wires;
#[path = "e2e_dlpack_multistep_signals.rs"]
mod e2e_dlpack_multistep_signals;
#[path = "e2e_dlpack_hydrated_token_ids.rs"]
mod e2e_dlpack_hydrated_token_ids;
#[path = "e2e_reader_audit_log.rs"]
mod e2e_reader_audit_log;
#[path = "e2e_matches_negation_prefix_tokenizer.rs"]
mod e2e_matches_negation_prefix_tokenizer;
#[path = "e2e_audit_logs_tail_scan.rs"]
mod e2e_audit_logs_tail_scan;
#[path = "e2e_reader_replica_metrics.rs"]
mod e2e_reader_replica_metrics;
#[path = "e2e_builtin_insert_tenant_scope.rs"]
mod e2e_builtin_insert_tenant_scope;
#[path = "e2e_prove_trace_after_mutation.rs"]
mod e2e_prove_trace_after_mutation;
#[path = "e2e_reader_refresh_roles_rls.rs"]
mod e2e_reader_refresh_roles_rls;
#[path = "e2e_ingest_auth_success_durable.rs"]
mod e2e_ingest_auth_success_durable;
#[path = "e2e_grpc_preauth_exhaustion.rs"]
mod e2e_grpc_preauth_exhaustion;
#[path = "e2e_siem_audit_anchoring.rs"]
mod e2e_siem_audit_anchoring;
#[path = "e2e_read_only_key_material.rs"]
mod e2e_read_only_key_material;
#[path = "e2e_v07_enterprise_security.rs"]
mod e2e_v07_enterprise_security;
#[path = "e2e_v08_ingest_raft_and_compaction_regressions.rs"]
mod e2e_v08_ingest_raft_and_compaction_regressions;
#[path = "e2e_v08_scale_and_security_hardening.rs"]
mod e2e_v08_scale_and_security_hardening;
#[path = "e2e_v10_deep_audit_hardening.rs"]
mod e2e_v10_deep_audit_hardening;
#[path = "e2e_v110_kms_kmip_tee.rs"]
mod e2e_v110_kms_kmip_tee;
#[path = "e2e_v110_pq_mldsa_ed25519_tls.rs"]
mod e2e_v110_pq_mldsa_ed25519_tls;
#[path = "e2e_v110_crypto_kms_tee_hardening.rs"]
mod e2e_v110_crypto_kms_tee_hardening;
#[cfg(feature = "full")]
#[path = "e2e_v110_gdpr_lww_and_routes_hardening.rs"]
mod e2e_v110_gdpr_lww_and_routes_hardening;
#[path = "e2e_v110_video_spatial_rlvr_hardening.rs"]
mod e2e_v110_video_spatial_rlvr_hardening;
#[path = "e2e_v110_gdpr_cold_attach_lww.rs"]
mod e2e_v110_gdpr_cold_attach_lww;
#[path = "e2e_v111_post_compliance_fuzz.rs"]
mod e2e_v111_post_compliance_fuzz;
#[cfg(feature = "full")]
#[path = "e2e_v111_compliance_rbac_and_geo_hardening.rs"]
mod e2e_v111_compliance_rbac_and_geo_hardening;
#[path = "e2e_v111_geo_lake_isolation_hardening.rs"]
mod e2e_v111_geo_lake_isolation_hardening;
#[path = "e2e_v111_columnar_and_catalog_hardening.rs"]
mod e2e_v111_columnar_and_catalog_hardening;
#[path = "e2e_v111_streaming_cdc_hardening.rs"]
mod e2e_v111_streaming_cdc_hardening;
#[path = "e2e_v112_ctseg_and_remote_publish_hardening.rs"]
mod e2e_v112_ctseg_and_remote_publish_hardening;
#[path = "e2e_v112_reader_routing_and_catalog_hardening.rs"]
mod e2e_v112_reader_routing_and_catalog_hardening;
#[path = "e2e_v112_wire_auth_and_oidc_hardening.rs"]
mod e2e_v112_wire_auth_and_oidc_hardening;
#[path = "e2e_v112_grpc_flight_and_otlp_hardening.rs"]
mod e2e_v112_grpc_flight_and_otlp_hardening;
#[path = "e2e_v112_engine_rls_and_hybrid_hardening.rs"]
mod e2e_v112_engine_rls_and_hybrid_hardening;
#[path = "e2e_v113_ctidx_and_bm25_hardening.rs"]
mod e2e_v113_ctidx_and_bm25_hardening;
#[path = "e2e_v118_clickbench_tpch_agg_hardening.rs"]
mod e2e_v118_clickbench_tpch_agg_hardening;
#[path = "e2e_v119_sql_json_vector_hardening.rs"]
mod e2e_v119_sql_json_vector_hardening;
#[path = "e2e_v124_kafka_nats_stream_consumers.rs"]
mod e2e_v124_kafka_nats_stream_consumers;
#[path = "e2e_v180_crypto_kms_and_edge_hardening.rs"]
mod e2e_v180_crypto_kms_and_edge_hardening;
#[path = "e2e_v180_crypto_ctseg_and_sql_hardening.rs"]
mod e2e_v180_crypto_ctseg_and_sql_hardening;
#[path = "e2e_v180_crypto_indexes_and_engine_hardening.rs"]
mod e2e_v180_crypto_indexes_and_engine_hardening;
#[path = "e2e_v180_encryption_columns_tde.rs"]
mod e2e_v180_encryption_columns_tde;
#[path = "e2e_v180_encryption_whole_db.rs"]
mod e2e_v180_encryption_whole_db;
#[path = "e2e_v180_query_engine_hardening.rs"]
mod e2e_v180_query_engine_hardening;
#[path = "e2e_v180_security_isolation_hardening.rs"]
mod e2e_v180_security_isolation_hardening;
#[path = "e2e_v180_storage_io_and_codec_hardening.rs"]
mod e2e_v180_storage_io_and_codec_hardening;
#[path = "e2e_v190_engine_rbac_and_alerts_hardening.rs"]
mod e2e_v190_engine_rbac_and_alerts_hardening;
#[path = "e2e_v190_pq_dlpack_and_cow_hardening.rs"]
mod e2e_v190_pq_dlpack_and_cow_hardening;
#[path = "e2e_v190_robotics_codecs_and_mcap_hardening.rs"]
mod e2e_v190_robotics_codecs_and_mcap_hardening;
#[path = "legacy_user_erasure.rs"]
mod legacy_user_erasure;
#[path = "linked_span_rls.rs"]
mod linked_span_rls;
#[path = "span_view_erasure.rs"]
mod span_view_erasure;
#[path = "sql_insert_rls_and_waterfall_ui.rs"]
mod sql_insert_rls_and_waterfall_ui;
#[path = "superuser_lww_scope.rs"]
mod superuser_lww_scope;
#[cfg(feature = "full")]
#[path = "tape_erasure.rs"]
mod tape_erasure;
#[path = "encryption_status_reporting.rs"]
mod encryption_status_reporting;
#[path = "rls_null_policy.rs"]
mod rls_null_policy;
#[path = "media_track_header_auth.rs"]
mod media_track_header_auth;
#[cfg(feature = "full")]
#[path = "tde_upgrade_and_erasure_ledger.rs"]
mod tde_upgrade_and_erasure_ledger;
#[path = "compliance_evidence_bundle.rs"]
mod compliance_evidence_bundle;
#[path = "trajectory_rls_visible_spans.rs"]
mod trajectory_rls_visible_spans;
