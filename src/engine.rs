//! Unified TrajectDB Storage & Query Engine orchestrating:
//! WAL + Merkle-DAG Chunk Store + Columnar Segments (with 1000+-attr Shredded Subcolumns) +
//! BM25 Full-Text + HNSW Vector + Mutable Eval/RL/Memory/Robotics LSM + Integrity Scrubber.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use crate::codec::arrow_parquet::{
    encode_arrow_ipc_stream, encode_zstd_parquet_bytes, write_zstd_parquet_file,
};
use crate::codec::compress::CompressionProfile;
use crate::codec::json::JsonValue;
use crate::codec::media::{DecodedRawImage, PixelFormat};
use crate::codec::parquet::{encode_parquet_bytes, write_parquet_file, ParquetWriteReport};
use crate::crypto::aead::{CipherSuite, KeyRing, NamedKeyInfo};
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::proofs::{
    verify_erasure_proof, verify_inclusion_proof, verify_inclusion_proof_merkle_only,
    CryptoErasureParams, CryptoErasureProof, TraceInclusionProof, TraceLeafEntry, TraceMerkleTree,
    VerifiableProof,
};
use crate::edge_flight_recorder::TriggerPolicy;
use crate::error::{DbError, Result};
use crate::eval::cluster::{cluster_failures, FailureCluster, FailureItem};
use crate::eval::contamination::{ContaminationIndex, ContaminationMatch};
use crate::eval::diff::{
    collect_experiment_traces, diff_experiments, diff_trajectories, pareto_frontier,
    summarize_experiment, ExperimentDiffReport, ExperimentSummary, TrajectoryDiffReport,
};
use crate::eval::replay::{build_replay_plan, ReplayPlan};
use crate::ingest::otlp::{parse_otlp_json, parse_otlp_protobuf};
use crate::memory::{recall_memories, MemoryRecord};
use crate::model::eval::{DatasetItem, DatasetSnapshot, EvalScore, Experiment};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use crate::model::pii::redact_pii;
use crate::model::pricing::estimate_cost_usd;
use crate::model::rl::{DpoPair, GrpoGroup, PolicyGeneration, RlSignal};
use crate::model::span::{ChatMessage, Span, SpanKind, SpanLwwKey, SpanStatus};
use crate::multimodal::{
    analyze_pcm16, analyze_voice_session, compute_dhash64, decode_frame_xor_lz4,
    decode_pcm16_delta_dtx, dhash_hamming_distance, encode_frame_xor_lz4, encode_pcm16_delta_dtx,
    encode_wav_pcm16, reconstruct_multimodal_timeline, ChunkEncoding, ComputerAction, MediaAsset,
    MediaChunkRef, MediaTrack, TimelineEvent, VoiceDiagnosticsReport, VoiceSession, VoiceTurn,
};
use crate::query::compaction::{
    analyze_compaction_with_handle, rehydrate_trajectory_with_handle, CompactionAnalysis,
    RehydrateMode, RehydratedTrajectory,
};
use crate::query::executor::{execute_statement_with_ctx, QueryExecutionContext, QueryResult};
use crate::query::parser::parse_query;
use crate::query::scenario_mining::{
    mine_scenarios as run_mine_scenarios, ScenarioEpisode, ScenarioFrame, ScenarioMiningReport,
    ScenarioQuery,
};
use crate::query::streaming_alerts::{
    AlertEvent, AlertRule, StreamingAlertEngine, StreamingEvent, GLOBAL_TENANT_SCOPE,
};
use crate::rl::{
    build_rl_views, compute_generation_lineage, mine_clean_sft, mine_dpo_pairs, mine_grpo_groups,
    GenerationProgress, TraceRlView,
};
use crate::robotics::{export_lerobot_episode, PlanGraph, SensorFrame};
use crate::security::{
    bind_prepared_params, ct_bytes_eq, hash_api_key_bytes, stored_api_key_b3_bytes,
    AuditLogger, KmsEnvelopeManager, KmsProvider, KmsRotationReport, MediaAclStore, OidcConfig,
    OidcVerifier, RlsPolicy, RoleDef, VerifiedJwtClaims,
};
use crate::storage::backup::{
    create_backup, restore_backup, verify_backup, BackupReport, DataDirLock, MaterializedView,
    QueryLogEntry,
};
use crate::storage::block_cache::{BlockCacheStats, CachedObjectStore, LruBlockCache};
use crate::storage::branching::{
    BranchCatalog, BranchDiff, BranchMeta, BranchSummary, DropBranchReport, MergeConflictPolicy,
    MergeReport,
};
use crate::storage::compactor::{
    build_tenant_repack_offlock, compact_local_tenant_partitioned_unpinned,
    compact_local_unpinned_segments, select_mixed_segments_for_cycle_with_pin_check,
    AutoCompactionPassResult, AutoTenantCompactorConfig, AutoTenantCompactorHandle,
    AutoTenantCompactorStatsSnapshot,
};
use crate::storage::dlpack_feeder::{
    compute_grpo_group_advantages, validate_ring_path, FeederConfig, RlvrRollout, ShmRingConfig,
    ShmTensorProducer, TrainingFeeder, SHM_BUNDLE_DESC_SIZE,
};
use crate::storage::nvme_cache_ring::{
    CachingObjectStore, NvmeCacheConfig, NvmeCacheStats, NvmeDiskCache, DEFAULT_NVME_CACHE_MAX_BYTES,
};
use crate::storage::columnar_seg::{
    AnalyticalProjection, ColumnarSegment, ColumnarStore, DEFAULT_MAX_CACHED_ZONEMAPS,
    DEFAULT_MAX_MMAP_SEGMENTS,
};
use crate::storage::custom_tables::{
    CustomColType, CustomPartInfo, CustomTableStore, TableCheckPartReport,
};
use crate::storage::iceberg_catalog::{
    read_external_table_to_rows, ExternalRowSet, ExternalTableDef, ExternalTableEngine,
    ExternalTableRegistry, IcebergRestCatalog,
};
use crate::storage::dictionaries::DictionaryStore;
use crate::storage::eval_lsm::EvalLsmStore;
use crate::storage::fulltext::{FullTextIndex, SearchHit};
use crate::storage::materialized_views::MaterializedViewCatalog;
use crate::storage::memtable::{FlushingSpanMemTable, StripedSpanMemTable};
use crate::storage::migrations::{split_sql_statements, MigrationRecord, MigrationStore};
use crate::storage::merkle_dag::{
    CompactionEdge, MerkleDagStats, MerkleDagStore, PromptCacheReport, StoredBlobInfo,
    StoredImageInfo,
};
use crate::storage::object_store::ObjectStore;
use crate::storage::relations::{
    ColumnDef, ColumnStat, SecondaryIndexDef, TransactionState, UserTable,
};
use crate::storage::scrubber::{scrub_directory_with_keyring, ScrubReport};
use crate::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};
use crate::storage::tiering::{
    restore_tape_archive, write_tape_archive, RetentionPolicy, SegmentTierRecord, StorageTier,
    TapeArchiveReport, TierManager,
};
use crate::storage::trajectory::{TraceTree, TrajectoryPattern};
use crate::storage::ivf_vector::{
    IvfBuildConfig, IvfIndexSummary, IvfSearchStats, IvfVectorIndex, IvfVectorItem,
};
use crate::storage::vector::{embed_text_sketch, DistanceMetric, HnswIndex, VectorHit, DEFAULT_SKETCH_DIM};
use crate::storage::wal::{
    read_wal_history_up_to_with_keyring, SyncMode, WalEntry, WalRecordType, WalRecoveryReport,
    WriteAheadLog,
};
use crate::streaming::{EventBus, StreamEvent, TriggerDef};

#[derive(Clone)]
pub struct DbConfig {
    pub data_dir: PathBuf,
    /// Unique node/shard identifier used to namespace cold ObjectStore keys (`cold/{node_id}/segments/...`).
    pub node_id: String,
    pub wal_sync_mode: SyncMode,
    pub wal_max_segment_bytes: u64,
    pub span_memtable_flush_rows: usize,
    /// Maximum approximate raw bytes held in `span_memtable` before auto-flushing a `.tseg` segment
    /// (prevents giant 200 KiB–26 MiB LLM spans from accumulating multi-GiB memtables or >256 MiB LZ4 blocks!).
    pub span_memtable_flush_bytes: usize,
    pub eval_lsm_flush_bytes: usize,
    pub enable_pii_redaction: bool,
    pub auto_cost_estimation: bool,
    pub auto_sketch_embeddings: bool,
    pub vector_dim: usize,
    pub enable_query_cache: bool,
    pub query_cache_capacity: usize,
    pub api_keys: Vec<String>,
    pub max_query_ms: Option<u64>,
    /// Per-query memory budget in bytes (default 256 MiB); queries exceeding this cap abort cleanly!
    pub max_query_memory_bytes: usize,
    /// Optional spill-to-disk threshold in bytes for external `GROUP BY` / `ORDER BY` under `<data_dir>/.spill/`.
    /// When `Some(bytes)`, large sorts and aggregations spill compressed runs to NVMe instead of failing OOM!
    pub query_spill_threshold_bytes: Option<usize>,
    /// Optional 256-bit master key for AEAD (`TAE2`) at-rest encryption across WAL, `.tseg`, `.tpak`, and `.tsst`.
    pub encryption_key: Option<[u8; 32]>,
    /// Optional multi-key KMS `KeyRing` enabling zero-downtime live key rotation (supersedes `encryption_key` when set).
    pub key_ring: Option<KeyRing>,
    /// Optional allow-listed base directory for `COPY TO` / `COPY FROM` (defaults to `<data_dir>/exports`).
    pub copy_allowed_dir: Option<PathBuf>,
    /// Optional remote cold `ObjectStore` attached automatically BEFORE startup WAL replay!
    pub cold_store: Option<Arc<dyn ObjectStore>>,
    /// Object-Store-First stateless compute mode: boot directly from versioned S3 manifests
    /// (`{object_store_prefix}/manifests/v{epoch:016}.json`) and commit flushes atomically via S3 CAS!
    pub object_store_primary: bool,
    /// ObjectStore namespace prefix for Object-Store-First manifests and segments (default `"trajectdb"`).
    pub object_store_prefix: String,
    /// Bounded local RAM LRU cache budget in bytes for remote ObjectStore byte-range reads (default 64 MiB; 0 disables).
    pub block_cache_bytes: usize,
    /// Optional local NVMe disk block cache directory for remote ObjectStore byte-range reads
    /// (sits beneath the RAM `LruBlockCache`, CRC32C + optional KMS AEAD encrypted, S3-FIFO evicted).
    pub nvme_cache_dir: Option<PathBuf>,
    /// Maximum on-disk size in bytes for `nvme_cache_dir` (default 4 GiB).
    pub nvme_cache_max_bytes: u64,
    /// Continuous online background tenant-partitioned `.tseg` compactor & `0xB4 SCOL` score upgrader.
    pub auto_tenant_compaction: AutoTenantCompactorConfig,
    /// Offload BM25 + HNSW secondary indexing to a dedicated background worker thread so ingest
    /// achieves 100k+ spans/sec without blocking writers (queries & flush auto-sync the barrier!).
    pub async_secondary_indexing: bool,
    /// Disable in-RAM secondary `FullTextIndex` / `HnswIndex` population (used by multi-shard
    /// `bulk-convert` where disk-paged `.tidx` FST and `.tivf` handle search with bounded RAM).
    pub disable_inmem_secondary_indexes: bool,
    /// Optional override for `MerkleDagStore`'s decompressed solid-block LRU cache cap in bytes.
    pub solid_block_cache_bytes: Option<usize>,
    /// Lossless compression speed-vs-ratio profile (`Fast`, `Balanced`, `MaxRatio`).
    pub compression_profile: CompressionProfile,
    /// Optional OIDC / JWT SSO configuration (pure-Rust RS256/HS256 JWKS verification + tenant RLS).
    pub oidc_config: Option<OidcConfig>,
    /// Optional Cloud/Enterprise KMS envelope encryption provider (Local, HashiCorp Vault, AWS KMS, GCP KMS).
    pub kms_provider: Option<Arc<dyn KmsProvider>>,
    /// KMS master key identifier / resource name (defaults to `"trajectdb-master"` when `kms_provider` is set).
    pub kms_key_id: Option<String>,
    /// In-memory TTL in seconds for unwrapped KMS DEKs (default 300s).
    pub kms_cache_ttl_secs: u64,
    /// Optional custom path for tamper-evident hash-chained SIEM audit JSONL (defaults to `<data_dir>/audit/siem_audit.jsonl`).
    pub audit_log_path: Option<PathBuf>,
    /// Whether to `sync_data()` each appended SIEM audit log entry (default `true`).
    pub audit_fsync: bool,
    /// Maximum in-RAM entries cached in `MerkleDagStore` before spilling to the 64-partition on-disk index.
    pub max_ram_index_entries: usize,
    /// Hard cap on concurrently memory-mapped `.tseg` segments (default `4_096`); excess segments
    /// automatically serve reads via zero-mmap `pread` so 100k+ segments never hit `vm.max_map_count`.
    pub max_mmap_segments: usize,
    /// Maximum full `SegmentZoneMap`s held in `LazySegmentCatalog`'s bounded LRU cache (default `4_096`).
    pub max_cached_zonemaps: usize,
    /// Fail-closed authentication flag: when `true`, empty or restarted role stores NEVER fall back
    /// to anonymous admin (every unauthenticated request is rejected with 401!).
    pub auth_required: bool,
    /// True zero-local-WAL / zero-local-`.tseg` Stateless S3 Server Mode configuration.
    pub stateless_s3: Option<(Arc<dyn ObjectStore>, StatelessS3Config)>,
}

impl std::fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConfig")
            .field("data_dir", &self.data_dir)
            .field("node_id", &self.node_id)
            .field("wal_sync_mode", &self.wal_sync_mode)
            .field("compression_profile", &self.compression_profile)
            .field("has_encryption_key", &(self.encryption_key.is_some() || self.key_ring.is_some()))
            .field("has_cold_store", &self.cold_store.is_some())
            .field("auth_required", &self.auth_required)
            .field("has_stateless_s3", &self.stateless_s3.is_some())
            .field("has_oidc", &self.oidc_config.is_some())
            .field("has_kms_provider", &self.kms_provider.is_some())
            .field("audit_log_path", &self.audit_log_path)
            .finish()
    }
}

impl DbConfig {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
            node_id: "node-0".to_string(),
            wal_sync_mode: SyncMode::EveryN(64),
            wal_max_segment_bytes: 32 * 1024 * 1024,
            span_memtable_flush_rows: 32_768,
            span_memtable_flush_bytes: 128 * 1024 * 1024,
            eval_lsm_flush_bytes: 512 * 1024,
            enable_pii_redaction: false,
            auto_cost_estimation: true,
            auto_sketch_embeddings: true,
            vector_dim: DEFAULT_SKETCH_DIM,
            enable_query_cache: true,
            query_cache_capacity: 128,
            api_keys: Vec::new(),
            max_query_ms: Some(30_000),
            max_query_memory_bytes: 256 * 1024 * 1024,
            query_spill_threshold_bytes: None,
            encryption_key: None,
            key_ring: None,
            copy_allowed_dir: None,
            cold_store: None,
            object_store_primary: false,
            object_store_prefix: "trajectdb".to_string(),
            block_cache_bytes: 64 * 1024 * 1024,
            nvme_cache_dir: None,
            nvme_cache_max_bytes: DEFAULT_NVME_CACHE_MAX_BYTES,
            auto_tenant_compaction: AutoTenantCompactorConfig {
                enabled: false,
                ..AutoTenantCompactorConfig::default()
            },
            async_secondary_indexing: true,
            disable_inmem_secondary_indexes: false,
            solid_block_cache_bytes: None,
            compression_profile: CompressionProfile::Balanced,
            oidc_config: None,
            kms_provider: None,
            kms_key_id: None,
            kms_cache_ttl_secs: 300,
            audit_log_path: None,
            audit_fsync: true,
            max_ram_index_entries: crate::storage::merkle_dag::DEFAULT_MAX_RAM_INDEX_ENTRIES,
            max_mmap_segments: DEFAULT_MAX_MMAP_SEGMENTS,
            max_cached_zonemaps: DEFAULT_MAX_CACHED_ZONEMAPS,
            auth_required: false,
            stateless_s3: None,
        }
    }

    /// Require authentication fail-closed (even if the RBAC role store is temporarily empty).
    pub fn with_auth_required(mut self, required: bool) -> Self {
        self.auth_required = required;
        self
    }

    /// Enable local NVMe disk block cache beneath the RAM LRU block cache for remote object stores.
    pub fn with_nvme_cache(mut self, dir: impl AsRef<Path>, max_bytes: u64) -> Self {
        self.nvme_cache_dir = Some(dir.as_ref().to_path_buf());
        self.nvme_cache_max_bytes = max_bytes;
        self
    }

    /// Enable continuous online background tenant-partitioned `.tseg` compaction & `0xB4 SCOL` upgrade.
    pub fn with_auto_tenant_compaction(mut self, cfg: AutoTenantCompactorConfig) -> Self {
        self.auto_tenant_compaction = cfg;
        self
    }

    /// Enable true end-to-end Stateless S3 Server Mode (zero local `.wal` / `.tseg` files).
    pub fn with_stateless_s3(
        mut self,
        store: Arc<dyn ObjectStore>,
        cfg: StatelessS3Config,
    ) -> Self {
        self.stateless_s3 = Some((store, cfg));
        self
    }

    /// Parse `TRAJECTDB_COMPRESSION_PROFILE` / CLI flag (`fast`, `balanced`, `max_ratio`).
    pub fn parse_compression_profile(s: &str) -> Result<CompressionProfile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast" => Ok(CompressionProfile::Fast),
            "balanced" => Ok(CompressionProfile::Balanced),
            "max" | "max_ratio" | "max-ratio" | "maxratio" => Ok(CompressionProfile::MaxRatio),
            other => Err(DbError::InvalidArgument(format!(
                "invalid compression_profile '{other}' (expected fast, balanced, or max_ratio)"
            ))),
        }
    }

    pub fn compression_profile_name(profile: CompressionProfile) -> &'static str {
        match profile {
            CompressionProfile::Fast => "fast",
            CompressionProfile::Balanced => "balanced",
            CompressionProfile::MaxRatio => "max_ratio",
        }
    }

    pub fn resolved_key_ring(&self) -> Option<KeyRing> {
        self.key_ring
            .clone()
            .or_else(|| KeyRing::from_optional_key(self.encryption_key))
    }
}

pub const SUPPORTED_LOSSLESS_CODECS: &[&str] = &[
    "raw",
    "rle",
    "lz4_fast",
    "lz4_hc",
    "rans",
    "lz_rans",
    "delta_rans",
    "bwt_mtf_rle_rans",
    "fsst",
    "alp",
    "chimp128",
    "byte_stream_split",
    "bit_shuffle",
    "ycocg_r_png",
    "frame_delta_td01",
    "fastcdc",
];

/// Summary metrics returned by [`TrajectDb::rebuild_fst_indexes`] / `trajectdb rebuild-fst`.
#[derive(Debug, Clone, Default)]
pub struct FstRebuildReport {
    pub segments_rebuilt: usize,
    pub spans_indexed: u64,
    pub overflow_rows_before: u64,
    pub overflow_rows_after: u64,
    pub core_overflow_rows_after: u64,
    pub attr_overflow_rows_after: u64,
    pub tidx_total_bytes: u64,
    pub elapsed_secs: f64,
}

impl FstRebuildReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "segments_rebuilt".into(),
            JsonValue::Int(self.segments_rebuilt as i64),
        );
        m.insert(
            "spans_indexed".into(),
            JsonValue::Int(self.spans_indexed as i64),
        );
        m.insert(
            "overflow_rows_before".into(),
            JsonValue::Int(self.overflow_rows_before as i64),
        );
        m.insert(
            "overflow_rows_after".into(),
            JsonValue::Int(self.overflow_rows_after as i64),
        );
        m.insert(
            "core_overflow_rows_after".into(),
            JsonValue::Int(self.core_overflow_rows_after as i64),
        );
        m.insert(
            "attr_overflow_rows_after".into(),
            JsonValue::Int(self.attr_overflow_rows_after as i64),
        );
        m.insert(
            "tidx_total_bytes".into(),
            JsonValue::Int(self.tidx_total_bytes as i64),
        );
        m.insert(
            "elapsed_secs".into(),
            JsonValue::Float((self.elapsed_secs * 1000.0).round() / 1000.0),
        );
        JsonValue::Object(m)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_canonical_string()
    }
}

#[derive(Debug, Clone)]
pub struct DbStats {
    pub total_spans: usize,
    pub memtable_spans: usize,
    pub columnar_segments: usize,
    pub columnar_disk_bytes: u64,
    pub total_traces: usize,
    pub unique_users: usize,
    pub unique_conversations: usize,
    pub shredded_attr_keys_max: u32,
    pub eval_scores_count: usize,
    pub eval_lsm_ssts: usize,
    pub datasets_count: usize,
    pub experiments_count: usize,
    pub checkpoints_count: usize,
    pub rl_generations_count: usize,
    pub rl_signals_count: usize,
    pub memories_count: usize,
    pub sensor_frames_count: usize,
    pub plans_count: usize,
    pub media_assets_count: usize,
    pub computer_actions_count: usize,
    pub voice_sessions_count: usize,
    pub voice_turns_count: usize,
    pub media_tracks_count: usize,
    pub media_track_chunks_count: usize,
    pub materialized_views_count: usize,
    pub cold_segments_count: usize,
    pub tape_segments_count: usize,
    pub query_cache_hits: u64,
    pub fulltext_docs: usize,
    pub fulltext_terms: usize,
    pub vector_nodes: usize,
    pub vector_raw_bytes: u64,
    pub vector_compressed_bytes: u64,
    pub compression_profile: CompressionProfile,
    pub supported_codecs: Vec<&'static str>,
    pub merkle: MerkleDagStats,
    pub pii_redactions_total: u64,
    pub last_lsn: u64,
    pub flushed_lsn: u64,
    pub recovery: WalRecoveryReport,
}

impl DbStats {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("total_spans".into(), JsonValue::Int(self.total_spans as i64));
        m.insert("memtable_spans".into(), JsonValue::Int(self.memtable_spans as i64));
        m.insert("columnar_segments".into(), JsonValue::Int(self.columnar_segments as i64));
        m.insert("columnar_disk_bytes".into(), JsonValue::Int(self.columnar_disk_bytes as i64));
        m.insert("total_traces".into(), JsonValue::Int(self.total_traces as i64));
        m.insert("unique_users".into(), JsonValue::Int(self.unique_users as i64));
        m.insert("unique_conversations".into(), JsonValue::Int(self.unique_conversations as i64));
        m.insert("shredded_attr_keys_max".into(), JsonValue::Int(self.shredded_attr_keys_max as i64));
        m.insert("eval_scores_count".into(), JsonValue::Int(self.eval_scores_count as i64));
        m.insert("eval_lsm_ssts".into(), JsonValue::Int(self.eval_lsm_ssts as i64));
        m.insert("datasets_count".into(), JsonValue::Int(self.datasets_count as i64));
        m.insert("experiments_count".into(), JsonValue::Int(self.experiments_count as i64));
        m.insert("checkpoints_count".into(), JsonValue::Int(self.checkpoints_count as i64));
        m.insert("rl_generations_count".into(), JsonValue::Int(self.rl_generations_count as i64));
        m.insert("rl_signals_count".into(), JsonValue::Int(self.rl_signals_count as i64));
        m.insert("memories_count".into(), JsonValue::Int(self.memories_count as i64));
        m.insert("sensor_frames_count".into(), JsonValue::Int(self.sensor_frames_count as i64));
        m.insert("plans_count".into(), JsonValue::Int(self.plans_count as i64));
        m.insert("media_assets_count".into(), JsonValue::Int(self.media_assets_count as i64));
        m.insert("computer_actions_count".into(), JsonValue::Int(self.computer_actions_count as i64));
        m.insert("voice_sessions_count".into(), JsonValue::Int(self.voice_sessions_count as i64));
        m.insert("voice_turns_count".into(), JsonValue::Int(self.voice_turns_count as i64));
        m.insert("media_tracks_count".into(), JsonValue::Int(self.media_tracks_count as i64));
        m.insert("media_track_chunks_count".into(), JsonValue::Int(self.media_track_chunks_count as i64));
        m.insert("materialized_views_count".into(), JsonValue::Int(self.materialized_views_count as i64));
        m.insert("cold_segments_count".into(), JsonValue::Int(self.cold_segments_count as i64));
        m.insert("tape_segments_count".into(), JsonValue::Int(self.tape_segments_count as i64));
        m.insert("query_cache_hits".into(), JsonValue::Int(self.query_cache_hits as i64));
        m.insert("fulltext_docs".into(), JsonValue::Int(self.fulltext_docs as i64));
        m.insert("fulltext_terms".into(), JsonValue::Int(self.fulltext_terms as i64));
        m.insert("vector_nodes".into(), JsonValue::Int(self.vector_nodes as i64));
        m.insert("vector_raw_bytes".into(), JsonValue::Int(self.vector_raw_bytes as i64));
        m.insert(
            "vector_compressed_bytes".into(),
            JsonValue::Int(self.vector_compressed_bytes as i64),
        );
        m.insert(
            "compression_profile".into(),
            JsonValue::String(DbConfig::compression_profile_name(self.compression_profile).into()),
        );
        m.insert(
            "supported_codecs".into(),
            JsonValue::Array(
                self.supported_codecs
                    .iter()
                    .map(|c| JsonValue::String((*c).into()))
                    .collect(),
            ),
        );
        m.insert("merkle_unique_chunks".into(), JsonValue::Int(self.merkle.unique_chunks as i64));
        m.insert("merkle_unique_dag_nodes".into(), JsonValue::Int(self.merkle.unique_dag_nodes as i64));
        m.insert("merkle_logical_bytes".into(), JsonValue::Int(self.merkle.total_logical_bytes as i64));
        m.insert("merkle_physical_bytes".into(), JsonValue::Int(self.merkle.total_physical_bytes as i64));
        m.insert("merkle_dedup_savings_ratio".into(), JsonValue::Float(self.merkle.dedup_savings_ratio()));
        m.insert("merkle_dedup_ratio".into(), JsonValue::Float(self.merkle.dedup_savings_ratio()));
        m.insert("merkle_message_refs".into(), JsonValue::Int(self.merkle.total_message_refs as i64));
        m.insert("merkle_dedup_message_refs".into(), JsonValue::Int(self.merkle.deduplicated_message_refs as i64));
        m.insert("pii_redactions_total".into(), JsonValue::Int(self.pii_redactions_total as i64));
        m.insert("last_lsn".into(), JsonValue::Int(self.last_lsn as i64));
        m.insert("flushed_lsn".into(), JsonValue::Int(self.flushed_lsn as i64));
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone)]
pub struct HybridSearchHit {
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub rrf_score: f64,
    pub bm25_rank: Option<usize>,
    pub vector_rank: Option<usize>,
    pub vector_similarity: Option<f32>,
    pub span_preview: String,
}

pub const DEFAULT_TX_SESSION: &str = "__default__";

pub(crate) struct SecondaryIndexes {
    pub fulltext: FullTextIndex,
    pub vector: HnswIndex,
    pub ivf_vector: Option<Arc<IvfVectorIndex>>,
    pub dirty: bool,
}

struct IndexWorkItem {
    trace_id: TraceId,
    span_id: SpanId,
    chunks: Vec<String>,
    json_paths: Vec<(String, String)>,
    embedding: Option<Vec<f32>>,
    auto_sketch: bool,
    append_mode: bool,
}

enum IndexMsg {
    Batch(Vec<IndexWorkItem>),
    Remove(Vec<(TraceId, SpanId)>),
    Sync(std::sync::mpsc::SyncSender<()>),
    Shutdown,
}

pub(crate) struct AsyncIndexer {
    tx: Mutex<Option<std::sync::mpsc::SyncSender<IndexMsg>>>,
    handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    fulltext_full: Arc<AtomicBool>,
    vector_full: Arc<AtomicBool>,
}

impl AsyncIndexer {
    fn spawn(indexes: Arc<RwLock<SecondaryIndexes>>, disable_inmem: bool) -> Self {
        let (init_ft_full, init_vec_full) = if disable_inmem {
            (true, true)
        } else {
            indexes
                .read()
                .map(|g| {
                    (
                        g.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                        g.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                    )
                })
                .unwrap_or((false, false))
        };
        let fulltext_full = Arc::new(AtomicBool::new(init_ft_full));
        let vector_full = Arc::new(AtomicBool::new(init_vec_full));
        let ft_flag = fulltext_full.clone();
        let vec_flag = vector_full.clone();
        // Bounded backpressure channel (16 batches) prevents unbounded RAM buildup if writers
        // outrun the background indexer before `MAX_INMEM_FULLTEXT_DOCS` is reached!
        let (tx, rx) = std::sync::mpsc::sync_channel::<IndexMsg>(16);
        let handle = std::thread::Builder::new()
            .name("trajectdb-indexer".into())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        IndexMsg::Batch(mut items) => {
                            // Drain up to 3 additional contiguous queued batches to amortize lock
                            // acquisition while still updating `ft_flag`/`vec_flag` promptly!
                            let mut sync_waiters = Vec::new();
                            let mut deferred_remove: Option<Vec<(TraceId, SpanId)>> = None;
                            let mut should_stop = false;
                            let mut drained = 0usize;
                            while drained < 3
                                && let Ok(next) = rx.try_recv()
                            {
                                match next {
                                    IndexMsg::Batch(more) => {
                                        items.extend(more);
                                        drained += 1;
                                    }
                                    IndexMsg::Remove(ids) => {
                                        deferred_remove = Some(ids);
                                        break;
                                    }
                                    IndexMsg::Sync(w) => sync_waiters.push(w),
                                    IndexMsg::Shutdown => {
                                        should_stop = true;
                                        break;
                                    }
                                }
                            }
                            if let Ok(mut idx) = indexes.write() {
                                apply_index_work_items(&mut idx, items);
                                if let Some(ids) = deferred_remove {
                                    apply_remove_index_ids(&mut idx, &ids);
                                }
                                if !disable_inmem {
                                    ft_flag.store(
                                        idx.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                                        Ordering::Relaxed,
                                    );
                                    vec_flag.store(
                                        idx.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                                        Ordering::Relaxed,
                                    );
                                }
                            }
                            for w in sync_waiters {
                                let _ = w.send(());
                            }
                            if should_stop {
                                break;
                            }
                        }
                        IndexMsg::Remove(ids) => {
                            if let Ok(mut idx) = indexes.write() {
                                apply_remove_index_ids(&mut idx, &ids);
                                ft_flag.store(
                                    idx.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                                    Ordering::Relaxed,
                                );
                                vec_flag.store(
                                    idx.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                                    Ordering::Relaxed,
                                );
                            }
                        }
                        IndexMsg::Sync(w) => {
                            let _ = w.send(());
                        }
                        IndexMsg::Shutdown => break,
                    }
                }
            })
            .expect("spawn trajectdb background indexer thread");
        Self {
            tx: Mutex::new(Some(tx)),
            handle: Mutex::new(Some(handle)),
            fulltext_full,
            vector_full,
        }
    }

    fn enqueue(&self, items: Vec<IndexWorkItem>) {
        if items.is_empty() {
            return;
        }
        if let Ok(g) = self.tx.lock()
            && let Some(ref tx) = *g
        {
            let _ = tx.send(IndexMsg::Batch(items));
        }
    }

    fn enqueue_remove(&self, ids: Vec<(TraceId, SpanId)>) {
        if ids.is_empty() {
            return;
        }
        if let Ok(g) = self.tx.lock()
            && let Some(ref tx) = *g
        {
            let _ = tx.send(IndexMsg::Remove(ids));
        }
    }

    fn sync_barrier(&self) {
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let sent = if let Ok(g) = self.tx.lock()
            && let Some(ref tx) = *g
        {
            tx.send(IndexMsg::Sync(done_tx)).is_ok()
        } else {
            false
        };
        if sent {
            let _ = done_rx.recv();
        }
    }
}

impl Drop for AsyncIndexer {
    fn drop(&mut self) {
        if let Ok(mut g) = self.tx.lock()
            && let Some(tx) = g.take() {
                let _ = tx.send(IndexMsg::Shutdown);
            }
        if let Ok(mut h) = self.handle.lock()
            && let Some(jh) = h.take()
        {
            let _ = jh.join();
        }
    }
}

/// Bound automatic text-sketch HNSW nodes so petabyte-scale telemetry ingest NEVER OOMs RAM
/// or stalls `flush()` (explicit user-supplied `embedding: Some(...)` vectors bypass this cap!).
const MAX_AUTO_SKETCH_HNSW_NODES: usize = 25_000;
/// Bound in-memory BM25 inverted index docs so multi-million-span ingest stays flat in RAM
/// (all older spans remain 100% searchable on disk via `.tseg` trigram & attribute skip indexes!).
const MAX_INMEM_FULLTEXT_DOCS: usize = 250_000;
/// Per-field byte cap for hot in-memory BM25/HNSW text extraction (prevents cloning or tokenizing
/// multi-megabyte LLM prompts in RAM; exact disk search runs losslessly via `.tidx` + `.tseg`!).
const MAX_SECONDARY_FIELD_BYTES: usize = 2 * 1024;
/// Total per-span byte budget for hot in-memory BM25/HNSW text extraction.
const MAX_SECONDARY_TEXT_BYTES_PER_SPAN: usize = 4 * 1024;
/// Max leaf value length indexed into `FullTextIndex` JSON-path postings.
const MAX_SECONDARY_JSON_LEAF_BYTES: usize = 256;

#[inline]
fn truncate_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn apply_remove_index_ids(idx: &mut SecondaryIndexes, ids: &[(TraceId, SpanId)]) -> bool {
    let mut removed = false;
    for &(tid, sid) in ids {
        if idx.fulltext.remove_document(tid, sid) {
            removed = true;
        }
        if idx.vector.remove(tid, sid) {
            removed = true;
        }
    }
    if removed {
        idx.dirty = true;
    }
    removed
}

fn apply_index_work_items(idx: &mut SecondaryIndexes, items: Vec<IndexWorkItem>) {
    let dim = idx.vector.dim();
    for item in items {
        if (!item.chunks.is_empty() || !item.json_paths.is_empty())
            && (item.append_mode || idx.fulltext.doc_count() < MAX_INMEM_FULLTEXT_DOCS)
        {
            let refs: Vec<&str> = item.chunks.iter().map(|s| s.as_str()).collect();
            if item.append_mode {
                idx.fulltext
                    .append_to_document(item.trace_id, item.span_id, &refs, &item.json_paths);
            } else {
                idx.fulltext
                    .index_document(item.trace_id, item.span_id, &refs, &item.json_paths);
            }
            idx.dirty = true;
        }
        if let Some(emb) = item.embedding {
            if emb.len() == dim {
                idx.vector.insert(item.trace_id, item.span_id, &emb);
                idx.dirty = true;
            }
        } else if item.auto_sketch
            && !item.chunks.is_empty()
            && idx.vector.len() < MAX_AUTO_SKETCH_HNSW_NODES
        {
            let joined = item.chunks.join(" ");
            if !joined.trim().is_empty() {
                let sketch = embed_text_sketch(&joined, dim);
                idx.vector.insert(item.trace_id, item.span_id, &sketch);
                idx.dirty = true;
            }
        }
    }
}

pub(crate) struct DbInner {
    pub config: DbConfig,
    pub wal: WriteAheadLog,
    pub merkle: MerkleDagStore,
    pub columnar: ColumnarStore,
    pub eval_lsm: EvalLsmStore,
    pub tier_manager: TierManager,
    pub indexes: Arc<RwLock<SecondaryIndexes>>,
    pub(crate) indexer: Arc<AsyncIndexer>,
    pub cached_triggers: Vec<TriggerDef>,
    /// Lock-striped, trace-affinity partitioned span memtable (`DEFAULT_MEMTABLE_STRIPES = 16`).
    pub span_memtable: StripedSpanMemTable,
    /// Lightweight view into the immutable flushing snapshot paired with `span_memtable`
    /// (kept 100% readable by all queries until atomically committed to `MANIFEST`!).
    pub flushing_span_memtable: FlushingSpanMemTable,
    /// Bounded in-memory LWW tombstone watermarks `SpanLwwKey -> deleted_version`
    /// (keyed by tenant_scope + trace_id + span_id + raw_span_id) so out-of-order stale
    /// live spans arriving after an `is_deleted` tombstone are rejected without cross-tenant interference.
    pub lww_tombstones: HashMap<SpanLwwKey, u64>,
    /// True only when direct `ingest_spans` (bypassing `ingest_spans_lww`) or crash-interrupted WAL
    /// replay may have left unreconciled `_version` duplicates or `is_deleted=1` rows in storage.
    /// Cleared after `compact()` / `vacuum()`. When `false`, queries stay on the SIMD columnar path!
    pub lww_read_dedup_needed: AtomicBool,
    pub lww_unreconciled_path: PathBuf,
    pub pii_redactions_total: u64,
    pub recovery_report: WalRecoveryReport,
    pub data_generation: Arc<AtomicU64>,
    pub queries_total: AtomicU64,
    pub query_cache_hits: AtomicU64,
    pub ingests_total: AtomicU64,
    pub wal_errors_total: AtomicU64,
    pub flush_errors_total: AtomicU64,
    pub s3_errors_total: AtomicU64,
    pub scrub_corrupted_objects: AtomicU64,
    pub query_cache: Mutex<HashMap<String, (u64, QueryResult)>>,
    pub query_log: Mutex<VecDeque<QueryLogEntry>>,
    pub active_txs: HashMap<String, TransactionState>,
    pub next_tx_id: u64,
    pub prepared_stmts: HashMap<String, String>,
    pub table_stats: HashMap<String, Vec<ColumnStat>>,
    pub event_bus: EventBus,
    pub last_replicated_lsn: u64,
    pub cold_store: Option<Arc<dyn ObjectStore>>,
    pub block_cache: Option<Arc<LruBlockCache>>,
    pub nvme_cache: Option<Arc<NvmeDiskCache>>,
}

impl DbInner {
    /// Atomically snapshot all live memtable spans (both in-flight immutable flushing memtable
    /// and active striped memtable) for 100% read-your-own-writes consistency with zero gaps.
    #[inline]
    pub fn snapshot_all_memtable(&self) -> Vec<Arc<Span>> {
        self.span_memtable.snapshot_all()
    }

    #[inline]
    pub fn total_memtable_len(&self) -> usize {
        self.span_memtable.total_len()
    }

    #[inline]
    pub fn memtable_has_lww_attrs(&self) -> bool {
        self.span_memtable.has_lww_attrs()
    }

    #[inline]
    pub fn memtable_has_raw_id_attrs(&self) -> bool {
        self.span_memtable.has_raw_id_attrs()
    }

    #[inline]
    pub fn memtable_has_cdc_attr_key(&self, key: &str) -> bool {
        self.span_memtable.has_cdc_attr_key(key)
    }
}

struct BgFlushState {
    in_flight: bool,
    last_error: Option<String>,
}

struct BgFlushDrainGuard(Arc<(Mutex<BgFlushState>, std::sync::Condvar)>);

impl Drop for BgFlushDrainGuard {
    fn drop(&mut self) {
        let (m, cv) = &*self.0;
        if let Ok(mut st) = m.lock() {
            while st.in_flight {
                match cv.wait(st) {
                    Ok(g) => st = g,
                    Err(_) => break,
                }
            }
        }
    }
}

/// Cached response for server-side `Idempotency-Key` deduplication (Audit C P0-2).
#[derive(Clone)]
pub struct CachedIdempResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

pub enum IdempCheck {
    /// First time seeing this key — caller now owns the in-flight slot and MUST call `finish_idempotency`!
    Proceed,
    /// Identical key is currently in flight on another worker thread -> return HTTP 409 Conflict!
    InFlight,
    /// Completed previously within TTL -> replay the exact cached response without re-applying the write!
    Replay(CachedIdempResponse),
}

enum IdempEntry {
    Pending(Instant),
    Done(CachedIdempResponse, Instant),
}

pub(crate) struct IdempotencyStore {
    entries: HashMap<String, IdempEntry>,
    order: VecDeque<String>,
    max_entries: usize,
    ttl: std::time::Duration,
}

impl IdempotencyStore {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: 16_384,
            ttl: std::time::Duration::from_secs(600),
        }
    }

    fn evict_expired_and_cap(&mut self, now: Instant) {
        while let Some(front) = self.order.front() {
            let expired = match self.entries.get(front) {
                None => true,
                Some(IdempEntry::Pending(ts)) | Some(IdempEntry::Done(_, ts)) => {
                    now.duration_since(*ts) >= self.ttl
                }
            };
            if expired || self.entries.len() > self.max_entries {
                if let Some(k) = self.order.pop_front() {
                    self.entries.remove(&k);
                }
            } else {
                break;
            }
        }
    }
}

/// Result returned by the group-commit leader to each coalesced writer thread once WAL + Merkle
/// durability has succeeded, enabling every writer to append its own pre-striped spans into
/// `StripedSpanMemTable` in parallel without holding `DbInner::write()`.
struct GroupCommitAck {
    min_lsn: u64,
    max_lsn: u64,
    approx_bytes: usize,
    /// Present only on the fallback path (`pre_merkle.is_none()` or active span triggers).
    fallback_spans: Option<Vec<Span>>,
}

type GroupCommitDone =
    Arc<(Mutex<Option<std::result::Result<GroupCommitAck, String>>>, std::sync::Condvar)>;

/// Prepared batch submitted by a concurrent ingest thread after 100% lock-free CPU prep
/// (PII redaction, pricing estimation, secondary-index feature extraction, and parallel
/// FastCDC + BLAKE3 + Solid-Block Zstd(3) Merkle pre-compression).
struct GroupCommitReq {
    /// `None` on the striped fast path (writer keeps ownership of its pre-partitioned
    /// `PreparedStripedBatch` locally); `Some` when fallback Merkle interning or triggers run.
    fallback_spans: Option<Vec<Span>>,
    span_count: usize,
    pre_merkle: Option<crate::storage::merkle_dag::PreparedMerkleBatch>,
    work_items: Vec<IndexWorkItem>,
    pii_redactions: u64,
    has_lww_attrs: bool,
    already_lww_reconciled: bool,
    done: GroupCommitDone,
}

struct GroupCommitInner {
    leader_active: bool,
    pending: VecDeque<GroupCommitReq>,
}

/// RocksDB / TigerBeetle-style Leader-Follower WAL Group Commit Coordinator:
/// Multiple concurrent HTTP / gRPC / OTLP threads run CPU-heavy prep in parallel outside
/// `DbInner::write()`, then coalesce into ONE single lock acquisition + ONE Merkle flush +
/// ONE `wal.append_batch` + ONE `fsync()` with 0µs overhead on uncontended single-thread writes!
pub(crate) struct GroupCommitQueue {
    state: Mutex<GroupCommitInner>,
    pub batches_committed: AtomicU64,
    pub writers_coalesced: AtomicU64,
}

impl GroupCommitQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(GroupCommitInner {
                leader_active: false,
                pending: VecDeque::new(),
            }),
            batches_committed: AtomicU64::new(0),
            writers_coalesced: AtomicU64::new(0),
        }
    }
}

/// Immutable fast-path ingest configuration flags cached directly on `TrajectDb`
/// so concurrent writers run CPU prep completely lock-free!
#[derive(Clone, Copy)]
struct IngestPrepFlags {
    enable_pii_redaction: bool,
    auto_cost_estimation: bool,
    auto_sketch_embeddings: bool,
    async_secondary_indexing: bool,
}

static NEXT_DB_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-thread `SET ROLE` session map keyed by `TrajectDb::instance_id` so one connection/thread
    /// can NEVER mutate another concurrent thread's RLS or privilege context!
    static THREAD_SESSION_ROLES: std::cell::RefCell<HashMap<u64, String>> =
        std::cell::RefCell::new(HashMap::new());
    /// Scoped caller actor name for accurate SIEM audit logging inside SQL-triggered RBAC/RLS DDL.
    static CURRENT_AUDIT_ACTOR: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

fn current_audit_actor() -> String {
    CURRENT_AUDIT_ACTOR.with(|c| {
        c.borrow()
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("admin")
            .to_string()
    })
}

struct AuditActorGuard {
    prev: Option<String>,
}

impl AuditActorGuard {
    fn enter(actor: &str) -> Self {
        let prev = CURRENT_AUDIT_ACTOR.with(|c| c.borrow_mut().replace(actor.to_string()));
        Self { prev }
    }
}

impl Drop for AuditActorGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        CURRENT_AUDIT_ACTOR.with(|c| {
            *c.borrow_mut() = prev;
        });
    }
}

struct ThreadRoleRestoreGuard {
    instance_id: u64,
    prev: Option<String>,
}

impl ThreadRoleRestoreGuard {
    fn save(instance_id: u64) -> Self {
        let prev = THREAD_SESSION_ROLES.with(|m| m.borrow().get(&instance_id).cloned());
        Self { instance_id, prev }
    }
}

impl Drop for ThreadRoleRestoreGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        let id = self.instance_id;
        THREAD_SESSION_ROLES.with(|m| {
            let mut map = m.borrow_mut();
            match prev {
                Some(r) => {
                    map.insert(id, r);
                }
                None => {
                    map.remove(&id);
                }
            }
        });
    }
}

/// Pre-indexed RBAC role & tenant RLS metadata stored in `TrajectDb::auth_cache`
/// for O(1) lock-free HTTP/gRPC authentication (ZERO global `DbInner` lock, ZERO PBKDF2!).
#[derive(Debug, Clone)]
struct CachedRoleInfo {
    role_name: String,
    is_superuser: bool,
    can_write: bool,
    can_admin: bool,
    allowed_tables: HashSet<String>,
    tenant_scopes: Vec<String>,
    unscoped_single_tenant: bool,
    api_key_hash: Option<[u8; 32]>,
    rls_policies: Vec<RlsPolicy>,
}

struct AuthLookupCache {
    valid: bool,
    /// `BLAKE3("trajectdb-apikey-v2:" || key) -> hash` for static admin keys (`config.api_keys`).
    static_admin_keys: HashMap<[u8; 32], [u8; 32]>,
    /// O(1) index from `BLAKE3("trajectdb-apikey-v2:" || key) -> CachedRoleInfo`.
    key_to_role: HashMap<[u8; 32], CachedRoleInfo>,
    /// O(1) index from lowercased `role_name -> CachedRoleInfo`.
    roles_by_name: HashMap<String, CachedRoleInfo>,
    /// True if either `config.api_keys` is non-empty OR any RBAC role has an API key bound.
    has_key_auth: bool,
    /// Cached `has_key_auth || oidc_configured` (always ORed with live `self.oidc.is_configured()`).
    requires_auth: bool,
}

impl AuthLookupCache {
    fn build(
        static_api_keys: &[String],
        roles: &[RoleDef],
        policies: &[RlsPolicy],
        oidc_configured: bool,
        auth_required: bool,
    ) -> Self {
        let mut static_admin_keys = HashMap::with_capacity(static_api_keys.len());
        for k in static_api_keys {
            if !k.is_empty() {
                let h = stored_api_key_b3_bytes(k);
                static_admin_keys.insert(h, h);
            }
        }
        let mut policies_by_role: HashMap<String, Vec<RlsPolicy>> = HashMap::new();
        for p in policies {
            policies_by_role
                .entry(p.role_name.to_ascii_lowercase())
                .or_default()
                .push(p.clone());
        }

        let mut key_to_role = HashMap::with_capacity(roles.len());
        let mut roles_by_name = HashMap::with_capacity(roles.len());
        let mut any_role_keys = false;

        for r in roles {
            let is_admin = r.is_superuser || r.can_admin;
            let can_write = is_admin || r.can_write;
            let (tenant_scopes, unscoped_single_tenant) =
                derive_role_tenant_scopes(&r.role_name, is_admin, policies);
            let key_hash = r.api_key_b3_bytes();
            if key_hash.is_some() {
                any_role_keys = true;
            }
            let rname_low = r.role_name.to_ascii_lowercase();
            let role_policies = policies_by_role.remove(&rname_low).unwrap_or_default();
            let info = CachedRoleInfo {
                role_name: r.role_name.clone(),
                is_superuser: r.is_superuser,
                can_write,
                can_admin: r.can_admin,
                allowed_tables: r.allowed_tables.clone(),
                tenant_scopes,
                unscoped_single_tenant,
                api_key_hash: key_hash,
                rls_policies: role_policies,
            };
            if let Some(kh) = key_hash {
                key_to_role.insert(kh, info.clone());
            }
            roles_by_name.insert(rname_low, info);
        }

        let has_key_auth = !static_admin_keys.is_empty() || any_role_keys;
        Self {
            valid: true,
            static_admin_keys,
            key_to_role,
            roles_by_name,
            has_key_auth,
            requires_auth: has_key_auth || oidc_configured || auth_required,
        }
    }

    fn invalidated() -> Self {
        Self {
            valid: false,
            static_admin_keys: HashMap::new(),
            key_to_role: HashMap::new(),
            roles_by_name: HashMap::new(),
            has_key_auth: true,
            requires_auth: true,
        }
    }
}

const MAX_EXPORT_SNAPSHOTS: usize = 64;
const EXPORT_SNAPSHOT_TTL: std::time::Duration = std::time::Duration::from_secs(120);

struct ExportSnapshotEntry {
    created_at: Instant,
    last_used_at: Instant,
    segments: Vec<Arc<ColumnarSegment>>,
    memtable: Vec<Arc<Span>>,
}

struct ExportSnapshotMap {
    entries: HashMap<String, ExportSnapshotEntry>,
}

impl ExportSnapshotMap {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn evict_expired(&mut self) {
        self.entries.retain(|_, e| {
            e.created_at.elapsed() <= EXPORT_SNAPSHOT_TTL
                && e.last_used_at.elapsed() <= EXPORT_SNAPSHOT_TTL
        });
    }

    fn enforce_cap(&mut self) {
        while self.entries.len() >= MAX_EXPORT_SNAPSHOTS {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.entries.remove(&oldest_key);
        }
    }
}

/// Verified caller identity & tenant isolation scope resolved from an API key or OIDC JWT.
#[derive(Debug, Clone)]
pub struct AuthenticatedPrincipal {
    pub actor: String,
    pub resolved_role: Option<String>,
    pub is_admin: bool,
    pub is_superuser: bool,
    pub can_write: bool,
    pub tenant_scopes: Vec<String>,
    /// True only for unscoped non-RLS roles in single-tenant deployments (zero RLS policies in DB).
    pub unscoped_single_tenant: bool,
    pub auth_method: &'static str,
}

impl AuthenticatedPrincipal {
    pub fn tenant_label(&self) -> String {
        if self.is_admin {
            "*".into()
        } else if let Some(first) = self.tenant_scopes.first() {
            first.clone()
        } else {
            self.resolved_role
                .clone()
                .unwrap_or_else(|| "none".into())
        }
    }
}

/// Fail-closed HTTP authentication error classification.
#[derive(Debug, Clone)]
pub enum HttpAuthFailure {
    Unauthorized(String),
    Forbidden(String),
    Unavailable(String),
}

/// Typed extension column registered on a built-in table (`spans`, `scores`, or `annotations`).
/// Stored durably in `<data_dir>/builtin_schema_extensions.json` and synced to Stateless S3
/// (`stateless_state/builtin_schema_extensions.json`).
#[derive(Debug, Clone, PartialEq)]
pub struct BuiltinColumnExtension {
    /// Current user-facing SQL column name (updated by `RENAME COLUMN`).
    pub name: String,
    /// Stable backing attribute key in `attributes` (preserved across `RENAME COLUMN` so
    /// historical spans/scores remain readable with zero rewrite!).
    pub attr_key: String,
    /// ClickHouse-compatible typed column definition.
    pub col_type: CustomColType,
    /// Optional literal default value returned for rows lacking `attr_key` (or cleared rows).
    pub default_value: Option<JsonValue>,
    /// Optional SQL default expression (e.g. `now()`, `'v1'`).
    pub default_expr: Option<String>,
    /// Optional nanosecond timestamp watermark set by `CLEAR COLUMN`: rows with timestamp
    /// `< cleared_before_ns` return the default value / `NULL` instead of historical attributes.
    pub cleared_before_ns: Option<i64>,
    /// Whether this extension column accepts `NULL` values.
    pub nullable: bool,
}

impl BuiltinColumnExtension {
    pub fn new(name: impl Into<String>, col_type: CustomColType) -> Self {
        let name = name.into();
        let nullable = matches!(col_type, CustomColType::Nullable(_));
        Self {
            attr_key: name.clone(),
            name,
            col_type,
            default_value: None,
            default_expr: None,
            cleared_before_ns: None,
            nullable,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(self.name.clone()));
        m.insert("attr_key".into(), JsonValue::String(self.attr_key.clone()));
        m.insert(
            "col_type".into(),
            JsonValue::String(self.col_type.to_ch_type_str()),
        );
        if let Some(ref dv) = self.default_value {
            m.insert("default_value".into(), dv.clone());
        }
        if let Some(ref de) = self.default_expr {
            m.insert("default_expr".into(), JsonValue::String(de.clone()));
        }
        if let Some(ts) = self.cleared_before_ns {
            m.insert("cleared_before_ns".into(), JsonValue::Int(ts));
        }
        m.insert("nullable".into(), JsonValue::Bool(self.nullable));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let name = v
            .get("name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("builtin column extension missing 'name'".into())
            })?
            .to_string();
        let attr_key = v
            .get("attr_key")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&name)
            .to_string();
        let type_str = v
            .get("col_type")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption(format!(
                    "builtin column extension '{name}' missing 'col_type'"
                ))
            })?;
        let col_type = CustomColType::parse_ch_type(type_str)?;
        let default_value = v.get("default_value").cloned();
        let default_expr = v
            .get("default_expr")
            .and_then(|x| x.as_str())
            .map(|s| s.to_string());
        let cleared_before_ns = v.get("cleared_before_ns").and_then(|x| x.as_i64());
        let nullable = v
            .get("nullable")
            .and_then(|x| x.as_bool())
            .unwrap_or(matches!(col_type, CustomColType::Nullable(_)));
        Ok(Self {
            name,
            attr_key,
            col_type,
            default_value,
            default_expr,
            cleared_before_ns,
            nullable,
        })
    }
}

const BUILTIN_SCHEMA_EXTENSIONS_FILE: &str = "builtin_schema_extensions.json";

fn normalize_builtin_ext_table(table: &str) -> Option<&'static str> {
    let trimmed = table.trim();
    let bare = if let Some((db, tbl)) = trimmed.split_once('.') {
        if db.eq_ignore_ascii_case("default") {
            tbl.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    match bare.to_ascii_lowercase().as_str() {
        "spans" => Some("spans"),
        "scores" => Some("scores"),
        "annotations" => Some("annotations"),
        _ => None,
    }
}

fn is_core_builtin_column(table: &str, col_name: &str) -> bool {
    let low = col_name.trim().to_ascii_lowercase();
    match table {
        "spans" => matches!(
            low.as_str(),
            "trace_id"
                | "span_id"
                | "parent_span_id"
                | "session_id"
                | "conversation_id"
                | "user_id"
                | "agent_name"
                | "agent_version"
                | "generation_id"
                | "rollout_group_id"
                | "embodiment_id"
                | "name"
                | "operation_name"
                | "kind"
                | "provider"
                | "model"
                | "start_ns"
                | "end_ns"
                | "start_time"
                | "end_time"
                | "duration_ns"
                | "duration_ms"
                | "ttft_ms"
                | "status"
                | "status_message"
                | "finish_reason"
                | "input_tokens"
                | "output_tokens"
                | "total_tokens"
                | "cache_read_tokens"
                | "cache_write_tokens"
                | "reasoning_tokens"
                | "cost_usd"
                | "step_index"
                | "tool_name"
                | "mcp_method"
                | "mcp_resource_uri"
                | "context_depth"
                | "output_text"
                | "tool_args"
                | "tool_result"
                | "experiment_id"
                | "dataset_item_id"
                | "tags"
                | "attributes"
                | "events"
        ),
        "scores" => matches!(
            low.as_str(),
            "score_id"
                | "trace_id"
                | "span_id"
                | "name"
                | "value_num"
                | "value_bool"
                | "value_cat"
                | "pass"
                | "source"
                | "experiment_id"
                | "dataset_item_id"
                | "rationale"
                | "created_ns"
                | "evaluator_version"
                | "attributes"
                | "metadata"
        ),
        "annotations" => matches!(
            low.as_str(),
            "annotation_id"
                | "trace_id"
                | "span_id"
                | "name"
                | "label"
                | "score"
                | "comment"
                | "author"
                | "created_ns"
                | "attributes"
        ),
        _ => false,
    }
}

fn serialize_builtin_schema_extensions(
    map: &BTreeMap<String, Vec<BuiltinColumnExtension>>,
) -> Vec<u8> {
    let mut tables_obj = BTreeMap::new();
    for (tbl, cols) in map {
        tables_obj.insert(
            tbl.clone(),
            JsonValue::Array(cols.iter().map(BuiltinColumnExtension::to_json).collect()),
        );
    }
    let mut root = BTreeMap::new();
    root.insert(
        "format".into(),
        JsonValue::String("trajectdb_builtin_schema_extensions_v1".into()),
    );
    root.insert("tables".into(), JsonValue::Object(tables_obj));
    JsonValue::Object(root)
        .to_canonical_string()
        .into_bytes()
}

fn load_builtin_schema_extensions(
    storage_root: &Path,
) -> Result<BTreeMap<String, Vec<BuiltinColumnExtension>>> {
    let path = storage_root.join(BUILTIN_SCHEMA_EXTENSIONS_FILE);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let txt = fs::read_to_string(&path)?;
    if txt.trim().is_empty() {
        return Ok(BTreeMap::new());
    }
    let parsed = crate::codec::json::parse(&txt)?;
    let mut out = BTreeMap::new();
    if let Some(tables) = parsed.get("tables").and_then(|v| v.as_object()) {
        for (tbl, arr_val) in tables {
            let Some(canonical) = normalize_builtin_ext_table(tbl) else {
                continue;
            };
            let Some(arr) = arr_val.as_array() else {
                continue;
            };
            let mut cols = Vec::with_capacity(arr.len());
            for item in arr {
                cols.push(BuiltinColumnExtension::from_json(item)?);
            }
            out.insert(canonical.to_string(), cols);
        }
    }
    Ok(out)
}

fn persist_builtin_schema_extensions(
    storage_root: &Path,
    map: &BTreeMap<String, Vec<BuiltinColumnExtension>>,
) -> Result<Vec<u8>> {
    use std::io::Write;
    let bytes = serialize_builtin_schema_extensions(map);
    let path = storage_root.join(BUILTIN_SCHEMA_EXTENSIONS_FILE);
    let tmp = storage_root.join(format!("{BUILTIN_SCHEMA_EXTENSIONS_FILE}.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, &path)?;
    if let Ok(df) = fs::File::open(storage_root) {
        let _ = df.sync_all();
    }
    Ok(bytes)
}

const DATABASES_FILE: &str = "databases.json";

/// Live in-flight SQL/ATQL query metadata powering `SHOW PROCESSES`, `system.processes`,
/// and `KILL QUERY WHERE query_id = '...'`.
#[derive(Debug, Clone)]
pub struct ActiveQueryInfo {
    pub query_id: String,
    pub user: String,
    pub role: Option<String>,
    pub query: String,
    pub started_ns: u64,
    pub elapsed_ms: f64,
    pub is_cancelled: bool,
}

impl ActiveQueryInfo {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("query_id".into(), JsonValue::String(self.query_id.clone()));
        m.insert("user".into(), JsonValue::String(self.user.clone()));
        if let Some(ref r) = self.role {
            m.insert("role".into(), JsonValue::String(r.clone()));
        } else {
            m.insert("role".into(), JsonValue::Null);
        }
        m.insert("query".into(), JsonValue::String(self.query.clone()));
        m.insert("started_ns".into(), JsonValue::Int(self.started_ns as i64));
        m.insert("elapsed_ms".into(), JsonValue::Float(self.elapsed_ms));
        m.insert("is_cancelled".into(), JsonValue::Bool(self.is_cancelled));
        JsonValue::Object(m)
    }
}

struct ActiveQueryEntry {
    query_id: String,
    user: String,
    role: Option<String>,
    query: String,
    started_ns: u64,
    started_at: Instant,
    cancel: Arc<AtomicBool>,
}

struct ActiveQueryGuard {
    map: Arc<Mutex<BTreeMap<String, ActiveQueryEntry>>>,
    query_id: String,
}

impl Drop for ActiveQueryGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(&self.query_id);
        }
    }
}

static NEXT_ACTIVE_QUERY_SEQ: AtomicU64 = AtomicU64::new(1);

fn default_databases_set() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("default".to_string());
    set.insert("system".to_string());
    set
}

fn serialize_databases(dbs: &BTreeSet<String>) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "format".into(),
        JsonValue::String("trajectdb_databases_v1".into()),
    );
    root.insert(
        "databases".into(),
        JsonValue::Array(dbs.iter().cloned().map(JsonValue::String).collect()),
    );
    JsonValue::Object(root)
        .to_canonical_string()
        .into_bytes()
}

fn load_databases_file(storage_root: &Path) -> Result<BTreeSet<String>> {
    let mut out = default_databases_set();
    let path = storage_root.join(DATABASES_FILE);
    if !path.is_file() {
        return Ok(out);
    }
    let raw = fs::read_to_string(&path)?;
    if raw.trim().is_empty() {
        return Ok(out);
    }
    let parsed = crate::codec::json::parse(&raw)?;
    if let Some(arr) = parsed.get("databases").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(name) = item.as_str() {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    out.insert(trimmed.to_string());
                }
            }
        }
    }
    Ok(out)
}

fn persist_databases_file(storage_root: &Path, dbs: &BTreeSet<String>) -> Result<Vec<u8>> {
    use std::io::Write;
    let bytes = serialize_databases(dbs);
    let path = storage_root.join(DATABASES_FILE);
    let tmp = storage_root.join(format!("{DATABASES_FILE}.tmp"));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, &path)?;
    if let Ok(df) = fs::File::open(storage_root) {
        let _ = df.sync_all();
    }
    Ok(bytes)
}

fn validate_database_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "database name cannot be empty".into(),
        ));
    }
    if trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid database name '{trimmed}' (allowed: ASCII alphanumeric, '_', '-')"
        )));
    }
    Ok(trimmed.to_string())
}

fn check_part_report_to_json(rep: &TableCheckPartReport) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("part_name".into(), JsonValue::String(rep.part_name.clone()));
    m.insert("passed".into(), JsonValue::Bool(rep.passed));
    m.insert("rows".into(), JsonValue::Int(rep.rows as i64));
    m.insert("bytes".into(), JsonValue::Int(rep.bytes as i64));
    m.insert("message".into(), JsonValue::String(rep.message.clone()));
    JsonValue::Object(m)
}

fn dir_disk_usage_bytes(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(dir_disk_usage_bytes(&p));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn verify_wal_segment_file(path: &Path, key_ring: Option<&KeyRing>) -> Result<u64> {
    let raw = fs::read(path)?;
    if raw.len() < 8 {
        return Err(DbError::Corruption(format!(
            "WAL segment '{}' shorter than 8-byte header ({} bytes)",
            path.display(),
            raw.len()
        )));
    }
    if &raw[0..4] != b"TWAL" {
        return Err(DbError::Corruption(format!(
            "bad WAL magic in '{}'",
            path.display()
        )));
    }
    let version = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if version != 1 {
        return Err(DbError::Corruption(format!(
            "unsupported WAL version {version} in '{}'",
            path.display()
        )));
    }
    let mut pos = 8usize;
    let mut frames = 0u64;
    while pos < raw.len() {
        if pos + 8 > raw.len() {
            return Err(DbError::Corruption(format!(
                "truncated WAL frame header at offset {pos}"
            )));
        }
        let body_len = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let expected_crc = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap());
        if body_len < 9
            || pos
                .checked_add(8)
                .and_then(|v| v.checked_add(body_len))
                .is_none_or(|end| end > raw.len())
        {
            return Err(DbError::Corruption(format!(
                "truncated WAL frame payload at offset {pos} (body_len={body_len})"
            )));
        }
        let body = &raw[pos + 8..pos + 8 + body_len];
        let actual_crc = crate::crypto::crc32c::crc32c(body);
        if actual_crc != expected_crc {
            return Err(DbError::Corruption(format!(
                "WAL frame CRC32C mismatch at offset {pos}"
            )));
        }
        let lsn = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let record_type = WalRecordType::from_u8(body[8])?;
        let raw_payload = &body[9..];
        if let Some(kr) = key_ring {
            if !crate::crypto::aead::is_aead_envelope(raw_payload) {
                return Err(DbError::Corruption(format!(
                    "plaintext WAL frame at offset {pos} while encryption is enabled"
                )));
            }
            let aad = crate::storage::wal::wal_frame_aad(lsn, record_type);
            kr.decrypt(&aad, raw_payload)?;
        } else if crate::crypto::aead::is_aead_envelope(raw_payload) {
            return Err(DbError::Corruption(format!(
                "encrypted WAL frame at offset {pos} without KMS KeyRing"
            )));
        }
        frames += 1;
        pos += 8 + body_len;
    }
    Ok(frames)
}

/// Thread-safe handle to a TrajectDB database instance.
#[derive(Clone)]
pub struct TrajectDb {
    instance_id: u64,
    pub(crate) inner: Arc<RwLock<DbInner>>,
    /// Direct shared handle to the lock-striped span memtable (identical instance as `DbInner::span_memtable`)
    /// so concurrent streaming writers insert into disjoint stripes without acquiring `self.inner.write()`!
    span_memtable: StripedSpanMemTable,
    /// Shared/exclusive flush barrier coordinating parallel off-`DbInner` memtable appends with
    /// exclusive flush/drain/purge operations.
    /// Strict lock hierarchy (deadlock-free):
    /// `dedup_import_lock` -> `s3_publish_lock` -> `memtable_flush_gate` -> `self.inner` ->
    /// `span_memtable` (`flushing` -> `stripes[0..N]`) -> `bg_flush_state` / `auth_cache`.
    memtable_flush_gate: Arc<RwLock<()>>,
    /// Prevents thundering herd when multiple concurrent writers cross flush thresholds at once.
    auto_flush_in_progress: Arc<AtomicBool>,
    /// Live count of concurrent `ingest_spans` threads (avoids nested thread-spawn oversubscription).
    active_ingest_writers: Arc<AtomicUsize>,
    /// O(1) lock-free indicator for active `spans` CDC triggers (fast-path bypass when false).
    has_span_triggers: Arc<AtomicBool>,
    /// Shared write-generation counter (identical `Arc` as `DbInner::data_generation`) bumped
    /// strictly after parallel striped memtable insertion for immediate query-cache invalidation.
    data_generation: Arc<AtomicU64>,
    flush_rows_threshold: usize,
    flush_bytes_threshold: usize,
    /// Dedicated lock-free O(1) auth & RLS lookup cache completely decoupled from `self.inner`!
    /// Lock order (when rebuilding): ALWAYS `self.inner` -> `self.auth_cache` (deadlock-free!).
    auth_cache: Arc<RwLock<AuthLookupCache>>,
    /// Serializes off-lock S3 publish phases without ever blocking `self.inner` readers!
    s3_publish_lock: Arc<Mutex<()>>,
    indexer: Arc<AsyncIndexer>,
    idempotency: Arc<Mutex<IdempotencyStore>>,
    group_commit: Arc<GroupCommitQueue>,
    dedup_import_lock: Arc<Mutex<()>>,
    rebalance_export_snaps: Arc<Mutex<ExportSnapshotMap>>,
    ingest_flags: IngestPrepFlags,
    oidc: Arc<OidcVerifier>,
    audit_logger: Arc<AuditLogger>,
    media_acl: Arc<MediaAclStore>,
    kms_manager: Arc<RwLock<Option<Arc<KmsEnvelopeManager>>>>,
    kms_vault_lock: Arc<Mutex<()>>,
    mv_catalog: Arc<crate::storage::materialized_views::MaterializedViewCatalog>,
    dictionaries: Arc<crate::storage::dictionaries::DictionaryStore>,
    custom_tables: Arc<crate::storage::custom_tables::CustomTableStore>,
    /// Zero-copy Copy-on-Write branch catalog (`<data_dir>/branches`) with GC segment pinning.
    pub branches: Arc<BranchCatalog>,
    /// Sub-millisecond inline streaming continuous alerts engine (`<data_dir>/alerts`).
    pub streaming_alerts: Arc<StreamingAlertEngine>,
    /// Fleet-wide edge flight-recorder `TriggerPolicy` registry (`DEPLOY TRIGGER`).
    pub flight_policies: Arc<RwLock<Vec<TriggerPolicy>>>,
    /// Persistent cryptographic erasure metadata for shredded named KMS keys (`PROVE ERASURE`).
    shredded_keys: Arc<RwLock<BTreeMap<String, ShreddedKeyRecord>>>,
    /// Persistent 32-byte server attestation key for `PROVE TRACE` / `PROVE ERASURE` / `VERIFY PROOF`.
    /// Wrapped in [`ZeroizingKey`] so raw key material is volatile-zeroized on Drop (RT1-P1-2).
    proof_attestation_key: Arc<RwLock<Option<ZeroizingKey>>>,
    /// Tenant-to-DAG-node-hash ownership set (RT4-P0-1): maps `node_hash -> owning tenant_ids`
    /// so cross-tenant compaction edge/head registration cannot exfiltrate another tenant's DAG nodes.
    dag_node_owners: Arc<RwLock<HashMap<[u8; 32], HashSet<String>>>>,
    /// One-time lazy hydration flag for pre-existing on-disk `.tseg` segments after DB reopen.
    dag_node_owners_hydrated: Arc<AtomicBool>,
    iceberg_catalog: Arc<IcebergRestCatalog>,
    external_tables: Arc<ExternalTableRegistry>,
    migrations: Arc<MigrationStore>,
    migration_exec_lock: Arc<Mutex<()>>,
    builtin_extensions: Arc<RwLock<BTreeMap<String, Vec<BuiltinColumnExtension>>>>,
    databases: Arc<RwLock<BTreeSet<String>>>,
    merges_paused: Arc<AtomicBool>,
    active_queries: Arc<Mutex<BTreeMap<String, ActiveQueryEntry>>>,
    started_at: Instant,
    stateless_s3: Option<Arc<crate::storage::stateless_ingest::StatelessS3ServerEngine>>,
    storage_root: PathBuf,
    mv_watermark_path: PathBuf,
    bg_flush_state: Arc<(Mutex<BgFlushState>, std::sync::Condvar)>,
    /// Continuous online background tenant-partitioned compactor (declared strictly BEFORE
    /// `_data_dir_lock` so dropping the last `TrajectDb` handle cleanly stops the background
    /// thread BEFORE releasing `.trajectdb.lock`!).
    auto_tenant_compactor: Option<Arc<AutoTenantCompactorHandle>>,
    /// Declared strictly BEFORE `_data_dir_lock` so dropping the final `TrajectDb` handle drains
    /// any in-flight background flush thread BEFORE releasing `.trajectdb.lock`!
    _bg_flush_drain: Arc<BgFlushDrainGuard>,
    /// Exclusive OS-level + in-process lock on `<storage_root>/.trajectdb.lock`.
    _data_dir_lock: Arc<DataDirLock>,
}

impl TrajectDb {
    /// Open or create a TrajectDB instance at `config.data_dir` with full WAL crash recovery
    /// and automatic secondary-index self-healing.
    ///
    /// When `config.stateless_s3` is configured, all local WAL/segment/scratch state is redirected
    /// to a per-instance ephemeral temp directory so ZERO `.wal` or `.tseg` files are ever created
    /// in `config.data_dir`.
    pub fn open(mut config: DbConfig) -> Result<Self> {
        let instance_id = NEXT_DB_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let is_stateless = config.stateless_s3.is_some();
        let storage_root = if is_stateless {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb-stateless-ephemeral-{}-{}-{}",
                std::process::id(),
                instance_id,
                now_unix_nanos()
            ));
            fs::create_dir_all(&dir)?;
            dir
        } else {
            fs::create_dir_all(&config.data_dir)?;
            config.data_dir.clone()
        };
        // Acquire exclusive `.trajectdb.lock` BEFORE opening WAL, segments, or catalogs so
        // concurrent server instances or offline CLI tools NEVER corrupt a live data directory!
        let data_dir_lock = Arc::new(DataDirLock::acquire(&storage_root)?);
        // Sweep any orphaned `.spill/q_*` query spill directories left behind by a prior SIGKILL.
        let _ = crate::query::spill::SpillDir::sweep_stale_dirs(&storage_root);
        let wal_dir = storage_root.join("wal");
        let chunks_dir = storage_root.join("chunks");
        let segs_dir = storage_root.join("segments");
        let lsm_dir = storage_root.join("eval_lsm");
        let idx_dir = storage_root.join("indexes");
        fs::create_dir_all(&idx_dir)?;

        if let Some(ref oc) = config.oidc_config {
            oc.validate()?;
        }
        let oidc = Arc::new(OidcVerifier::new(config.oidc_config.clone()));
        let audit_path = config
            .audit_log_path
            .clone()
            .unwrap_or_else(|| storage_root.join("audit").join("siem_audit.jsonl"));
        let audit_logger = Arc::new(AuditLogger::open(&audit_path, config.audit_fsync)?);
        let media_acl = Arc::new(MediaAclStore::open(storage_root.join("media_acl.json"))?);

        // In Stateless S3 mode, restore KMS envelopes, built-in schema extensions & catalog state
        // (MVs, dictionaries, custom tables) from S3 BEFORE opening local catalog handles!
        let bootstrap_s3 = if let Some((ref store, ref s3_cfg)) = config.stateless_s3 {
            let boot = StatelessS3ServerEngine::new(Arc::clone(store), s3_cfg.clone(), None)?;
            if let Some(env_bytes) = boot.get_state_object("kms_envelopes.json")? {
                let kms_dir = storage_root.join("kms");
                fs::create_dir_all(&kms_dir)?;
                fs::write(kms_dir.join("envelopes.json"), env_bytes)?;
            }
            restore_stateless_catalog_bundle(&boot, &storage_root)?;
            if let Some(ext_bytes) = boot.get_state_object(BUILTIN_SCHEMA_EXTENSIONS_FILE)? {
                fs::write(storage_root.join(BUILTIN_SCHEMA_EXTENSIONS_FILE), ext_bytes)?;
            }
            if let Some(db_bytes) = boot.get_state_object(DATABASES_FILE)? {
                fs::write(storage_root.join(DATABASES_FILE), db_bytes)?;
            }
            if let Some(mig_bytes) = boot.get_state_object("schema_migrations.json")? {
                fs::write(storage_root.join("schema_migrations.json"), mig_bytes)?;
            }
            Some(boot)
        } else {
            None
        };

        let mut key_ring = config.resolved_key_ring();
        if let Some(ref kr) = key_ring {
            config.key_ring = Some(kr.clone());
            config.encryption_key = None;
        }
        let initial_kms_mgr = if let Some(ref provider) = config.kms_provider {
            let key_id = config
                .kms_key_id
                .clone()
                .unwrap_or_else(|| "trajectdb-master".into());
            let env_path = storage_root.join("kms").join("envelopes.json");
            let mgr = Arc::new(KmsEnvelopeManager::open(
                provider.clone(),
                key_id,
                &env_path,
                std::time::Duration::from_secs(config.kms_cache_ttl_secs.max(1)),
            )?);
            if let Some(ref kr) = key_ring {
                mgr.attach_keyring(kr.clone())?;
            } else {
                let kr = mgr.bootstrap_keyring()?;
                config.key_ring = Some(kr.clone());
                key_ring = Some(kr);
            }
            if let Some(ref boot) = bootstrap_s3
                && env_path.exists()
            {
                let bytes = fs::read(&env_path)?;
                boot.put_state_object("kms_envelopes.json", &bytes)?;
            }
            Some(mgr)
        } else {
            None
        };
        let kms_manager = Arc::new(RwLock::new(initial_kms_mgr));

        // Reload sealed Named KMS Key Vault (`kms/named_keys.tae2`) BEFORE opening catalogs/tables
        // so per-column named keys survive DB restarts seamlessly (failing closed if missing/wrong key!).
        let named_vault_path = storage_root.join("kms").join("named_keys.tae2");
        if named_vault_path.exists() {
            let sealed = fs::read(&named_vault_path)?;
            if let Some(ref kr) = key_ring {
                if kr.has_master_key() {
                    kr.import_named_keys_sealed(&sealed)?;
                } else {
                    return Err(DbError::Corruption(
                        "encrypted kms/named_keys.tae2 vault present but KeyRing has no master key"
                            .into(),
                    ));
                }
            } else {
                return Err(DbError::Corruption(
                    "encrypted kms/named_keys.tae2 vault present but no KMS KeyRing was configured"
                        .into(),
                ));
            }
        }

        let mv_catalog = Arc::new(MaterializedViewCatalog::open_with_keyring(
            &storage_root,
            key_ring.clone(),
        )?);
        let dictionaries = Arc::new(DictionaryStore::open_with_keyring(
            &storage_root,
            key_ring.clone(),
        )?);
        let custom_tables = Arc::new(CustomTableStore::open_with_keyring(
            &storage_root,
            key_ring.clone(),
        )?);
        let branches = Arc::new(BranchCatalog::open(&storage_root, key_ring.clone())?);
        let streaming_alerts =
            Arc::new(StreamingAlertEngine::open(&storage_root, key_ring.clone())?);
        let flight_policies = Arc::new(RwLock::new(Vec::new()));
        let shredded_keys = Arc::new(RwLock::new(load_shredded_keys_file(
            &storage_root,
            key_ring.as_ref(),
        )?));
        let proof_attestation_key = Arc::new(RwLock::new(load_proof_attestation_key_file(
            &storage_root,
            key_ring.as_ref(),
        )?));
        let iceberg_dir = storage_root.join("iceberg_catalog");
        let warehouse_uri = format!("file://{}", iceberg_dir.display());
        let iceberg_catalog = Arc::new(IcebergRestCatalog::open(&iceberg_dir, warehouse_uri)?);
        let external_tables = Arc::new(ExternalTableRegistry::open(&storage_root)?);
        let migrations = Arc::new(MigrationStore::open(&storage_root)?);
        let builtin_extensions =
            Arc::new(RwLock::new(load_builtin_schema_extensions(&storage_root)?));
        let databases = Arc::new(RwLock::new(load_databases_file(&storage_root)?));
        let merges_paused = Arc::new(AtomicBool::new(false));
        let active_queries = Arc::new(Mutex::new(BTreeMap::new()));
        let started_at = Instant::now();
        let stateless_s3 = if let Some((ref store, ref s3_cfg)) = config.stateless_s3 {
            Some(Arc::new(StatelessS3ServerEngine::new(
                Arc::clone(store),
                s3_cfg.clone(),
                key_ring.clone().map(Arc::new),
            )?))
        } else {
            None
        };
        let merkle = MerkleDagStore::open_with_keyring(&chunks_dir, key_ring.clone())?
            .with_profile(config.compression_profile)
            .with_max_ram_index_entries(config.max_ram_index_entries);
        let mut merkle = if let Some(cache_b) = config.solid_block_cache_bytes {
            merkle.with_solid_block_cache_bytes(cache_b)
        } else {
            merkle
        };
        let mut columnar = ColumnarStore::open_with_lazy_catalog(
            &segs_dir,
            key_ring.clone(),
            config.max_mmap_segments,
            config.max_cached_zonemaps,
        )?;
        let mut eval_lsm = EvalLsmStore::open_with_keyring(
            &lsm_dir,
            config.eval_lsm_flush_bytes,
            key_ring.clone(),
        )?;
        if let Some(ref s3_eng) = stateless_s3 {
            restore_stateless_rbac_and_scores(s3_eng, &mut eval_lsm)?;
        }
        let (effective_cold_store, block_cache, nvme_cache) =
            if let Some(ref cs) = config.cold_store {
            let (base_store, nvme_c): (Arc<dyn ObjectStore>, Option<Arc<NvmeDiskCache>>) =
                if let Some(ref nvme_dir) = config.nvme_cache_dir {
                    let mut ncfg = NvmeCacheConfig::new(nvme_dir)
                        .with_max_bytes(config.nvme_cache_max_bytes);
                    if let Some(ref kr) = key_ring {
                        ncfg = ncfg.with_key_ring(Arc::new(kr.clone()));
                    }
                    let disk_cache = Arc::new(NvmeDiskCache::open(ncfg)?);
                    let wrapped_disk: Arc<dyn ObjectStore> =
                        Arc::new(CachingObjectStore::new(cs.clone(), disk_cache.clone()));
                    (wrapped_disk, Some(disk_cache))
                } else {
                    (cs.clone(), None)
                };
            if config.block_cache_bytes > 0 {
                let cache = Arc::new(LruBlockCache::new(config.block_cache_bytes));
                let wrapped: Arc<dyn ObjectStore> =
                    Arc::new(CachedObjectStore::new(base_store, cache.clone()));
                (Some(wrapped), Some(cache), nvme_c)
            } else {
                (Some(base_store), None, nvme_c)
            }
        } else {
            (None, None, None)
        };
        if let Some(ref cs) = effective_cold_store {
            columnar.attach_cold_store(cs.clone())?;
            if config.object_store_primary {
                // Detect whether this local pod already has an active WAL tail so we NEVER let a
                // foreign shard's manifest inflate `flushed_lsn` and silently skip local WAL replay!
                let has_local_wal = fs::read_dir(&wal_dir)
                    .ok()
                    .map(|rd| {
                        rd.flatten().any(|e| {
                            e.file_name().to_str().is_some_and(|n| {
                                n.starts_with("wal_") && n.ends_with(".log")
                            }) && e.metadata().map(|m| m.len() > 8).unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
                merkle.attach_remote_store(cs.clone(), &config.object_store_prefix);
                columnar.mount_object_store_manifest_for_node(
                    cs.clone(),
                    &config.object_store_prefix,
                    Some(&config.node_id),
                    has_local_wal,
                )?;
                let catalog = crate::storage::compactor::ManifestCatalog::new(
                    cs.clone(),
                    &config.object_store_prefix,
                );
                if let Some(manifest) = catalog.load_latest()?
                    && !manifest.eval_ssts.is_empty()
                {
                    eval_lsm.mount_remote_ssts(&manifest.eval_ssts, cs.clone())?;
                }
            }
        }
        columnar.set_merkle_handle(merkle.read_handle());
        let mut tier_manager = TierManager::open(&storage_root)?;
        for seg in &columnar.segments {
            if let Some(fname) = seg.path.file_name().and_then(|n| n.to_str()) {
                tier_manager.register_hot_segment(
                    seg.zonemap.segment_id,
                    fname.to_string(),
                    seg.zonemap.min_start_ns,
                    seg.zonemap.max_start_ns,
                    seg.file_size_bytes,
                    seg.zonemap.row_count,
                );
            }
        }

        let active_master_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
        let tidx_path = idx_dir.join("fulltext.tidx");
        let wm_path = idx_dir.join("watermark.lsn");
        let mut idx_watermark_lsn: u64 = fs::read_to_string(&wm_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let mut need_full_rebuild = false;
        let mut fulltext = if tidx_path.exists() {
            match load_secondary_fulltext_index(&tidx_path, active_master_kr) {
                Ok(ft) => ft,
                Err(err) => {
                    let is_env = fs::read(&tidx_path)
                        .ok()
                        .is_some_and(|b| crate::crypto::aead::is_aead_envelope(&b));
                    if active_master_kr.is_some() || is_env {
                        return Err(err);
                    }
                    need_full_rebuild = true;
                    FullTextIndex::new()
                }
            }
        } else {
            if !columnar.segments.is_empty() {
                need_full_rebuild = true;
            }
            FullTextIndex::new()
        };

        let thnsw_path = idx_dir.join("vectors.thnsw");
        let mut vector = if thnsw_path.exists() {
            match load_secondary_vector_index(&thnsw_path, active_master_kr) {
                Ok(v) => v,
                Err(err) => {
                    let is_env = fs::read(&thnsw_path)
                        .ok()
                        .is_some_and(|b| crate::crypto::aead::is_aead_envelope(&b));
                    if active_master_kr.is_some() || is_env {
                        return Err(err);
                    }
                    need_full_rebuild = true;
                    HnswIndex::new(config.vector_dim, DistanceMetric::Cosine)
                }
            }
        } else {
            if !columnar.segments.is_empty() {
                need_full_rebuild = true;
            }
            HnswIndex::new(config.vector_dim, DistanceMetric::Cosine)
        };
        vector.set_compression_profile(config.compression_profile);

        // Incremental watermark-based secondary index catch-up:
        // - If persisted indexes loaded cleanly and watermark.lsn exists, ONLY index segments with
        //   `max_lsn > watermark_lsn` (O(delta) startup, never re-reads historical segments!)
        // - Skipped in stateless `object_store_primary` boot so compute pods NEVER download petabytes!
        let mut need_index_rebuild = need_full_rebuild;
        if !config.object_store_primary {
            let seg_total_rows = columnar.total_rows();
            if need_full_rebuild {
                fulltext = FullTextIndex::new();
                vector = HnswIndex::new(config.vector_dim, DistanceMetric::Cosine);
                vector.set_compression_profile(config.compression_profile);
                idx_watermark_lsn = 0;
            }
            if need_full_rebuild
                || (idx_watermark_lsn > 0 && columnar.flushed_lsn > idx_watermark_lsn)
                || (idx_watermark_lsn == 0 && fulltext.doc_count() < seg_total_rows.min(MAX_INMEM_FULLTEXT_DOCS))
            {
                need_index_rebuild = true;
                for seg in columnar.segments.iter().rev() {
                    if idx_watermark_lsn > 0 && seg.zonemap.max_lsn <= idx_watermark_lsn {
                        continue;
                    }
                    if fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS
                        && vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES
                    {
                        break;
                    }
                    for sp in seg.read_all_spans()? {
                        index_span_into_secondary(
                            &sp,
                            &merkle,
                            &mut fulltext,
                            &mut vector,
                            config.auto_sketch_embeddings,
                        );
                    }
                }
            }
        }

        let (wal, wal_entries, recovery_report) = WriteAheadLog::open_with_keyring(
            &wal_dir,
            config.wal_max_segment_bytes,
            config.wal_sync_mode,
            key_ring.clone(),
        )?;
        let last_replicated_lsn = load_replicated_lsn(&wal_dir);

        let flushed_lsn = columnar.flushed_lsn;
        let mut span_memtable: Vec<Arc<Span>> = Vec::new();
        let mut memtable_min_lsn = u64::MAX;
        let mut memtable_max_lsn = 0u64;
        let mut memtable_approx_bytes = 0usize;
        let mut indexes_dirty = need_index_rebuild;
        let mut replay_span_pos: HashMap<SpanLwwKey, usize> = HashMap::new();
        let lww_unreconciled_path = storage_root.join("lww_unreconciled");
        let mut lww_read_dedup_init = lww_unreconciled_path.exists();
        let mv_watermark_path = storage_root.join("mv_watermark.lsn");
        let mv_watermark_lsn: u64 = fs::read_to_string(&mv_watermark_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let has_mvs_at_open = mv_catalog
            .list_mvs()
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let mut mv_replay_spans: Vec<Span> = Vec::new();
        let mut mv_replay_scores: Vec<EvalScore> = Vec::new();
        let mut mv_replay_invalidated_spans = false;

        for entry in wal_entries {
            match entry.record_type {
                WalRecordType::Span => {
                    if entry.lsn > flushed_lsn
                        && let Ok(sp) = Span::decode_bin(&entry.payload) {
                            let sp_has_lww = sp.attributes.contains_key("_version")
                                || sp.attributes.contains_key("_peerdb_version")
                                || sp.attributes.contains_key("is_deleted")
                                || sp.attributes.contains_key("_peerdb_is_deleted");
                            if span_is_deleted(&sp)
                                || (sp_has_lww && !columnar.segments.is_empty())
                            {
                                lww_read_dedup_init = true;
                            }
                            if has_mvs_at_open && entry.lsn > mv_watermark_lsn && !span_is_deleted(&sp) {
                                mv_replay_spans.push(sp.clone());
                            }
                            index_span_into_secondary(
                                &sp,
                                &merkle,
                                &mut fulltext,
                                &mut vector,
                                config.auto_sketch_embeddings,
                            );
                            memtable_min_lsn = memtable_min_lsn.min(entry.lsn);
                            memtable_max_lsn = memtable_max_lsn.max(entry.lsn);
                            memtable_approx_bytes = memtable_approx_bytes.saturating_add(entry.payload.len());
                            if !sp.span_id.is_zero() {
                                let key = sp.lww_key();
                                if let Some(&existing_idx) = replay_span_pos.get(&key) {
                                    let existing = &span_memtable[existing_idx];
                                    let new_ver = span_lww_version(&sp);
                                    let old_ver = span_lww_version(existing);
                                    let new_del = span_is_deleted(&sp);
                                    let old_del = span_is_deleted(existing);
                                    if new_ver > old_ver
                                        || (new_ver == old_ver && (new_del || !old_del))
                                    {
                                        span_memtable[existing_idx] = Arc::new(sp);
                                    }
                                } else {
                                    let idx = span_memtable.len();
                                    span_memtable.push(Arc::new(sp));
                                    replay_span_pos.insert(key, idx);
                                }
                            } else {
                                span_memtable.push(Arc::new(sp));
                            }
                            indexes_dirty = true;
                        }
                }
                WalRecordType::EvalPut => {
                    let sc = EvalScore::decode_bin(&entry.payload)?;
                    if has_mvs_at_open && entry.lsn > mv_watermark_lsn && !eval_score_is_deleted(&sc) {
                        mv_replay_scores.push(sc.clone());
                    }
                    eval_lsm.put_score(&sc)?;
                }
                WalRecordType::EvalDelete => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let key = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_score(key, ver)?;
                    }
                }
                WalRecordType::DatasetSnapshot => {
                    let ds = DatasetSnapshot::decode_bin(&entry.payload)?;
                    eval_lsm.put_dataset(&ds)?;
                }
                WalRecordType::Experiment => {
                    let exp = Experiment::decode_bin(&entry.payload)?;
                    eval_lsm.put_experiment(&exp)?;
                }
                WalRecordType::Checkpoint => {
                    let cp = crate::model::eval::ReplayCheckpoint::decode_bin(&entry.payload)?;
                    eval_lsm.put_checkpoint(&cp)?;
                }
                WalRecordType::RlGeneration => {
                    let g = PolicyGeneration::decode_bin(&entry.payload)?;
                    eval_lsm.put_generation(&g)?;
                }
                WalRecordType::RlSignal => {
                    let s = RlSignal::decode_bin(&entry.payload)?;
                    eval_lsm.put_rl_signal(&s)?;
                }
                WalRecordType::Memory => {
                    let m = MemoryRecord::decode_bin(&entry.payload)?;
                    eval_lsm.put_memory(&m)?;
                }
                WalRecordType::SensorFrame => {
                    let f = SensorFrame::decode_bin(&entry.payload)?;
                    eval_lsm.put_sensor_frame(&f)?;
                }
                WalRecordType::PlanGraph => {
                    let p = PlanGraph::decode_bin(&entry.payload)?;
                    eval_lsm.put_plan(&p)?;
                }
                WalRecordType::MediaAsset => {
                    let a = MediaAsset::decode_bin(&entry.payload)?;
                    eval_lsm.put_media_asset(&a)?;
                }
                WalRecordType::ComputerAction => {
                    let c = ComputerAction::decode_bin(&entry.payload)?;
                    eval_lsm.put_computer_action(&c)?;
                }
                WalRecordType::MaterializedView => {
                    let mv = MaterializedView::decode_bin(&entry.payload)?;
                    eval_lsm.put_materialized_view(&mv)?;
                }
                WalRecordType::MaterializedViewDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_materialized_view(name, ver)?;
                    }
                }
                WalRecordType::GdprPurgeUser => {
                    if let Some((ver, uid)) = decode_gdpr_wal_payload(&entry.payload) {
                        if entry.lsn > mv_watermark_lsn {
                            mv_replay_invalidated_spans = true;
                        }
                        // Only purge columnar segments when `entry.lsn > flushed_lsn`: live GDPR
                        // purges synchronously apply `.tdv`/segment purges before returning, so
                        // replaying an older purge against segments flushed AFTER the purge would
                        // wrongly wipe post-purge spans!
                        if entry.lsn > flushed_lsn {
                            span_memtable.retain(|s| s.user_id != uid);
                            replay_span_pos.clear();
                            for (idx, s) in span_memtable.iter().enumerate() {
                                if !s.span_id.is_zero() {
                                    replay_span_pos.insert(s.lww_key(), idx);
                                }
                            }
                            columnar.purge_user_during_replay(uid)?;
                        }
                        // Deterministic GDPR replay using the exact persisted purge version!
                        for m in eval_lsm.all_memories()?.into_iter().filter(|m| m.user_id == uid) {
                            eval_lsm.delete_memory(&m.memory_id, ver)?;
                        }
                        for a in eval_lsm.all_media_assets()?.into_iter().filter(|a| a.user_id == uid) {
                            eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                        }
                        for c in eval_lsm.all_computer_actions()?.into_iter().filter(|c| c.user_id == uid) {
                            eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                        }
                        for s in eval_lsm.all_voice_sessions()?.into_iter().filter(|s| s.user_id == uid) {
                            eval_lsm.delete_voice_session(&s.lsm_key(), ver)?;
                        }
                        for t in eval_lsm.all_voice_turns()?.into_iter().filter(|t| t.user_id == uid) {
                            eval_lsm.delete_voice_turn(&t.lsm_key(), ver)?;
                        }
                        for trk in eval_lsm.all_media_tracks()?.into_iter().filter(|t| t.user_id == uid) {
                            eval_lsm.delete_media_track(&trk.lsm_key(), ver)?;
                        }
                    }
                }
                WalRecordType::GdprPurgeTrace => {
                    if let Some((ver, tid_s)) = decode_gdpr_wal_payload(&entry.payload) {
                        if entry.lsn > mv_watermark_lsn {
                            mv_replay_invalidated_spans = true;
                        }
                        let (tid, _) = TraceId::parse_lossless(tid_s);
                        if !tid.is_zero() {
                            if entry.lsn > flushed_lsn {
                                span_memtable.retain(|s| s.trace_id != tid);
                                replay_span_pos.clear();
                                for (idx, s) in span_memtable.iter().enumerate() {
                                    if !s.span_id.is_zero() {
                                        replay_span_pos.insert(s.lww_key(), idx);
                                    }
                                }
                                columnar.purge_trace_during_replay(tid)?;
                            }
                            for sc in eval_lsm.scores_for_trace(&tid)? {
                                eval_lsm.delete_score(&sc.lsm_key(), ver)?;
                            }
                            for m in eval_lsm.all_memories()?.into_iter().filter(|m| m.source_trace_id == Some(tid)) {
                                eval_lsm.delete_memory(&m.memory_id, ver)?;
                            }
                            for a in eval_lsm.all_media_assets()?.into_iter().filter(|a| a.trace_id == tid) {
                                eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                            }
                            for c in eval_lsm.all_computer_actions()?.into_iter().filter(|c| c.trace_id == tid) {
                                eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                            }
                            for s in eval_lsm.all_voice_sessions()?.into_iter().filter(|s| s.trace_id == tid) {
                                eval_lsm.delete_voice_session(&s.lsm_key(), ver)?;
                            }
                            for t in eval_lsm.all_voice_turns()?.into_iter().filter(|t| t.trace_id == tid) {
                                eval_lsm.delete_voice_turn(&t.lsm_key(), ver)?;
                            }
                            for trk in eval_lsm.all_media_tracks()?.into_iter().filter(|t| t.trace_id == tid) {
                                eval_lsm.delete_media_track(&trk.lsm_key(), ver)?;
                            }
                        }
                    }
                }
                WalRecordType::RebalancePruneSpans => {
                    if entry.lsn > flushed_lsn && entry.payload.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(&entry.payload);
                        let tid = TraceId(b);
                        if entry.lsn > mv_watermark_lsn {
                            mv_replay_invalidated_spans = true;
                        }
                        // Apply inline at the exact WAL LSN so spans written at higher LSNs after
                        // this prune are preserved!
                        span_memtable.retain(|s| s.trace_id != tid);
                        replay_span_pos.clear();
                        for (idx, s) in span_memtable.iter().enumerate() {
                            if !s.span_id.is_zero() {
                                replay_span_pos.insert(s.lww_key(), idx);
                            }
                        }
                        let mut one = HashSet::with_capacity(1);
                        one.insert(tid);
                        columnar.purge_traces_during_replay(&one)?;
                    }
                }
                WalRecordType::UserTablePut => {
                    let tbl = UserTable::decode_bin(&entry.payload)?;
                    eval_lsm.put_user_table(&tbl)?;
                }
                WalRecordType::UserTableDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_user_table(name, ver)?;
                    }
                }
                WalRecordType::SecondaryIndex => {
                    let idx = SecondaryIndexDef::decode_bin(&entry.payload)?;
                    eval_lsm.put_secondary_index(&idx)?;
                }
                WalRecordType::SecondaryIndexDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_secondary_index(name, ver)?;
                    }
                }
                WalRecordType::RolePut => {
                    let r = RoleDef::decode_bin(&entry.payload)?;
                    eval_lsm.put_role(&r)?;
                }
                WalRecordType::RoleDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_role(name, ver)?;
                    }
                }
                WalRecordType::PolicyPut => {
                    let p = RlsPolicy::decode_bin(&entry.payload)?;
                    eval_lsm.put_policy(&p)?;
                }
                WalRecordType::PolicyDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_policy(name, ver)?;
                    }
                }
                WalRecordType::TriggerPut => {
                    let t = TriggerDef::decode_bin(&entry.payload)?;
                    eval_lsm.put_trigger(&t)?;
                }
                WalRecordType::TriggerDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        let name = std::str::from_utf8(&entry.payload[8..])
                            .map_err(|e| DbError::Corruption(e.to_string()))?;
                        eval_lsm.delete_trigger(name, ver)?;
                    }
                }
                WalRecordType::VoiceSession => {
                    let vs = VoiceSession::decode_bin(&entry.payload)?;
                    eval_lsm.put_voice_session(&vs)?;
                }
                WalRecordType::VoiceTurn => {
                    let vt = VoiceTurn::decode_bin(&entry.payload)?;
                    eval_lsm.put_voice_turn(&vt)?;
                }
                WalRecordType::MediaTrack => {
                    let mt = MediaTrack::decode_bin(&entry.payload)?;
                    eval_lsm.put_media_track(&mt)?;
                }
                WalRecordType::MediaChunk => {
                    if let Some((tid, chunk)) = decode_media_chunk_wal(&entry.payload) {
                        eval_lsm.put_media_chunk(&tid, &chunk)?;
                    }
                }
                WalRecordType::FlushMarker => {}
            }
        }
        // Drop any winning tombstone rows from replayed memtable and preserve their LWW watermark.
        let mut lww_tombstones: HashMap<SpanLwwKey, u64> = HashMap::new();
        span_memtable.retain(|sp| {
            if span_is_deleted(sp) {
                if !sp.span_id.is_zero() {
                    let ver = span_lww_version(sp);
                    lww_tombstones
                        .entry(sp.lww_key())
                        .and_modify(|cur| *cur = (*cur).max(ver))
                        .or_insert(ver);
                }
                false
            } else {
                true
            }
        });

        if has_mvs_at_open {
            if !mv_replay_spans.is_empty() {
                mv_catalog.on_spans_ingested(&mv_replay_spans)?;
            }
            if !mv_replay_scores.is_empty() {
                mv_catalog.on_scores_ingested(&mv_replay_scores)?;
            }
            if mv_replay_invalidated_spans {
                mv_catalog.invalidate_span_coverage();
            }
            if !mv_replay_spans.is_empty()
                || !mv_replay_scores.is_empty()
                || mv_replay_invalidated_spans
            {
                let _ = fs::write(&mv_watermark_path, wal.last_lsn().to_string());
            }
        }

        let cached_triggers = eval_lsm.all_triggers().unwrap_or_default();
        let tivf_path = idx_dir.join("vectors.tivf");
        let ivf_vector = if tivf_path.exists() {
            let active_kr = key_ring.as_ref().filter(|kr| kr.has_master_key());
            match IvfVectorIndex::open_with_keyring(&tivf_path, active_kr.cloned()) {
                Ok(idx) => Some(Arc::new(idx)),
                Err(err) => {
                    let file_encrypted = fs::read(&tivf_path)
                        .ok()
                        .is_some_and(|b| b.len() >= 14 && (b[13] & (1 << 1)) != 0);
                    if active_kr.is_some() || file_encrypted {
                        return Err(err);
                    }
                    None
                }
            }
        } else {
            None
        };
        let indexes = Arc::new(RwLock::new(SecondaryIndexes {
            fulltext,
            vector,
            ivf_vector,
            dirty: indexes_dirty,
        }));
        let indexer = Arc::new(AsyncIndexer::spawn(
            indexes.clone(),
            config.disable_inmem_secondary_indexes,
        ));

        let ingest_flags = IngestPrepFlags {
            enable_pii_redaction: config.enable_pii_redaction,
            auto_cost_estimation: config.auto_cost_estimation,
            auto_sketch_embeddings: config.auto_sketch_embeddings,
            async_secondary_indexing: config.async_secondary_indexing,
        };
        let initial_auth_cache = match (eval_lsm.all_roles(), eval_lsm.all_policies()) {
            (Ok(roles), Ok(policies)) => AuthLookupCache::build(
                &config.api_keys,
                &roles,
                &policies,
                oidc.is_configured(),
                config.auth_required,
            ),
            _ => AuthLookupCache::invalidated(),
        };
        let striped_memtable = StripedSpanMemTable::new();
        striped_memtable.insert_arcs(
            span_memtable,
            memtable_min_lsn,
            memtable_max_lsn,
            memtable_approx_bytes,
        );
        let flushing_span_memtable = striped_memtable.flushing_view();
        let has_span_triggers = Arc::new(AtomicBool::new(
            cached_triggers.iter().any(|t| t.table_name == "spans"),
        ));
        let data_generation = Arc::new(AtomicU64::new(1));
        let flush_rows_threshold = config.span_memtable_flush_rows;
        let flush_bytes_threshold = config.span_memtable_flush_bytes;
        let bg_flush_state = Arc::new((
            Mutex::new(BgFlushState {
                in_flight: false,
                last_error: None,
            }),
            std::sync::Condvar::new(),
        ));
        let bg_flush_drain = Arc::new(BgFlushDrainGuard(bg_flush_state.clone()));
        let auto_comp_cfg = config.auto_tenant_compaction.clone();
        let inner_arc = Arc::new(RwLock::new(DbInner {
            cold_store: effective_cold_store,
            block_cache,
            nvme_cache,
            config,
                wal,
                merkle,
                columnar,
                eval_lsm,
                tier_manager,
                indexes,
                indexer: indexer.clone(),
                cached_triggers,
                span_memtable: striped_memtable.clone(),
                flushing_span_memtable,
                lww_tombstones,
                lww_read_dedup_needed: AtomicBool::new(lww_read_dedup_init),
                lww_unreconciled_path,
                pii_redactions_total: 0,
                recovery_report,
                data_generation: data_generation.clone(),
                queries_total: AtomicU64::new(0),
                query_cache_hits: AtomicU64::new(0),
                ingests_total: AtomicU64::new(0),
                wal_errors_total: AtomicU64::new(0),
                flush_errors_total: AtomicU64::new(0),
                s3_errors_total: AtomicU64::new(0),
                scrub_corrupted_objects: AtomicU64::new(0),
                query_cache: Mutex::new(HashMap::new()),
                query_log: Mutex::new(VecDeque::with_capacity(256)),
                active_txs: HashMap::new(),
                next_tx_id: 1,
                prepared_stmts: HashMap::new(),
                table_stats: HashMap::new(),
            event_bus: EventBus::new(2048),
            last_replicated_lsn,
        }));
        let auto_tenant_compactor = if auto_comp_cfg.enabled && !is_stateless {
            let weak_inner = Arc::downgrade(&inner_arc);
            let weak_paused = Arc::downgrade(&merges_paused);
            let weak_branches = Arc::downgrade(&branches);
            let pass_cfg = auto_comp_cfg.clone();
            let handle = AutoTenantCompactorHandle::spawn_with_callback(auto_comp_cfg, move || {
                let t0 = Instant::now();
                let (Some(inner_strong), Some(paused_strong), Some(branches_strong)) = (
                    weak_inner.upgrade(),
                    weak_paused.upgrade(),
                    weak_branches.upgrade(),
                ) else {
                    return Ok(AutoCompactionPassResult::default());
                };
                if paused_strong.load(Ordering::Acquire) {
                    return Ok(AutoCompactionPassResult::default());
                }
                let (snapshot, seg_dir, kr, merkle_handle) = {
                    let guard = inner_strong
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    (
                        guard.columnar.snapshot_segments(),
                        guard.columnar.dir().to_path_buf(),
                        guard.columnar.key_ring_clone(),
                        guard.merkle.read_handle(),
                    )
                };
                let total_segs = snapshot.len();
                let selected = select_mixed_segments_for_cycle_with_pin_check(
                    &snapshot,
                    &pass_cfg,
                    |sid| branches_strong.is_segment_pinned(sid),
                );
                let mixed_detected = selected.len();
                let mut segments_repacked = 0usize;
                let mut output_segments_created = 0usize;
                let mut tenant_pure_segments_created = 0usize;
                let mut rows_repacked = 0usize;

                if !selected.is_empty()
                    && let Some(plan) = build_tenant_repack_offlock(
                        &selected,
                        total_segs,
                        &seg_dir,
                        &pass_cfg,
                        kr,
                        Some(&merkle_handle),
                        || {
                            let mut guard = inner_strong
                                .write()
                                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                            Ok(guard.columnar.reserve_offlock_flush_slot())
                        },
                    )?
                {
                    let in_cnt = plan.replaced_segments.len();
                    let out_cnt = plan.new_segments.len();
                    let pure_cnt = plan.tenant_pure_segments_created;
                    let repacked = plan.rows_repacked;
                    let replaced_ids: Vec<u64> =
                        plan.replaced_segments.iter().map(|(id, _)| *id).collect();
                    let new_tier_metas: Vec<(u64, String, u64, u64, u64, u32)> = plan
                        .new_segments
                        .iter()
                        .map(|seg| {
                            let fname = seg
                                .path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("segment.tseg")
                                .to_string();
                            (
                                seg.zonemap.segment_id,
                                fname,
                                seg.zonemap.min_start_ns,
                                seg.zonemap.max_start_ns,
                                seg.file_size_bytes,
                                seg.zonemap.row_count,
                            )
                        })
                        .collect();
                    let mut guard = inner_strong
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    if paused_strong.load(Ordering::Acquire) {
                        plan.cleanup_files();
                    } else if plan.commit_to_columnar_store_with_pin_check(
                        &mut guard.columnar,
                        |sid| branches_strong.is_segment_pinned(sid),
                    )? {
                        for old_id in replaced_ids {
                            guard.tier_manager.records.remove(&old_id);
                        }
                        for (sid, fname, min_ns, max_ns, size_bytes, row_count) in new_tier_metas {
                            guard.tier_manager.register_hot_segment(
                                sid, fname, min_ns, max_ns, size_bytes, row_count,
                            );
                        }
                        let _ = guard.tier_manager.save();
                        segments_repacked = in_cnt;
                        output_segments_created = out_cnt;
                        tenant_pure_segments_created = pure_cnt;
                        rows_repacked = repacked;
                        guard.data_generation.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let mut score_ssts_upgraded = 0usize;
                if pass_cfg.auto_upgrade_scores_scol && !paused_strong.load(Ordering::Acquire) {
                    let mut guard = inner_strong
                        .write()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    if !paused_strong.load(Ordering::Acquire) {
                        score_ssts_upgraded = guard.eval_lsm.compact_all()?;
                        if score_ssts_upgraded > 0 {
                            guard.data_generation.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }

                Ok(AutoCompactionPassResult {
                    mixed_segments_detected: mixed_detected,
                    segments_repacked,
                    output_segments_created,
                    tenant_pure_segments_created,
                    rows_repacked,
                    score_ssts_upgraded,
                    did_work: segments_repacked > 0 || score_ssts_upgraded > 0,
                    duration_ms: t0.elapsed().as_millis() as u64,
                })
            })?;
            Some(Arc::new(handle))
        } else {
            None
        };
        Ok(Self {
            instance_id,
            inner: inner_arc,
            span_memtable: striped_memtable,
            memtable_flush_gate: Arc::new(RwLock::new(())),
            auto_flush_in_progress: Arc::new(AtomicBool::new(false)),
            active_ingest_writers: Arc::new(AtomicUsize::new(0)),
            has_span_triggers,
            data_generation,
            flush_rows_threshold,
            flush_bytes_threshold,
            auth_cache: Arc::new(RwLock::new(initial_auth_cache)),
            s3_publish_lock: Arc::new(Mutex::new(())),
            indexer,
            idempotency: Arc::new(Mutex::new(IdempotencyStore::new())),
            group_commit: Arc::new(GroupCommitQueue::new()),
            dedup_import_lock: Arc::new(Mutex::new(())),
            rebalance_export_snaps: Arc::new(Mutex::new(ExportSnapshotMap::new())),
            ingest_flags,
            oidc,
            audit_logger,
            media_acl,
            kms_manager,
            kms_vault_lock: Arc::new(Mutex::new(())),
            mv_catalog,
            dictionaries,
            custom_tables,
            branches,
            streaming_alerts,
            flight_policies,
            shredded_keys,
            proof_attestation_key,
            dag_node_owners: Arc::new(RwLock::new(HashMap::new())),
            dag_node_owners_hydrated: Arc::new(AtomicBool::new(false)),
            iceberg_catalog,
            external_tables,
            migrations,
            migration_exec_lock: Arc::new(Mutex::new(())),
            builtin_extensions,
            databases,
            merges_paused,
            active_queries,
            started_at,
            stateless_s3,
            storage_root,
            mv_watermark_path,
            bg_flush_state,
            auto_tenant_compactor,
            _bg_flush_drain: bg_flush_drain,
            _data_dir_lock: data_dir_lock,
        })
    }

    /// Open TrajectDB in true zero-local-WAL / zero-local-`.tseg` Stateless S3 Server Mode.
    pub fn open_stateless_s3(
        store: Arc<dyn ObjectStore>,
        cfg: StatelessS3Config,
        key_ring: Option<Arc<KeyRing>>,
    ) -> Result<Self> {
        let mut db_cfg = DbConfig::new(cfg.local_cache_dir.clone());
        if let Some(kr) = key_ring {
            db_cfg.key_ring = Some((*kr).clone());
        }
        db_cfg.stateless_s3 = Some((store, cfg));
        Self::open(db_cfg)
    }

    /// Access the incremental `AggregatingMergeTree` Materialized View catalog.
    pub fn mv_catalog(&self) -> &Arc<crate::storage::materialized_views::MaterializedViewCatalog> {
        &self.mv_catalog
    }

    /// Access the ClickHouse-compatible In-Memory Dictionary catalog (`dictGet`/`dictHas`).
    pub fn dictionaries(&self) -> &Arc<crate::storage::dictionaries::DictionaryStore> {
        &self.dictionaries
    }

    /// Access the durable ClickHouse custom user-defined table store (`ReplacingMergeTree`, `MergeTree`).
    pub fn custom_tables(&self) -> &Arc<crate::storage::custom_tables::CustomTableStore> {
        &self.custom_tables
    }

    /// Access the built-in SQL schema migration store (`schema_migrations.json`).
    pub fn migrations(&self) -> &Arc<MigrationStore> {
        &self.migrations
    }

    /// Mutex serializing schema migration execution & recording across HTTP and embedded callers.
    pub fn migration_exec_lock(&self) -> &Arc<Mutex<()>> {
        &self.migration_exec_lock
    }

    /// Discover `.sql` migrations in `dir`, reject any checksum drift on already-applied files,
    /// execute every pending migration's statements via `query_as_role`, record each applied
    /// migration in `self.migrations()`, and sync state to Stateless S3 when enabled.
    pub fn apply_migrations_dir(
        &self,
        dir: &Path,
        role: Option<&str>,
    ) -> Result<Vec<MigrationRecord>> {
        self.check_database_ddl_rbac(role)?;
        let _mig_lock = self
            .migration_exec_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let plan = self.migrations.plan(dir)?;
        if !plan.drifted.is_empty() {
            let summary: Vec<String> = plan
                .drifted
                .iter()
                .map(|d| {
                    let exp_short: String = d.expected_checksum.chars().take(12).collect();
                    let act_short: String = d.actual_checksum.chars().take(12).collect();
                    format!("{} (expected {exp_short}, actual {act_short})", d.version)
                })
                .collect();
            return Err(DbError::InvalidArgument(format!(
                "migration checksum drift detected for {} applied file(s): {}",
                plan.drifted.len(),
                summary.join(", ")
            )));
        }
        let mut applied_now = Vec::new();
        for mig in plan.pending {
            if self.migrations.is_applied(&mig.version)? {
                continue;
            }
            let t0 = Instant::now();
            let stmts = split_sql_statements(&mig.sql);
            for (idx, stmt) in stmts.iter().enumerate() {
                if let Err(e) = self.query_as_role(stmt, role) {
                    let msg = format!(
                        "migration '{}' statement {}/{} failed: {e}",
                        mig.version,
                        idx + 1,
                        stmts.len()
                    );
                    let _ = self.audit_logger.log_event(
                        role.unwrap_or("admin"),
                        role.unwrap_or("admin"),
                        "*",
                        "migration.failed",
                        msg.clone(),
                        "error",
                    );
                    return Err(DbError::QueryExec(msg));
                }
            }
            let rec = MigrationRecord {
                version: mig.version,
                name: mig.name,
                checksum: mig.checksum,
                applied_at_ns: now_unix_nanos(),
                execution_ms: t0.elapsed().as_millis() as u64,
                statements_count: stmts.len(),
                status: "applied".to_string(),
            };
            self.migrations.record_applied(rec.clone())?;
            if let Some(ref s3_eng) = self.stateless_s3 {
                let mig_bytes = self.migrations.export_state_bytes()?;
                s3_eng.put_state_object("schema_migrations.json", &mig_bytes)?;
                self.sync_stateless_catalog_state()?;
            }
            applied_now.push(rec);
        }
        Ok(applied_now)
    }

    /// Return all persisted database names (always includes `"default"` and `"system"`).
    pub fn list_databases(&self) -> Vec<String> {
        self.databases
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_else(|_| vec!["default".to_string(), "system".to_string()])
    }

    fn check_database_ddl_rbac(&self, role: Option<&str>) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!("permission denied: unknown role '{role_name}'"))
        })?;
        if !(role_info.is_superuser || role_info.can_admin || role_info.can_write) {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' lacks write/admin privilege for database DDL",
                role_info.role_name
            )));
        }
        Ok(())
    }

    /// Create a named logical database (`CREATE DATABASE [IF NOT EXISTS] <name>`).
    pub fn create_database(
        &self,
        name: &str,
        if_not_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        self.check_database_ddl_rbac(role)?;
        let clean = validate_database_name(name)?;
        let persisted_bytes = {
            let mut guard = self
                .databases
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if guard.iter().any(|d| d.eq_ignore_ascii_case(&clean)) {
                if if_not_exists {
                    return Ok(());
                }
                return Err(DbError::InvalidArgument(format!(
                    "database '{clean}' already exists"
                )));
            }
            guard.insert(clean);
            persist_databases_file(&self.storage_root, &guard)?
        };
        if let Some(ref s3_eng) = self.stateless_s3 {
            s3_eng.put_state_object(DATABASES_FILE, &persisted_bytes)?;
            self.sync_stateless_catalog_state()?;
        }
        Ok(())
    }

    fn check_database_admin_rbac(&self, role: Option<&str>) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!("permission denied: unknown role '{role_name}'"))
        })?;
        if !(role_info.is_superuser || role_info.can_admin) {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' requires admin/superuser privilege for DROP DATABASE",
                role_info.role_name
            )));
        }
        Ok(())
    }

    /// Drop a named logical database (`DROP DATABASE [IF EXISTS] <name>`).
    /// Requires admin privilege when RBAC is active, rejects dropping built-in `"default"` /
    /// `"system"`, and drops any custom tables registered under that database.
    pub fn drop_database(&self, name: &str, if_exists: bool, role: Option<&str>) -> Result<()> {
        self.check_database_admin_rbac(role)?;
        let clean = validate_database_name(name)?;
        if clean.eq_ignore_ascii_case("default") || clean.eq_ignore_ascii_case("system") {
            return Err(DbError::InvalidArgument(format!(
                "cannot drop built-in database '{clean}'"
            )));
        }
        let persisted_bytes = {
            let mut guard = self
                .databases
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let existing = guard
                .iter()
                .find(|d| d.eq_ignore_ascii_case(&clean))
                .cloned();
            let Some(key) = existing else {
                if if_exists {
                    return Ok(());
                }
                return Err(DbError::NotFound(format!("database '{clean}' not found")));
            };
            guard.remove(&key);
            persist_databases_file(&self.storage_root, &guard)?
        };
        // Clean up any custom tables scoped to the dropped database so orphans never linger.
        if let Ok(tables) = self.custom_tables.list_tables() {
            for schema in tables {
                if schema.database.eq_ignore_ascii_case(&clean) {
                    let _ = self.custom_tables.drop_table(&schema.name);
                }
            }
        }
        if let Some(ref s3_eng) = self.stateless_s3 {
            s3_eng.put_state_object(DATABASES_FILE, &persisted_bytes)?;
            self.sync_stateless_catalog_state()?;
        }
        Ok(())
    }

    /// Pause or resume background merges (`SYSTEM STOP MERGES` / `SYSTEM START MERGES`).
    pub fn set_merges_paused(&self, paused: bool) {
        self.merges_paused.store(paused, Ordering::SeqCst);
    }

    /// Return `true` when background merges are currently paused.
    pub fn merges_paused(&self) -> bool {
        self.merges_paused.load(Ordering::SeqCst)
    }

    /// List all currently executing SQL/ATQL queries (`SHOW PROCESSES` / `system.processes`).
    pub fn list_active_queries(&self) -> Vec<ActiveQueryInfo> {
        let Ok(guard) = self.active_queries.lock() else {
            return Vec::new();
        };
        guard
            .values()
            .map(|e| ActiveQueryInfo {
                query_id: e.query_id.clone(),
                user: e.user.clone(),
                role: e.role.clone(),
                query: e.query.clone(),
                started_ns: e.started_ns,
                elapsed_ms: e.started_at.elapsed().as_secs_f64() * 1000.0,
                is_cancelled: e.cancel.load(Ordering::SeqCst),
            })
            .collect()
    }

    /// Signal cooperative cancellation for an in-flight query by `query_id`
    /// (`KILL QUERY WHERE query_id = '...'`). Returns `true` if a matching active query was found.
    pub fn cancel_query(&self, query_id: &str) -> bool {
        let Ok(guard) = self.active_queries.lock() else {
            return false;
        };
        if let Some(entry) = guard.get(query_id.trim()) {
            entry.cancel.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }

    /// Seconds elapsed since this `TrajectDb` instance was opened.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// List all physical segments and active memtable parts for the built-in `spans` table
    /// (powers `system.parts`).
    pub fn list_span_parts(&self) -> Vec<CustomPartInfo> {
        let Ok(db) = self.inner.read() else {
            return Vec::new();
        };
        let codec = DbConfig::compression_profile_name(db.config.compression_profile).to_string();
        let mut out = Vec::with_capacity(db.columnar.segments.len() + 1);
        for seg in &db.columnar.segments {
            let name = seg
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .map(String::from)
                .unwrap_or_else(|| format!("seg_{:08}.tseg", seg.zonemap.segment_id));
            let live_rows = (seg.zonemap.row_count as u64)
                .saturating_sub(seg.deleted_row_count());
            out.push(CustomPartInfo {
                database: "default".to_string(),
                table: "spans".to_string(),
                name,
                active: true,
                rows: live_rows,
                bytes_on_disk: seg.file_size_bytes,
                compression_codec: codec.clone(),
                schema_version: 1,
            });
        }
        if db.total_memtable_len() > 0 {
            out.push(CustomPartInfo {
                database: "default".to_string(),
                table: "spans".to_string(),
                name: "memtable".to_string(),
                active: true,
                rows: db.total_memtable_len() as u64,
                bytes_on_disk: 0,
                compression_codec: "uncompressed".to_string(),
                schema_version: 1,
            });
        }
        out
    }

    /// Deep on-disk integrity check for the built-in `spans` table (`CHECK TABLE spans`):
    /// verifies CRC32C/AEAD integrity of every `.tseg` segment, `.tidx` FST index,
    /// `.tdv` Roaring deletion vector, `indexes/fulltext.tidx`, and `wal/wal_*.log` / `*.wal` file.
    ///
    /// Lock order: acquires ONLY a shared read lock on `self.inner` (strict leaf lock — never
    /// acquires `custom_tables`, `mv_catalog`, or `dictionaries`, so ABBA deadlocks are impossible)
    /// while preventing concurrent `compact()` / `vacuum()` / `flush()` from unlinking active files
    /// mid-verification.
    pub fn check_spans_integrity(&self) -> Result<Vec<TableCheckPartReport>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let storage_root = self.storage_root.clone();
        let keyring = db.config.resolved_key_ring();
        let memtable_rows = db.total_memtable_len() as u64;

        let mut reports = Vec::new();

        // 1. Check .tseg, .tidx, .tdv files in <storage_root>/segments/
        let segs_dir = storage_root.join("segments");
        if segs_dir.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&segs_dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            entries.sort();
            for p in entries {
                let fname = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                let bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                match p.extension().and_then(|e| e.to_str()) {
                    Some("tseg") => match ColumnarSegment::open_with_keyring(&p, keyring.clone()) {
                        Ok(seg) => reports.push(TableCheckPartReport {
                            part_name: fname,
                            passed: true,
                            rows: seg.zonemap.row_count as u64,
                            bytes,
                            message: "OK (.tseg CRC32C verified)".to_string(),
                        }),
                        Err(e) => reports.push(TableCheckPartReport {
                            part_name: fname,
                            passed: false,
                            rows: 0,
                            bytes,
                            message: format!("CORRUPT .tseg: {e}"),
                        }),
                    },
                    Some("tidx") => {
                        match crate::storage::fst_index::SegmentFstIndex::open_verified_with_keyring(
                            &p,
                            keyring.as_ref(),
                        ) {
                            Ok(_) => reports.push(TableCheckPartReport {
                                part_name: fname,
                                passed: true,
                                rows: 0,
                                bytes,
                                message: "OK (.tidx FST CRC32C verified)".to_string(),
                            }),
                            Err(e) => reports.push(TableCheckPartReport {
                                part_name: fname,
                                passed: false,
                                rows: 0,
                                bytes,
                                message: format!("CORRUPT .tidx: {e}"),
                            }),
                        }
                    }
                    Some("tdv") => match crate::storage::deletion_vec::DeletionVector::load(&p) {
                        Ok(dv) => reports.push(TableCheckPartReport {
                            part_name: fname,
                            passed: true,
                            rows: dv.cardinality(),
                            bytes,
                            message: "OK (.tdv Roaring CRC32C verified)".to_string(),
                        }),
                        Err(e) => reports.push(TableCheckPartReport {
                            part_name: fname,
                            passed: false,
                            rows: 0,
                            bytes,
                            message: format!("CORRUPT .tdv: {e}"),
                        }),
                    },
                    _ => {}
                }
            }
        }

        // 2. Check secondary fulltext index (indexes/fulltext.tidx) if present
        let ft_path = storage_root.join("indexes").join("fulltext.tidx");
        if ft_path.is_file() {
            let bytes = fs::metadata(&ft_path).map(|m| m.len()).unwrap_or(0);
            match load_secondary_fulltext_index(&ft_path, keyring.as_ref()) {
                Ok(ft) => reports.push(TableCheckPartReport {
                    part_name: "indexes/fulltext.tidx".to_string(),
                    passed: true,
                    rows: ft.doc_count() as u64,
                    bytes,
                    message: "OK (fulltext .tidx verified)".to_string(),
                }),
                Err(e) => reports.push(TableCheckPartReport {
                    part_name: "indexes/fulltext.tidx".to_string(),
                    passed: false,
                    rows: 0,
                    bytes,
                    message: format!("CORRUPT fulltext.tidx: {e}"),
                }),
            }
        }

        // 3. Check WAL segments (wal/wal_*.log and wal/*.wal)
        let wal_dir = storage_root.join("wal");
        if wal_dir.is_dir() {
            let mut wal_paths: Vec<PathBuf> = fs::read_dir(&wal_dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                            (n.starts_with("wal_") && n.ends_with(".log")) || n.ends_with(".wal")
                        })
                })
                .collect();
            wal_paths.sort();
            for wp in wal_paths {
                let fname = wp
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("wal.log");
                let bytes = fs::metadata(&wp).map(|m| m.len()).unwrap_or(0);
                match verify_wal_segment_file(&wp, keyring.as_ref()) {
                    Ok(frames) => reports.push(TableCheckPartReport {
                        part_name: format!("wal/{fname}"),
                        passed: true,
                        rows: frames,
                        bytes,
                        message: format!("OK ({frames} WAL frame(s) CRC32C verified)"),
                    }),
                    Err(e) => reports.push(TableCheckPartReport {
                        part_name: format!("wal/{fname}"),
                        passed: false,
                        rows: 0,
                        bytes,
                        message: format!("CORRUPT WAL: {e}"),
                    }),
                }
            }
        }

        if reports.is_empty() {
            reports.push(TableCheckPartReport {
                part_name: "memtable".to_string(),
                passed: true,
                rows: memtable_rows,
                bytes: 0,
                message: "OK (no on-disk span parts yet)".to_string(),
            });
        }
        Ok(reports)
    }

    /// Generate a comprehensive diagnostic health & maintenance report (powers `trajectdb doctor`
    /// and `GET /api/v1/admin/doctor`).
    pub fn doctor_report(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "version".into(),
            JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
        );
        root.insert("uptime_secs".into(), JsonValue::Int(self.uptime_secs() as i64));
        root.insert(
            "data_dir".into(),
            JsonValue::String(self.storage_root.display().to_string()),
        );
        root.insert("stateless_s3".into(), JsonValue::Bool(self.is_stateless_s3()));
        root.insert("merges_paused".into(), JsonValue::Bool(self.merges_paused()));
        root.insert(
            "databases".into(),
            JsonValue::Array(
                self.list_databases()
                    .into_iter()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );

        let stats_json = match self.stats() {
            Ok(s) => s.to_json(),
            Err(e) => {
                let mut em = BTreeMap::new();
                em.insert("error".into(), JsonValue::String(e.to_string()));
                JsonValue::Object(em)
            }
        };
        root.insert("stats".into(), stats_json);

        // Tables & Parts summary
        let custom_schemas = self.custom_tables.list_tables().unwrap_or_default();
        let custom_table_names: Vec<String> =
            custom_schemas.iter().map(|s| s.name.clone()).collect();
        let mv_count = self.mv_catalog.list_mvs().map(|v| v.len()).unwrap_or(0);
        let dict_count = self
            .dictionaries
            .list_dictionaries()
            .map(|v| v.len())
            .unwrap_or(0);

        let mut tables_obj = BTreeMap::new();
        tables_obj.insert(
            "builtin_tables".into(),
            JsonValue::Array(vec![
                JsonValue::String("spans".into()),
                JsonValue::String("traces".into()),
                JsonValue::String("scores".into()),
                JsonValue::String("annotations".into()),
            ]),
        );
        tables_obj.insert(
            "custom_tables_count".into(),
            JsonValue::Int(custom_table_names.len() as i64),
        );
        tables_obj.insert(
            "custom_tables".into(),
            JsonValue::Array(
                custom_table_names
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        tables_obj.insert(
            "materialized_views_count".into(),
            JsonValue::Int(mv_count as i64),
        );
        tables_obj.insert("dictionaries_count".into(), JsonValue::Int(dict_count as i64));
        root.insert("tables".into(), JsonValue::Object(tables_obj));

        let span_parts = self.list_span_parts();
        let custom_parts = self.custom_tables.list_parts(None);
        let mut parts_obj = BTreeMap::new();
        parts_obj.insert(
            "spans_parts_count".into(),
            JsonValue::Int(span_parts.len() as i64),
        );
        parts_obj.insert(
            "custom_parts_count".into(),
            JsonValue::Int(custom_parts.len() as i64),
        );
        parts_obj.insert(
            "total_parts_count".into(),
            JsonValue::Int((span_parts.len() + custom_parts.len()) as i64),
        );
        root.insert("parts".into(), JsonValue::Object(parts_obj));

        // CHECK TABLE across spans + all custom tables
        let mut all_passed = true;
        let spans_check_json = match self.check_spans_integrity() {
            Ok(parts) => {
                let mut arr = Vec::with_capacity(parts.len());
                for p in parts {
                    if !p.passed {
                        all_passed = false;
                    }
                    arr.push(check_part_report_to_json(&p));
                }
                JsonValue::Array(arr)
            }
            Err(e) => {
                all_passed = false;
                let mut em = BTreeMap::new();
                em.insert("passed".into(), JsonValue::Bool(false));
                em.insert("message".into(), JsonValue::String(e.to_string()));
                JsonValue::Array(vec![JsonValue::Object(em)])
            }
        };

        let mut custom_checks_obj = BTreeMap::new();
        for tbl in &custom_table_names {
            match self.custom_tables.check_table(tbl) {
                Ok(parts) => {
                    let mut arr = Vec::with_capacity(parts.len());
                    for p in parts {
                        if !p.passed {
                            all_passed = false;
                        }
                        arr.push(check_part_report_to_json(&p));
                    }
                    custom_checks_obj.insert(tbl.clone(), JsonValue::Array(arr));
                }
                Err(e) => {
                    all_passed = false;
                    let mut em = BTreeMap::new();
                    em.insert("passed".into(), JsonValue::Bool(false));
                    em.insert("message".into(), JsonValue::String(e.to_string()));
                    custom_checks_obj.insert(tbl.clone(), JsonValue::Array(vec![JsonValue::Object(em)]));
                }
            }
        }
        let mut checks_obj = BTreeMap::new();
        checks_obj.insert("all_passed".into(), JsonValue::Bool(all_passed));
        checks_obj.insert("spans".into(), spans_check_json);
        checks_obj.insert(
            "custom_tables".into(),
            JsonValue::Object(custom_checks_obj),
        );
        root.insert("checks".into(), JsonValue::Object(checks_obj));

        // Applied migrations summary
        let applied_migs = self.migrations.list_applied().unwrap_or_default();
        let mut migs_obj = BTreeMap::new();
        migs_obj.insert(
            "applied_count".into(),
            JsonValue::Int(applied_migs.len() as i64),
        );
        migs_obj.insert(
            "latest_version".into(),
            applied_migs
                .last()
                .map(|m| JsonValue::String(m.version.clone()))
                .unwrap_or(JsonValue::Null),
        );
        root.insert("migrations".into(), JsonValue::Object(migs_obj));

        // Security / Auth / KMS status
        let (auth_required, api_keys_configured, oidc_enabled, encryption_at_rest) = self
            .inner
            .read()
            .map(|db| {
                (
                    db.config.auth_required,
                    db.config.api_keys.len(),
                    db.config.oidc_config.is_some(),
                    db.config.resolved_key_ring().is_some(),
                )
            })
            .unwrap_or((false, 0, false, false));
        let kms_enabled = self
            .kms_manager
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);
        let mut sec_obj = BTreeMap::new();
        sec_obj.insert("auth_required".into(), JsonValue::Bool(auth_required));
        sec_obj.insert(
            "api_keys_configured".into(),
            JsonValue::Int(api_keys_configured as i64),
        );
        sec_obj.insert("oidc_enabled".into(), JsonValue::Bool(oidc_enabled));
        sec_obj.insert("kms_enabled".into(), JsonValue::Bool(kms_enabled));
        sec_obj.insert(
            "encryption_at_rest".into(),
            JsonValue::Bool(encryption_at_rest),
        );
        root.insert("security".into(), JsonValue::Object(sec_obj));

        root.insert(
            "disk_usage_bytes".into(),
            JsonValue::Int(dir_disk_usage_bytes(&self.storage_root) as i64),
        );
        root.insert(
            "active_queries_count".into(),
            JsonValue::Int(self.list_active_queries().len() as i64),
        );
        root.insert("healthy".into(), JsonValue::Bool(all_passed));
        root.insert(
            "status".into(),
            JsonValue::String(if all_passed { "ok" } else { "degraded" }.to_string()),
        );

        JsonValue::Object(root)
    }

    /// Return all registered typed extension columns for a built-in table
    /// (`"spans"`, `"scores"`, or `"annotations"`).
    pub fn builtin_table_extensions(&self, table: &str) -> Vec<BuiltinColumnExtension> {
        let Some(canonical) = normalize_builtin_ext_table(table) else {
            return Vec::new();
        };
        self.builtin_extensions
            .read()
            .ok()
            .and_then(|g| g.get(canonical).cloned())
            .unwrap_or_default()
    }

    fn check_builtin_schema_write_rbac(&self, table: &str, role: Option<&str>) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!("permission denied: unknown role '{role_name}'"))
        })?;
        if !(role_info.is_superuser || role_info.can_admin || role_info.can_write) {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' lacks write/admin privilege for ALTER TABLE '{}'",
                role_info.role_name, table
            )));
        }
        if !role_info.is_superuser
            && !role_info.can_admin
            && !role_info.allowed_tables.is_empty()
            && !role_info.allowed_tables.contains("*")
            && !role_info.allowed_tables.contains(table)
            && !role_info.allowed_tables.contains(&table.to_ascii_lowercase())
        {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' is not granted access to table '{}'",
                role_info.role_name, table
            )));
        }
        Ok(())
    }

    fn sync_stateless_builtin_extensions_bytes(&self, bytes: &[u8]) -> Result<()> {
        if let Some(ref s3_eng) = self.stateless_s3 {
            s3_eng.put_state_object(BUILTIN_SCHEMA_EXTENSIONS_FILE, bytes)?;
        }
        Ok(())
    }

    /// Register a new typed extension column on a built-in table (`spans`, `scores`, or `annotations`).
    pub fn alter_builtin_add_column(
        &self,
        table: &str,
        mut col: BuiltinColumnExtension,
        if_not_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        let canonical = normalize_builtin_ext_table(table).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "built-in schema extensions only support 'spans', 'scores', or 'annotations' (got '{table}')"
            ))
        })?;
        self.check_builtin_schema_write_rbac(canonical, role)?;
        col.name = col.name.trim().to_string();
        if col.name.is_empty() {
            return Err(DbError::InvalidArgument(
                "extension column name cannot be empty".into(),
            ));
        }
        if is_core_builtin_column(canonical, &col.name) {
            if if_not_exists {
                return Ok(());
            }
            return Err(DbError::InvalidArgument(format!(
                "column '{}' collides with core built-in column on table '{}'",
                col.name, canonical
            )));
        }
        if col.attr_key.trim().is_empty() {
            col.attr_key = col.name.clone();
        } else {
            col.attr_key = col.attr_key.trim().to_string();
        }
        if matches!(col.col_type, CustomColType::Nullable(_)) {
            col.nullable = true;
        }
        let persisted_bytes = {
            let mut guard = self
                .builtin_extensions
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cols = guard.entry(canonical.to_string()).or_default();
            if cols
                .iter()
                .any(|existing| existing.name.eq_ignore_ascii_case(&col.name))
            {
                if if_not_exists {
                    return Ok(());
                }
                return Err(DbError::InvalidArgument(format!(
                    "extension column '{}' already exists on table '{}'",
                    col.name, canonical
                )));
            }
            // Prevent attr_key aliasing after `RENAME COLUMN foo TO bar` + `ADD COLUMN foo`:
            // if another active extension already owns `col.attr_key`, allocate a unique backing key!
            if cols
                .iter()
                .any(|existing| existing.attr_key.eq_ignore_ascii_case(&col.attr_key))
            {
                let base = col.attr_key.clone();
                let mut suffix = 2u64;
                loop {
                    let candidate = format!("{base}_v{suffix}");
                    if !cols
                        .iter()
                        .any(|existing| existing.attr_key.eq_ignore_ascii_case(&candidate))
                    {
                        col.attr_key = candidate;
                        break;
                    }
                    suffix += 1;
                }
            }
            cols.push(col);
            persist_builtin_schema_extensions(&self.storage_root, &guard)?
        };
        self.sync_stateless_builtin_extensions_bytes(&persisted_bytes)?;
        self.sync_stateless_catalog_state()?;
        Ok(())
    }

    /// Drop a typed extension column from a built-in table (`spans`, `scores`, or `annotations`).
    pub fn alter_builtin_drop_column(
        &self,
        table: &str,
        col_name: &str,
        if_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        let canonical = normalize_builtin_ext_table(table).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "built-in schema extensions only support 'spans', 'scores', or 'annotations' (got '{table}')"
            ))
        })?;
        self.check_builtin_schema_write_rbac(canonical, role)?;
        let target = col_name.trim();
        if is_core_builtin_column(canonical, target) {
            return Err(DbError::InvalidArgument(format!(
                "cannot drop core built-in column '{target}' on table '{canonical}'"
            )));
        }
        let persisted_bytes = {
            let mut guard = self
                .builtin_extensions
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cols = guard.entry(canonical.to_string()).or_default();
            let Some(pos) = cols
                .iter()
                .position(|existing| existing.name.eq_ignore_ascii_case(target))
            else {
                if if_exists {
                    return Ok(());
                }
                return Err(DbError::NotFound(format!(
                    "extension column '{target}' not found on table '{canonical}'"
                )));
            };
            cols.remove(pos);
            persist_builtin_schema_extensions(&self.storage_root, &guard)?
        };
        self.sync_stateless_builtin_extensions_bytes(&persisted_bytes)?;
        self.sync_stateless_catalog_state()?;
        Ok(())
    }

    /// Modify the data type and/or default of a registered built-in extension column.
    #[allow(clippy::too_many_arguments)]
    pub fn alter_builtin_modify_column(
        &self,
        table: &str,
        col_name: &str,
        new_type: CustomColType,
        new_default: Option<JsonValue>,
        new_default_expr: Option<String>,
        if_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        let canonical = normalize_builtin_ext_table(table).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "built-in schema extensions only support 'spans', 'scores', or 'annotations' (got '{table}')"
            ))
        })?;
        self.check_builtin_schema_write_rbac(canonical, role)?;
        let target = col_name.trim();
        if is_core_builtin_column(canonical, target) {
            return Err(DbError::InvalidArgument(format!(
                "cannot modify core built-in column '{target}' on table '{canonical}'"
            )));
        }
        let persisted_bytes = {
            let mut guard = self
                .builtin_extensions
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cols = guard.entry(canonical.to_string()).or_default();
            let Some(ext) = cols
                .iter_mut()
                .find(|existing| existing.name.eq_ignore_ascii_case(target))
            else {
                if if_exists {
                    return Ok(());
                }
                return Err(DbError::NotFound(format!(
                    "extension column '{target}' not found on table '{canonical}'"
                )));
            };
            ext.nullable = matches!(new_type, CustomColType::Nullable(_));
            ext.col_type = new_type;
            if new_default.is_some() || new_default_expr.is_some() {
                ext.default_value = new_default;
                ext.default_expr = new_default_expr;
            }
            persist_builtin_schema_extensions(&self.storage_root, &guard)?
        };
        self.sync_stateless_builtin_extensions_bytes(&persisted_bytes)?;
        self.sync_stateless_catalog_state()?;
        Ok(())
    }

    /// Rename a built-in extension column's display `name` while preserving its stable `attr_key`
    /// so all historical spans/scores remain readable without rewriting segments.
    pub fn alter_builtin_rename_column(
        &self,
        table: &str,
        old_name: &str,
        new_name: &str,
        if_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        let canonical = normalize_builtin_ext_table(table).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "built-in schema extensions only support 'spans', 'scores', or 'annotations' (got '{table}')"
            ))
        })?;
        self.check_builtin_schema_write_rbac(canonical, role)?;
        let old_trimmed = old_name.trim();
        let new_trimmed = new_name.trim();
        if new_trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "new extension column name cannot be empty".into(),
            ));
        }
        if is_core_builtin_column(canonical, old_trimmed) {
            return Err(DbError::InvalidArgument(format!(
                "cannot rename core built-in column '{old_trimmed}' on table '{canonical}'"
            )));
        }
        if is_core_builtin_column(canonical, new_trimmed) {
            return Err(DbError::InvalidArgument(format!(
                "cannot rename column to core built-in column name '{new_trimmed}' on table '{canonical}'"
            )));
        }
        let persisted_bytes = {
            let mut guard = self
                .builtin_extensions
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cols = guard.entry(canonical.to_string()).or_default();
            let Some(pos) = cols
                .iter()
                .position(|existing| existing.name.eq_ignore_ascii_case(old_trimmed))
            else {
                if if_exists {
                    return Ok(());
                }
                return Err(DbError::NotFound(format!(
                    "extension column '{old_trimmed}' not found on table '{canonical}'"
                )));
            };
            if cols.iter().enumerate().any(|(i, existing)| {
                i != pos && existing.name.eq_ignore_ascii_case(new_trimmed)
            }) {
                return Err(DbError::InvalidArgument(format!(
                    "extension column '{new_trimmed}' already exists on table '{canonical}'"
                )));
            }
            cols[pos].name = new_trimmed.to_string();
            persist_builtin_schema_extensions(&self.storage_root, &guard)?
        };
        self.sync_stateless_builtin_extensions_bytes(&persisted_bytes)?;
        self.sync_stateless_catalog_state()?;
        Ok(())
    }

    /// Clear historical values of a built-in extension column by advancing `cleared_before_ns`
    /// to `now_unix_nanos()` so historical rows return default/null while newer rows keep values.
    pub fn alter_builtin_clear_column(
        &self,
        table: &str,
        col_name: &str,
        if_exists: bool,
        role: Option<&str>,
    ) -> Result<()> {
        let canonical = normalize_builtin_ext_table(table).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "built-in schema extensions only support 'spans', 'scores', or 'annotations' (got '{table}')"
            ))
        })?;
        self.check_builtin_schema_write_rbac(canonical, role)?;
        let target = col_name.trim();
        if is_core_builtin_column(canonical, target) {
            return Err(DbError::InvalidArgument(format!(
                "cannot clear core built-in column '{target}' on table '{canonical}'"
            )));
        }
        let persisted_bytes = {
            let mut guard = self
                .builtin_extensions
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let cols = guard.entry(canonical.to_string()).or_default();
            let Some(ext) = cols
                .iter_mut()
                .find(|existing| existing.name.eq_ignore_ascii_case(target))
            else {
                if if_exists {
                    return Ok(());
                }
                return Err(DbError::NotFound(format!(
                    "extension column '{target}' not found on table '{canonical}'"
                )));
            };
            ext.cleared_before_ns = Some(now_unix_nanos() as i64);
            persist_builtin_schema_extensions(&self.storage_root, &guard)?
        };
        self.sync_stateless_builtin_extensions_bytes(&persisted_bytes)?;
        self.sync_stateless_catalog_state()?;
        Ok(())
    }

    /// Persist custom tables (including `.ctseg` segments & catalog), incremental MVs,
    /// dictionaries, and built-in schema extensions cleanly to Stateless S3 state objects when
    /// Stateless S3 mode is active.
    pub fn sync_catalog_to_stateless_s3(&self) -> Result<()> {
        let Some(ref s3_eng) = self.stateless_s3 else {
            return Ok(());
        };
        self.custom_tables.flush_all()?;
        self.mv_catalog.flush()?;
        let ext_bytes = {
            let guard = self
                .builtin_extensions
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            serialize_builtin_schema_extensions(&guard)
        };
        s3_eng.put_state_object(BUILTIN_SCHEMA_EXTENSIONS_FILE, &ext_bytes)?;
        let db_bytes = {
            let guard = self
                .databases
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            serialize_databases(&guard)
        };
        s3_eng.put_state_object(DATABASES_FILE, &db_bytes)?;
        let mig_bytes = self.migrations.export_state_bytes()?;
        s3_eng.put_state_object("schema_migrations.json", &mig_bytes)?;
        self.sync_stateless_catalog_state()
    }

    /// Access the Stateless S3 Server Engine if this instance runs in stateless S3 mode.
    pub fn stateless_s3(
        &self,
    ) -> Option<&Arc<crate::storage::stateless_ingest::StatelessS3ServerEngine>> {
        self.stateless_s3.as_ref()
    }

    /// Return `true` when this instance runs in true zero-local-WAL Stateless S3 Server Mode.
    pub fn is_stateless_s3(&self) -> bool {
        self.stateless_s3.is_some()
    }

    /// Attach a pre-constructed [`StatelessS3ServerEngine`] to route span ingest and reads
    /// directly to S3 without local WAL or local `.tseg` flushes.
    pub fn attach_stateless_s3(
        &mut self,
        engine: Arc<crate::storage::stateless_ingest::StatelessS3ServerEngine>,
    ) {
        self.stateless_s3 = Some(engine);
    }

    fn sync_stateless_rbac_state(&self) -> Result<()> {
        let Some(ref s3_eng) = self.stateless_s3 else {
            return Ok(());
        };
        let (roles, policies) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (db.eval_lsm.all_roles()?, db.eval_lsm.all_policies()?)
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "roles".into(),
            JsonValue::Array(
                roles
                    .iter()
                    .map(|r| JsonValue::String(crate::codec::base64::base64_encode(&r.encode_bin())))
                    .collect(),
            ),
        );
        obj.insert(
            "policies".into(),
            JsonValue::Array(
                policies
                    .iter()
                    .map(|p| JsonValue::String(crate::codec::base64::base64_encode(&p.encode_bin())))
                    .collect(),
            ),
        );
        let bytes = JsonValue::Object(obj).to_canonical_string().into_bytes();
        s3_eng.put_state_object("rbac_state.json", &bytes)
    }

    fn sync_stateless_scores_state(&self) -> Result<()> {
        let Some(ref s3_eng) = self.stateless_s3 else {
            return Ok(());
        };
        let scores = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.eval_lsm.all_scores()?
        };
        let mut obj = BTreeMap::new();
        obj.insert(
            "scores".into(),
            JsonValue::Array(
                scores
                    .iter()
                    .map(|s| JsonValue::String(crate::codec::base64::base64_encode(&s.encode_bin())))
                    .collect(),
            ),
        );
        let bytes = JsonValue::Object(obj).to_canonical_string().into_bytes();
        s3_eng.put_state_object("scores_state.json", &bytes)
    }

    fn sync_stateless_kms_state(&self) -> Result<()> {
        let Some(ref s3_eng) = self.stateless_s3 else {
            return Ok(());
        };
        let env_path = self.storage_root.join("kms").join("envelopes.json");
        if env_path.exists() {
            let bytes = fs::read(&env_path)?;
            s3_eng.put_state_object("kms_envelopes.json", &bytes)?;
        }
        Ok(())
    }

    fn sync_stateless_catalog_state(&self) -> Result<()> {
        let Some(ref s3_eng) = self.stateless_s3 else {
            return Ok(());
        };
        persist_stateless_catalog_bundle(s3_eng, &self.storage_root)?;
        let legacy_mvs = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.eval_lsm.all_materialized_views()?
        };
        let mut root = BTreeMap::new();
        root.insert(
            "views".into(),
            JsonValue::Array(
                legacy_mvs
                    .into_iter()
                    .map(|v| JsonValue::String(crate::codec::base64::base64_encode(&v.encode_bin())))
                    .collect(),
            ),
        );
        let bytes = JsonValue::Object(root).to_canonical_string().into_bytes();
        s3_eng.put_state_object("legacy_mvs_state.json", &bytes)
    }

    /// Persist rows into a custom ClickHouse table AND incrementally update any attached
    /// Materialized Views listening on that source table.
    pub fn insert_custom_rows(
        &self,
        table: &str,
        mut rows: Vec<crate::storage::custom_tables::CustomRow>,
    ) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        // Anti-spoof: strip any client-supplied internal `__trajectdb_raw_*` attributes.
        for row in &mut rows {
            row.retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
        }
        let has_mvs = self
            .mv_catalog
            .list_mvs()
            .map(|mvs| !mvs.is_empty())
            .unwrap_or(false);
        let mv_rows = if has_mvs { Some(rows.clone()) } else { None };
        let inserted = self.custom_tables.insert_rows(table, rows)?;
        if let Some(ref feed) = mv_rows {
            self.mv_catalog.on_custom_rows_ingested(table, feed)?;
        }
        self.sync_stateless_catalog_state()?;
        if let Ok(db) = self.inner.read() {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok(inserted)
    }

    /// Enforce RBAC write privilege, table grant, and tenant RLS write-scope policies on custom
    /// ClickHouse table rows before persistence (rejects cross-tenant values; auto-stamps omitted
    /// single-tenant scope columns; fails closed on missing scope for multi-tenant roles!).
    pub fn validate_custom_row_write_scope(
        &self,
        table: &str,
        rows: &mut [crate::storage::custom_tables::CustomRow],
        role: Option<&str>,
    ) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!("write denied: unknown role '{role_name}'"))
        })?;
        if !(role_info.is_superuser || role_info.can_admin || role_info.can_write) {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' lacks WRITE privilege on table '{}'",
                role_info.role_name, table
            )));
        }
        if !role_info.is_superuser
            && !role_info.can_admin
            && !role_info.allowed_tables.is_empty()
            && !role_info.allowed_tables.contains("*")
            && !role_info.allowed_tables.contains(table)
            && !role_info.allowed_tables.contains(&table.to_ascii_lowercase())
        {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' is not granted access to table '{}'",
                role_info.role_name, table
            )));
        }
        if role_info.is_superuser {
            return Ok(());
        }
        // Group applicable RLS policies by column (table-specific, wildcard `*`, or tenant `spans` scope).
        let mut by_col: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        for pol in &role_info.rls_policies {
            let tbl = pol.table_name.as_str();
            let col_low = pol.filter_column.trim().to_ascii_lowercase();
            let is_tenant_col = matches!(
                col_low.as_str(),
                "project_id" | "tenant_id" | "org_id" | "workspace_id"
            );
            if tbl == "*" || tbl.eq_ignore_ascii_case(table) || (tbl == "spans" && is_tenant_col) {
                let entry = by_col
                    .entry(col_low)
                    .or_insert_with(|| (pol.filter_column.clone(), Vec::new()));
                if !entry.1.contains(&pol.filter_value) {
                    entry.1.push(pol.filter_value.clone());
                }
            }
        }
        if by_col.is_empty() {
            return Ok(());
        }
        // Pass 1 (atomic read-only check): reject batch if ANY row crosses tenant scope or omits
        // a required multi-tenant scope column.
        for row in rows.iter() {
            for (col_low, (raw_col, allowed)) in &by_col {
                let actual = row
                    .get(raw_col)
                    .or_else(|| row.get(col_low))
                    .and_then(|v| match v {
                        JsonValue::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                        JsonValue::Int(i) => Some(i.to_string()),
                        _ => None,
                    });
                match actual {
                    Some(ref val) => {
                        if !allowed.iter().any(|a| a == val) {
                            return Err(DbError::PermissionDenied(format!(
                                "cross-tenant custom row write rejected on '{}': {}='{}' violates policy for role '{}'",
                                table, raw_col, val, role_info.role_name
                            )));
                        }
                    }
                    None if allowed.len() > 1 => {
                        return Err(DbError::PermissionDenied(format!(
                            "cross-tenant custom row write rejected on '{}': missing required tenant scope '{}' for multi-tenant role '{}'",
                            table, raw_col, role_info.role_name
                        )));
                    }
                    None => {}
                }
            }
        }
        // Pass 2: auto-stamp single-tenant scope columns if omitted.
        let schema_cols: Option<HashSet<String>> = self
            .custom_tables
            .describe_table(table)
            .ok()
            .map(|s| s.columns.into_iter().map(|c| c.name).collect());
        for row in rows.iter_mut() {
            for (col_low, (raw_col, allowed)) in &by_col {
                if allowed.len() == 1 {
                    let has_val = row
                        .get(raw_col)
                        .or_else(|| row.get(col_low))
                        .is_some_and(|v| !matches!(v, JsonValue::Null));
                    if !has_val {
                        let target_col = if let Some(ref sc) = schema_cols {
                            if sc.contains(raw_col) {
                                Some(raw_col.clone())
                            } else if sc.contains(col_low) {
                                Some(col_low.clone())
                            } else {
                                None
                            }
                        } else {
                            Some(raw_col.clone())
                        };
                        if let Some(col_name) = target_col {
                            row.insert(col_name, JsonValue::String(allowed[0].clone()));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Role-enforced custom table insert: checks `can_write`, table grant, and tenant RLS
    /// write-scope when RBAC is enabled, persists to `custom_tables`, and feeds incremental MVs.
    pub fn insert_custom_rows_as_role(
        &self,
        table: &str,
        mut rows: Vec<crate::storage::custom_tables::CustomRow>,
        role: Option<&str>,
    ) -> Result<usize> {
        self.validate_custom_row_write_scope(table, &mut rows, role)?;
        self.insert_custom_rows(table, rows)
    }

    /// Count of local columnar `.tseg` segments currently holding an active OS `mmap` mapping.
    pub fn active_mmap_segments(&self) -> usize {
        self.inner
            .read()
            .map(|db| db.columnar.active_mmap_count())
            .unwrap_or(0)
    }

    /// Return `(segment_count, cached_zonemap_count, max_cached_zonemaps)` from the wired
    /// `LazySegmentCatalog` (`catalog.zidx`), if enabled.
    pub fn lazy_catalog_stats(&self) -> Option<(usize, usize, usize)> {
        let db = self.inner.read().ok()?;
        let cat = db.columnar.lazy_catalog()?;
        Some((
            cat.segment_count(),
            cat.cached_zonemap_count(),
            cat.max_cached_zonemaps(),
        ))
    }

    /// Server-side `Idempotency-Key` check-and-reserve (prevents duplicate non-idempotent POST writes on retries!).
    pub fn begin_idempotency(&self, composite_key: &str) -> IdempCheck {
        let Ok(mut st) = self.idempotency.lock() else {
            return IdempCheck::Proceed;
        };
        let now = Instant::now();
        st.evict_expired_and_cap(now);
        match st.entries.get(composite_key) {
            Some(IdempEntry::Pending(ts)) if now.duration_since(*ts) < std::time::Duration::from_secs(60) => {
                IdempCheck::InFlight
            }
            Some(IdempEntry::Done(resp, ts)) if now.duration_since(*ts) < st.ttl => {
                IdempCheck::Replay(resp.clone())
            }
            _ => {
                st.entries
                    .insert(composite_key.to_string(), IdempEntry::Pending(now));
                st.order.push_back(composite_key.to_string());
                IdempCheck::Proceed
            }
        }
    }

    /// Commit or abort an in-flight `Idempotency-Key` reservation (caches 2xx responses, clears on transient 5xx!).
    pub fn finish_idempotency(
        &self,
        composite_key: &str,
        response: Option<CachedIdempResponse>,
    ) {
        if let Ok(mut st) = self.idempotency.lock() {
            match response {
                Some(resp) => {
                    st.entries
                        .insert(composite_key.to_string(), IdempEntry::Done(resp, Instant::now()));
                }
                None => {
                    st.entries.remove(composite_key);
                }
            }
        }
    }

    /// Wait until all queued async BM25 & HNSW secondary index updates have finished applying.
    /// NEVER acquires `DbInner::write()` or runs a full-corpus remote `.tseg` scan on the query path!
    pub fn sync_secondary_indexes(&self) {
        self.indexer.sync_barrier();
    }

    /// Explicitly rebuild BM25 + HNSW secondary indexes from all mounted local/remote segments.
    pub fn rebuild_secondary_indexes(&self) -> Result<usize> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.indexer.sync_barrier();
        rebuild_secondary_indexes_inner(&mut db)?;
        let docs = db
            .indexes
            .read()
            .map(|idx| idx.fulltext.doc_count())
            .unwrap_or(0);
        Ok(docs)
    }

    pub fn open_path(dir: impl AsRef<Path>) -> Result<Self> {
        Self::open(DbConfig::new(dir))
    }

    /// Attach a remote `ObjectStore` (S3 / GCS / MinIO / LocalFS) for decoupled compute-and-storage:
    /// mounts any offloaded `cold_seg=` entries from `MANIFEST` via byte-range footer reads so cold
    /// segments remain 100% transparently queryable across restarts!
    pub fn attach_cold_object_store(&self, store: Arc<dyn ObjectStore>) -> Result<usize> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (base_store, nvme_cache): (Arc<dyn ObjectStore>, Option<Arc<NvmeDiskCache>>) =
            if let Some(ref nvme_dir) = db.config.nvme_cache_dir {
                let mut ncfg = NvmeCacheConfig::new(nvme_dir)
                    .with_max_bytes(db.config.nvme_cache_max_bytes);
                if let Some(kr) = db.columnar.key_ring_clone() {
                    ncfg = ncfg.with_key_ring(Arc::new(kr));
                }
                let disk_cache = Arc::new(NvmeDiskCache::open(ncfg)?);
                let wrapped_disk: Arc<dyn ObjectStore> =
                    Arc::new(CachingObjectStore::new(store, disk_cache.clone()));
                (wrapped_disk, Some(disk_cache))
            } else {
                (store, None)
            };
        let (effective, cache) = if db.config.block_cache_bytes > 0 {
            let c = Arc::new(LruBlockCache::new(db.config.block_cache_bytes));
            let w: Arc<dyn ObjectStore> = Arc::new(CachedObjectStore::new(base_store, c.clone()));
            (w, Some(c))
        } else {
            (base_store, None)
        };
        let mounted = db.columnar.attach_cold_store(effective.clone())?;
        if db.config.object_store_primary {
            let prefix = db.config.object_store_prefix.clone();
            db.merkle.attach_remote_store(effective.clone(), &prefix);
            let catalog = crate::storage::compactor::ManifestCatalog::new(effective.clone(), &prefix);
            if let Some(manifest) = catalog.load_latest()? {
                db.eval_lsm
                    .mount_remote_ssts(&manifest.eval_ssts, effective.clone())?;
            }
        }
        db.cold_store = Some(effective);
        db.block_cache = cache;
        db.nvme_cache = nvme_cache;
        if mounted > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        drop(db);
        if mounted > 0 {
            self.mv_catalog.invalidate_span_coverage();
        }
        Ok(mounted)
    }

    /// Live-rotate the active KMS encryption key without stopping traffic:
    /// new writes across WAL, Merkle-DAG, Columnar `.tseg`, and Eval LSM `.tsst` use `new_kid`
    /// while all historical key IDs remain in the `KeyRing` for transparent decryption!
    pub fn rotate_encryption_key(&self, new_kid: u32, new_key: [u8; 32]) -> Result<()> {
        if new_kid == 0 {
            return Err(DbError::InvalidArgument(
                "KMS key ID 0 is reserved for legacy TAE1 envelopes; use kid >= 1".into(),
            ));
        }
        let kms_guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        let had_master_tde = db
            .config
            .resolved_key_ring()
            .is_some_and(|k| k.has_master_key());
        let ring = if had_master_tde {
            let existing = db.config.resolved_key_ring().unwrap();
            existing.rotate(new_kid, new_key)?;
            self.custom_tables.set_key_ring(Some(existing.clone()));
            existing
        } else {
            // Upgrading from plaintext or vault-only per-column mode -> Whole-DB TDE!
            // Re-encrypt existing custom tables (`.ctseg`, `.pgm`, `manifest.json`, `catalog.json`)
            // atomically while preserving every existing named KMS key.
            let cfg_kr = db.config.resolved_key_ring();
            let ct_kr = self.custom_tables.key_ring_clone();
            self.custom_tables.upgrade_to_tde_key_ring(move || {
                if let Some(existing) = cfg_kr.or(ct_kr) {
                    if existing.has_master_key() {
                        existing.rotate(new_kid, new_key)?;
                    } else {
                        existing.restore_master_key(new_kid, new_key)?;
                    }
                    Ok(existing)
                } else {
                    Ok(KeyRing::new(new_kid, new_key))
                }
            })?
        };
        let storage_root = db.config.data_dir.clone();
        db.config.key_ring = Some(ring.clone());
        db.config.encryption_key = None;
        db.merkle.set_key_ring(Some(ring.clone()))?;
        db.columnar.set_key_ring(Some(ring.clone()));
        db.eval_lsm.set_key_ring(Some(ring.clone()));
        self.mv_catalog.set_key_ring(Some(ring.clone()));
        self.dictionaries.set_key_ring(Some(ring.clone()));
        self.branches.set_key_ring(Some(ring.clone()))?;
        self.streaming_alerts.set_key_ring(Some(ring.clone()))?;
        if !had_master_tde {
            let idx_dir = storage_root.join("indexes");
            if (idx_dir.join("fulltext.tidx").exists() || idx_dir.join("vectors.thnsw").exists())
                && let Ok(mut idx) = db.indexes.write()
            {
                idx.dirty = true;
            }
            let (target_lsn, _lsm_flushed) = flush_local_data_inner(&mut db, true)?;
            let wal_dir = storage_root.join("wal");
            let old_wal_files: Vec<PathBuf> = fs::read_dir(&wal_dir)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
                })
                .collect();
            db.wal.set_key_ring(Some(ring.clone()));
            if !old_wal_files.is_empty() {
                let cp_res = db.wal.checkpoint_and_prune(target_lsn);
                let has_new_encrypted_seg = fs::read_dir(&wal_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|e| e.path())
                    .any(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n.starts_with("wal_") && n.ends_with(".log"))
                            && !old_wal_files.contains(&p)
                    });
                if has_new_encrypted_seg {
                    for old in &old_wal_files {
                        if old.exists() {
                            let _ = fs::remove_file(old);
                        }
                    }
                    if let Ok(d) = fs::File::open(&wal_dir) {
                        let _ = d.sync_all();
                    }
                } else {
                    cp_res?;
                }
            }
        } else {
            db.wal.set_key_ring(Some(ring.clone()));
        }
        if storage_root.join("kms").join("named_keys.tae2").exists()
            || !ring.list_named_keys()?.is_empty()
        {
            self.persist_named_keys_if_master(&kms_guard, &ring, &storage_root)?;
        }
        let shredded_plain = storage_root.join("kms").join("shredded_keys.json");
        let shredded_enc = storage_root.join("kms").join("shredded_keys.tae2");
        if let Ok(shredded) = self.shredded_keys.read()
            && (!shredded.is_empty() || shredded_plain.exists() || shredded_enc.exists())
        {
            persist_shredded_keys_file(&storage_root, Some(&ring), &shredded)?;
        }
        let att_plain = storage_root.join("kms").join("attestation.key");
        let att_enc = storage_root.join("kms").join("attestation.tae2");
        {
            let mut att = self
                .proof_attestation_key
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if att.is_none() && att_plain.exists()
                && let Some(loaded) = load_proof_attestation_key_file(&storage_root, None)?
            {
                *att = Some(loaded);
            }
            if let Some(ref k) = *att
                && (!had_master_tde || att_plain.exists() || att_enc.exists())
            {
                persist_proof_attestation_key_file(&storage_root, Some(&ring), k.as_bytes())?;
            }
        }
        Ok(())
    }

    /// Return true if whole-database encryption-at-rest (master `KeyRing`) is enabled.
    pub fn has_key_ring(&self) -> bool {
        self.inner
            .read()
            .ok()
            .and_then(|db| db.config.resolved_key_ring())
            .is_some_and(|kr| kr.has_master_key())
    }

    /// Return the active `KeyRing` (either master TDE `KeyRing` or vault-only named `KeyRing`),
    /// initializing a vault-only `KeyRing` on `custom_tables` if needed for per-column KMS keys.
    fn ensure_named_key_ring(&self) -> Result<(KeyRing, PathBuf)> {
        let db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let storage_root = db.config.data_dir.clone();
        if let Some(kr) = db.config.resolved_key_ring() {
            if self.custom_tables.key_ring_clone().is_none() {
                self.custom_tables.set_key_ring(Some(kr.clone()));
            }
            return Ok((kr, storage_root));
        }
        if let Some(existing) = self.custom_tables.key_ring_clone() {
            return Ok((existing, storage_root));
        }
        let vault = KeyRing::new_named_vault_only();
        self.custom_tables.set_key_ring(Some(vault.clone()));
        Ok((vault, storage_root))
    }

    fn persist_named_keys_if_master(
        &self,
        _kms_guard: &std::sync::MutexGuard<'_, ()>,
        kr: &KeyRing,
        storage_root: &Path,
    ) -> Result<()> {
        if !kr.has_master_key() {
            return Ok(());
        }
        let sealed = kr.export_named_keys_sealed()?;
        let kms_dir = storage_root.join("kms");
        let dst = kms_dir.join("named_keys.tae2");
        atomic_write_kms_file(&kms_dir, &dst, &sealed)?;
        Ok(())
    }

    /// Register a new named KMS encryption key (for per-column `ENCRYPTED WITH KEY '<name>'`).
    pub fn create_named_encryption_key(&self, name: &str, key: [u8; 32]) -> Result<u32> {
        self.create_named_encryption_key_with_cipher(name, key, CipherSuite::Aes256Gcm)
    }

    /// Register a new named KMS encryption key bound to an explicit [`CipherSuite`]
    /// (`Aes256Gcm`, `XChaCha20Poly1305`, `CascadeAes256GcmXChaCha20`, `SivXChaCha20Blake3`,
    /// or `AppleDataProtectionHybrid`).
    pub fn create_named_encryption_key_with_cipher(
        &self,
        name: &str,
        key: [u8; 32],
        suite: CipherSuite,
    ) -> Result<u32> {
        let kms_guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (kr, storage_root) = self.ensure_named_key_ring()?;
        let clean = crate::crypto::aead::validate_named_key_name(name)?;
        let kid = kr.register_named_key_with_cipher(&clean, key, suite)?;
        self.persist_named_keys_if_master(&kms_guard, &kr, &storage_root)?;
        if let Ok(mut shredded) = self.shredded_keys.write()
            && shredded.remove(&clean).is_some()
        {
            let _ = persist_shredded_keys_file(&storage_root, Some(&kr), &shredded);
        }
        Ok(kid)
    }

    /// Rotate an existing named KMS encryption key online (old versions retained for reading).
    pub fn rotate_named_encryption_key(&self, name: &str, new_key: [u8; 32]) -> Result<u32> {
        let kms_guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (kr, storage_root) = self.ensure_named_key_ring()?;
        let kid = kr.rotate_named_key(name, new_key)?;
        self.persist_named_keys_if_master(&kms_guard, &kr, &storage_root)?;
        Ok(kid)
    }

    /// Cryptographically shred a named KMS key (volatile zeroize + remove in <1 ms)
    /// and durably record public-only destruction metadata bound to the BLAKE3 SIEM audit chain
    /// for verifiable `PROVE ERASURE` receipts.
    pub fn shred_named_encryption_key(&self, name: &str) -> Result<bool> {
        let kms_guard = self
            .kms_vault_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let clean = crate::crypto::aead::validate_named_key_name(name)?;
        let (kr, storage_root) = self.ensure_named_key_ring()?;
        let pre_shred_meta = if kr.has_named_key(&clean)? {
            let key_version = kr
                .list_named_keys()?
                .into_iter()
                .find(|info| info.name == clean)
                .map(|info| info.active_kid)
                .unwrap_or(1)
                .max(1);
            let cipher_suite = kr.named_key_cipher(&clean)?.as_str().to_string();
            let destroyed_key_fingerprint_blake3 = kr.named_key_public_fingerprint(&clean)?;
            let affected_tables: Vec<String> = self
                .custom_tables
                .list_tables()
                .unwrap_or_default()
                .into_iter()
                .filter(|schema| {
                    schema.columns.iter().any(|c| {
                        matches!(
                            &c.encryption,
                            Some(crate::storage::custom_tables::ColumnEncryption::NamedKey(k))
                                if k == &clean
                        )
                    })
                })
                .map(|schema| schema.name)
                .collect();
            Some((
                key_version,
                cipher_suite,
                destroyed_key_fingerprint_blake3,
                affected_tables,
            ))
        } else {
            None
        };
        let removed = kr.shred_named_key(&clean)?;
        if removed {
            self.custom_tables.purge_memtables_for_key(&clean);
            {
                let db = self
                    .inner
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                db.data_generation.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut cache) = db.query_cache.lock() {
                    cache.clear();
                }
            }
            self.persist_named_keys_if_master(&kms_guard, &kr, &storage_root)?;
            if let Some((key_version, cipher_suite, fingerprint, affected_tables)) = pre_shred_meta
            {
                let shredded_at_ns = now_unix_nanos();
                let actor = current_audit_actor();
                let audit_tip = self
                    .audit_logger
                    .log_event(
                        actor.clone(),
                        actor,
                        "*",
                        "kms.crypto_erasure",
                        format!(
                            "key={clean},version={key_version},cipher={cipher_suite},tables={}",
                            affected_tables.len()
                        ),
                        "shredded",
                    )
                    .ok()
                    .and_then(|ev| decode_hex_32(&ev.entry_hash))
                    .unwrap_or_else(|| {
                        crate::crypto::proofs::advance_audit_chain_tip(
                            &[0u8; 32],
                            format!("{clean}:{key_version}:{shredded_at_ns}").as_bytes(),
                        )
                    });
                let rec = ShreddedKeyRecord {
                    key_name: clean.clone(),
                    key_version,
                    cipher_suite,
                    destroyed_key_fingerprint_blake3: fingerprint,
                    shredded_at_ns,
                    affected_tables,
                    affected_shard_ids: vec![0],
                    memtables_zeroized: true,
                    query_cache_invalidated: true,
                    audit_chain_tip: audit_tip,
                };
                let mut map = self
                    .shredded_keys
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                map.insert(clean, rec);
                persist_shredded_keys_file(&storage_root, Some(&kr), &map)?;
            }
        }
        Ok(removed)
    }

    /// List registered named KMS encryption keys (metadata only — never returns raw key bytes).
    pub fn list_named_encryption_keys(&self) -> Result<Vec<NamedKeyInfo>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(kr) = db
            .config
            .resolved_key_ring()
            .or_else(|| self.custom_tables.key_ring_clone())
        {
            kr.list_named_keys()
        } else {
            Ok(Vec::new())
        }
    }

    /// Return encryption-at-rest status rows `(subsystem, encrypted, cipher, detail)` for `SHOW ENCRYPTION STATUS`.
    pub fn encryption_status_rows(&self) -> Vec<(String, bool, String, String)> {
        let (tde_on, active_kid, named_cnt) = self
            .inner
            .read()
            .ok()
            .map(|db| {
                let kr = db.config.resolved_key_ring();
                let on = kr.as_ref().is_some_and(|k| k.has_master_key());
                let kid = kr
                    .as_ref()
                    .and_then(|k| k.active_kid().ok())
                    .unwrap_or(0);
                let nc = kr
                    .or_else(|| self.custom_tables.key_ring_clone())
                    .and_then(|k| k.list_named_keys().ok())
                    .map(|v| v.len())
                    .unwrap_or(0);
                (on, kid, nc)
            })
            .unwrap_or((false, 0, 0));
        let cipher = if tde_on {
            "AES-256-GCM (TAE2 + HKDF-SHA256)".to_string()
        } else {
            "none".to_string()
        };
        let detail = if tde_on {
            format!("active_kid={active_kid}")
        } else {
            "plaintext".to_string()
        };
        vec![
            ("wal".into(), tde_on, cipher.clone(), detail.clone()),
            ("spans_tseg".into(), tde_on, cipher.clone(), detail.clone()),
            ("merkle_dag_pak".into(), tde_on, cipher.clone(), detail.clone()),
            ("eval_lsm_tsst".into(), tde_on, cipher.clone(), detail.clone()),
            ("fulltext_fst_tidx".into(), tde_on, cipher.clone(), detail.clone()),
            (
                "custom_tables_ctseg".into(),
                tde_on || named_cnt > 0,
                if tde_on || named_cnt > 0 {
                    "AES-256-GCM (TAE2 per-column / per-tile)".into()
                } else {
                    "none".into()
                },
                format!("tde={tde_on}, named_keys={named_cnt}, active_kid={active_kid}"),
            ),
            ("vector_indexes".into(), tde_on, cipher.clone(), detail.clone()),
            ("materialized_views".into(), tde_on, cipher.clone(), detail.clone()),
            ("dictionaries".into(), tde_on, cipher.clone(), detail.clone()),
            ("raft_consensus".into(), tde_on, cipher.clone(), detail.clone()),
            ("spill_temp_files".into(), tde_on, cipher.clone(), detail.clone()),
            ("nvme_disk_cache".into(), tde_on, cipher, detail),
        ]
    }

    /// Live-refresh remote segments AND remote Eval LSM SSTs from the latest ObjectStore manifest epoch
    /// (allows stateless compute replicas to pick up newly flushed or compacted S3 data without restart!).
    pub fn refresh_object_store_manifest(&self) -> Result<u64> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let store = db
            .cold_store
            .clone()
            .ok_or_else(|| DbError::InvalidArgument("no cold ObjectStore attached".into()))?;
        let prefix = db.config.object_store_prefix.clone();
        db.merkle.attach_remote_store(store.clone(), &prefix);
        let epoch = db.columnar.mount_object_store_manifest(store.clone(), &prefix)?;
        let catalog = crate::storage::compactor::ManifestCatalog::new(store.clone(), &prefix);
        if let Some(manifest) = catalog.load_latest()? {
            db.eval_lsm.mount_remote_ssts(&manifest.eval_ssts, store)?;
        }
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(epoch)
    }

    /// Return live metrics for the bounded local LRU block cache (if enabled with a remote ObjectStore).
    pub fn block_cache_stats(&self) -> Option<BlockCacheStats> {
        let db = self.inner.read().ok()?;
        db.block_cache.as_ref().map(|c| c.stats())
    }

    /// Point-in-time observability snapshot of the local NVMe disk block cache (if configured).
    pub fn nvme_cache_stats(&self) -> Option<NvmeCacheStats> {
        let db = self.inner.read().ok()?;
        db.nvme_cache.as_ref().map(|c| c.stats())
    }

    /// Point-in-time snapshot of the online background `AutoTenantCompactor` (if enabled).
    pub fn auto_tenant_compactor_stats(&self) -> Option<AutoTenantCompactorStatsSnapshot> {
        self.auto_tenant_compactor
            .as_ref()
            .map(|h| h.stats_snapshot())
    }

    /// Wake the online background `AutoTenantCompactor` immediately (non-blocking).
    pub fn trigger_auto_tenant_compaction(&self) -> bool {
        if let Some(ref h) = self.auto_tenant_compactor {
            h.trigger_now();
            true
        } else {
            false
        }
    }

    /// Wake the online background `AutoTenantCompactor` and wait up to `timeout` for a pass to finish.
    pub fn trigger_auto_tenant_compaction_and_wait(&self, timeout: std::time::Duration) -> bool {
        if let Some(ref h) = self.auto_tenant_compactor {
            h.trigger_now_and_wait(timeout)
        } else {
            false
        }
    }

    /// Access the live bidirectional Apache Iceberg v2 REST Catalog.
    pub fn iceberg_catalog(&self) -> &Arc<IcebergRestCatalog> {
        &self.iceberg_catalog
    }

    /// Access the persisted Zero-Copy External Parquet / Iceberg Table Registry.
    pub fn external_tables(&self) -> &Arc<ExternalTableRegistry> {
        &self.external_tables
    }

    /// Allow-listed local directory for external Parquet/Iceberg federation & `COPY` operations.
    pub fn external_allowed_dir(&self) -> PathBuf {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.config.copy_allowed_dir.clone())
            .unwrap_or_else(|| self.storage_root.join("exports"))
    }

    /// Resolve RBAC `spans` SELECT privilege + tenant RLS policies + Merkle read handle under a brief lock.
    fn resolve_span_rbac_and_rls(
        &self,
        active_role: Option<&str>,
    ) -> Result<(Vec<RlsPolicy>, crate::storage::merkle_dag::MerkleReadHandle)> {
        let inner = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut span_pols = Vec::new();
        if let Some(rn) = active_role {
            let Some(rdef) = inner.eval_lsm.get_role(rn)? else {
                return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
            };
            if !rdef.is_superuser && !rdef.can_admin {
                if !rdef.allowed_tables.is_empty()
                    && !rdef.allowed_tables.contains("*")
                    && !rdef.allowed_tables.contains("spans")
                {
                    return Err(DbError::PermissionDenied(format!(
                        "role '{}' lacks SELECT privilege on table 'spans'",
                        rdef.role_name
                    )));
                }
                for p in inner.eval_lsm.all_policies()? {
                    if p.role_name.eq_ignore_ascii_case(rn)
                        && (p.table_name == "spans" || p.table_name == "*")
                    {
                        span_pols.push(p);
                    }
                }
            }
        }
        let handle = inner.merkle.read_handle();
        Ok((span_pols, handle))
    }

    /// Execute a `MerkleRolloutForest` RLVR/GRPO/Bellman/GAE/RLOO query with strict RBAC & RLS enforcement.
    pub fn query_rollout_forest_with_role(
        &self,
        query: &crate::rl::forest_io::RolloutForestQuery,
        active_role: Option<&str>,
    ) -> Result<(
        crate::rl::MerkleRolloutForest,
        Vec<crate::rl::forest_io::RolloutForestRow>,
    )> {
        let (span_pols, merkle_handle) = self.resolve_span_rbac_and_rls(active_role)?;
        let (scores, rl_signals) = {
            let inner = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (inner.eval_lsm.all_scores()?, inner.eval_lsm.all_rl_signals()?)
        };
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            ..Default::default()
        };
        let spans = self.scan_spans_bounded(&scan_filter)?;
        crate::rl::forest_io::compute_rollout_forest_from_spans_with_handle(
            &spans,
            &scores,
            &rl_signals,
            &merkle_handle,
            query,
        )
    }

    /// Execute O(common_prefix) Merkle-DAG counterfactual branch diff between two traces with strict RLS.
    pub fn diff_trajectories_merkle_with_role(
        &self,
        trace_a: &str,
        trace_b: &str,
        hydrate_divergence: bool,
        active_role: Option<&str>,
    ) -> Result<crate::query::merkle_diff::MerkleBranchDiff> {
        let tid_a = TraceId::parse_flexible(trace_a)
            .map_err(|e| DbError::InvalidArgument(format!("invalid trace_a '{trace_a}': {e}")))?;
        let tid_b = TraceId::parse_flexible(trace_b)
            .map_err(|e| DbError::InvalidArgument(format!("invalid trace_b '{trace_b}': {e}")))?;
        let (span_pols, merkle_handle) = self.resolve_span_rbac_and_rls(active_role)?;
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            ..Default::default()
        };
        let all_spans = self.scan_spans_bounded(&scan_filter)?;
        let spans_a: Vec<Span> = all_spans
            .iter()
            .filter(|s| s.trace_id == tid_a)
            .cloned()
            .collect();
        let spans_b: Vec<Span> = all_spans
            .iter()
            .filter(|s| s.trace_id == tid_b)
            .cloned()
            .collect();
        if spans_a.is_empty() || spans_b.is_empty() {
            return Err(DbError::NotFound(format!(
                "trace not found or inaccessible under active RLS policy (trace_a_spans={}, trace_b_spans={})",
                spans_a.len(),
                spans_b.len()
            )));
        }
        crate::query::merkle_diff::diff_trajectories_merkle(
            tid_a,
            &spans_a,
            tid_b,
            &spans_b,
            &merkle_handle,
            hydrate_divergence,
        )
    }

    /// Fleet-wide Merkle-DAG failure-cluster counterfactual diff with strict RBAC & RLS.
    pub fn diff_failure_clusters_merkle_with_role(
        &self,
        project_id: Option<&str>,
        hydrate_top_k: usize,
        limit: usize,
        active_role: Option<&str>,
    ) -> Result<Vec<crate::query::merkle_diff::FailureClusterMerkleDiff>> {
        let (span_pols, merkle_handle) = self.resolve_span_rbac_and_rls(active_role)?;
        let scores = {
            let inner = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            inner.eval_lsm.all_scores()?
        };
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            ..Default::default()
        };
        let mut spans = self.scan_spans_bounded(&scan_filter)?;
        if let Some(pid) = project_id
            && !pid.is_empty()
        {
            spans.retain(|s| {
                s.attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| p == pid)
            });
        }
        crate::query::merkle_diff::diff_failure_clusters_merkle(
            &spans,
            &scores,
            &merkle_handle,
            hydrate_top_k,
            limit,
        )
    }

    /// Real-time LLM Prompt KV-Cache Cliff analysis with strict RBAC & RLS.
    pub fn analyze_kv_cache_with_role(
        &self,
        project_id: Option<&str>,
        cfg: &crate::query::kv_telemetry::KvCacheAnalysisConfig,
        active_role: Option<&str>,
    ) -> Result<crate::query::kv_telemetry::KvCacheTelemetryReport> {
        let (span_pols, merkle_handle) = self.resolve_span_rbac_and_rls(active_role)?;
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            ..Default::default()
        };
        let mut spans = self.scan_spans_bounded(&scan_filter)?;
        if let Some(pid) = project_id
            && !pid.is_empty()
        {
            spans.retain(|s| {
                s.attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| p == pid)
            });
        }
        crate::query::kv_telemetry::analyze_kv_cache_cliffs(&spans, &merkle_handle, cfg)
    }

    /// Real-time Agent Loop & Tool-Thrash Waste detection with strict RBAC & RLS.
    pub fn detect_agent_loops_with_role(
        &self,
        project_id: Option<&str>,
        cfg: &crate::query::kv_telemetry::AgentLoopConfig,
        active_role: Option<&str>,
    ) -> Result<crate::query::kv_telemetry::AgentLoopReport> {
        let (span_pols, _merkle_handle) = self.resolve_span_rbac_and_rls(active_role)?;
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            ..Default::default()
        };
        let mut spans = self.scan_spans_bounded(&scan_filter)?;
        if let Some(pid) = project_id
            && !pid.is_empty()
        {
            spans.retain(|s| {
                s.attributes
                    .get("project_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| p == pid)
            });
        }
        Ok(crate::query::kv_telemetry::detect_agent_loops(&spans, cfg))
    }

    /// Register a Zero-Copy External Parquet or Apache Iceberg v2 table (strict path/SSRF validation).
    pub fn register_external_table(
        &self,
        name: &str,
        engine: ExternalTableEngine,
        location: &str,
        if_not_exists: bool,
    ) -> Result<ExternalTableDef> {
        let allowed_dir = self.external_allowed_dir();
        if if_not_exists
            && let Some(existing) = self.external_tables.get(name)?
        {
            return Ok(existing);
        }
        self.external_tables
            .register(name, engine, location, &allowed_dir)
    }

    /// Drop a registered External Parquet/Iceberg table definition (never deletes external files).
    pub fn drop_external_table(&self, name: &str, if_exists: bool) -> Result<bool> {
        let dropped = ExternalTableRegistry::drop(&self.external_tables, name)?;
        if !dropped && !if_exists {
            return Err(DbError::NotFound(format!("external table '{name}' not found")));
        }
        Ok(dropped)
    }

    /// Read rows zero-copy from a registered External Parquet/Iceberg table with RBAC enforcement.
    pub fn read_external_table_with_role(
        &self,
        name: &str,
        projected_cols: Option<&[String]>,
        active_role: Option<&str>,
    ) -> Result<ExternalRowSet> {
        let cold_store = {
            let inner = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(rn) = active_role {
                let Some(rdef) = inner.eval_lsm.get_role(rn)? else {
                    return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
                };
                // Fail-closed for external tables: non-admin roles MUST have an explicit table grant
                // (never allow an empty `allowed_tables` list to read admin-registered external files!).
                if !rdef.is_superuser
                    && !rdef.can_admin
                    && !rdef.allowed_tables.contains("*")
                    && !rdef.allowed_tables.contains(&name.to_ascii_lowercase())
                {
                    return Err(DbError::PermissionDenied(format!(
                        "role '{}' lacks explicit SELECT privilege on external table '{name}'",
                        rdef.role_name
                    )));
                }
            }
            inner.cold_store.clone()
        };
        let def = self
            .external_tables
            .get(name)?
            .ok_or_else(|| DbError::NotFound(format!("external table '{name}' not found")))?;
        let allowed_dir = self.external_allowed_dir();
        read_external_table_to_rows(&def, &allowed_dir, cold_store.as_ref(), projected_cols)
    }

    pub fn ingest_span(&self, span: Span) -> Result<(TraceId, SpanId)> {
        let mut res = self.ingest_spans(vec![span])?;
        Ok(res.pop().unwrap())
    }

    /// High-throughput lock-free prep + Leader-Follower concurrent WAL group-commit span ingestion:
    /// - Phase 1 (100% LOCK-FREE across all CPU cores): ID/timestamp assignment, PII redaction,
    ///   cost estimation, and secondary-index feature extraction run OUTSIDE `DbInner::write()`.
    /// - Phase 2 (Leader-Follower Group Commit): Concurrent writers coalesce into ONE lock acquisition,
    ///   ONE batched Merkle pack flush, and ONE hardware-CRC32C `wal.append_batch` + `fsync()`!
    /// - 0µs coalescing delay on uncontended single-writer workloads; 5x-20x throughput under load.
    pub fn ingest_spans(&self, spans: Vec<Span>) -> Result<Vec<(TraceId, SpanId)>> {
        self.ingest_spans_internal(spans, false)
    }

    fn ingest_spans_internal(
        &self,
        spans: Vec<Span>,
        already_lww_reconciled: bool,
    ) -> Result<Vec<(TraceId, SpanId)>> {
        if spans.is_empty() {
            return Ok(Vec::new());
        }

        // RT4-P0-2: Reject untrusted external spans forging internal FastCDC blob pointer prefixes
        // (`__tdb_cdc__:` / `__tdb_cdc_json__:`) so callers cannot read another tenant's Merkle blobs!
        for sp in &spans {
            for av in sp.attributes.values() {
                if attr_contains_forged_cdc_prefix(av) {
                    return Err(DbError::InvalidArgument(
                        "span attribute uses reserved internal FastCDC blob pointer prefix".into(),
                    ));
                }
            }
        }

        struct ActiveWriterGuard<'a>(&'a AtomicUsize);
        impl Drop for ActiveWriterGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let concurrent_writers = self.active_ingest_writers.fetch_add(1, Ordering::Relaxed) + 1;
        let _active_writer_guard = ActiveWriterGuard(&self.active_ingest_writers);

        // Phase 1: 100% LOCK-FREE parallel CPU preparation outside `DbInner::write()`!
        let is_stateless = self.stateless_s3.is_some();
        let flags = self.ingest_flags;
        let skip_ft = self.indexer.fulltext_full.load(Ordering::Relaxed);
        let skip_vec_sketch = self.indexer.vector_full.load(Ordering::Relaxed);
        let now_ns_batch = now_unix_nanos();

        const MAX_BATCH_JSON_PATHS: usize = 16_384;
        const MAX_SPAN_JSON_PATHS: usize = 32;
        let prep_one = |mut sp: Span,
                        jp_budget: usize|
         -> (Span, (TraceId, SpanId), Option<IndexWorkItem>, u64) {
            let mut pii_cnt = 0u64;
            if sp.trace_id.is_zero() {
                sp.trace_id = TraceId::new_random();
            }
            if sp.span_id.is_zero() {
                sp.span_id = SpanId::new_random();
            }
            if sp.start_ns == 0 {
                sp.start_ns = now_ns_batch;
            }
            if sp.end_ns < sp.start_ns {
                sp.end_ns = sp.start_ns;
            }

            if flags.enable_pii_redaction {
                for m in &mut sp.input_messages {
                    let (clean, rep) = redact_pii(&m.content);
                    pii_cnt += rep.total() as u64;
                    m.content = clean;
                }
                if !sp.output_text.is_empty() {
                    let (clean, rep) = redact_pii(&sp.output_text);
                    pii_cnt += rep.total() as u64;
                    sp.output_text = clean;
                }
                if !sp.tool_args.is_empty() {
                    let (clean, rep) = redact_pii(&sp.tool_args);
                    pii_cnt += rep.total() as u64;
                    sp.tool_args = clean;
                }
                if !sp.tool_result.is_empty() {
                    let (clean, rep) = redact_pii(&sp.tool_result);
                    pii_cnt += rep.total() as u64;
                    sp.tool_result = clean;
                }
            }

            if flags.auto_cost_estimation && sp.cost_usd == 0.0 && !sp.model.is_empty() {
                sp.cost_usd = estimate_cost_usd(
                    &sp.model,
                    sp.input_tokens,
                    sp.output_tokens,
                    sp.cache_read_tokens,
                    sp.cache_write_tokens,
                    sp.reasoning_tokens,
                );
            }

            let mut wi: Option<IndexWorkItem> = None;
            if !is_stateless {
                let has_semantic_text = !sp.status_message.is_empty()
                    || !sp.output_text.is_empty()
                    || !sp.tool_args.is_empty()
                    || !sp.tool_result.is_empty()
                    || !sp.input_messages.is_empty();
                let should_sketch = !skip_vec_sketch
                    && flags.auto_sketch_embeddings
                    && has_semantic_text
                    && (sp.status == SpanStatus::Error
                        || matches!(
                            sp.kind,
                            SpanKind::Llm | SpanKind::Tool | SpanKind::Agent | SpanKind::Guardrail
                        ));
                if !skip_ft || should_sketch || sp.embedding.is_some() {
                    let mut chunks: Vec<String> = Vec::with_capacity(10);
                    if !skip_ft || should_sketch {
                        if !sp.name.is_empty() {
                            chunks.push(sp.name.clone());
                        }
                        if !sp.tool_name.is_empty() {
                            chunks.push(sp.tool_name.clone());
                        }
                        if !sp.model.is_empty() {
                            chunks.push(sp.model.clone());
                        }
                        if !sp.agent_name.is_empty() {
                            chunks.push(sp.agent_name.clone());
                        }
                        if !sp.user_id.is_empty() {
                            chunks.push(sp.user_id.clone());
                        }
                        if !sp.status_message.is_empty() {
                            chunks.push(
                                truncate_utf8_prefix(&sp.status_message, MAX_SECONDARY_FIELD_BYTES)
                                    .to_string(),
                            );
                        }
                        if !sp.output_text.is_empty() {
                            chunks.push(
                                truncate_utf8_prefix(&sp.output_text, MAX_SECONDARY_FIELD_BYTES)
                                    .to_string(),
                            );
                        }
                        if !sp.tool_args.is_empty() {
                            chunks.push(
                                truncate_utf8_prefix(&sp.tool_args, MAX_SECONDARY_FIELD_BYTES)
                                    .to_string(),
                            );
                        }
                        if !sp.tool_result.is_empty() {
                            chunks.push(
                                truncate_utf8_prefix(&sp.tool_result, MAX_SECONDARY_FIELD_BYTES)
                                    .to_string(),
                            );
                        }
                        if let Some(last_msg) = sp.input_messages.last()
                            && !last_msg.content.is_empty()
                        {
                            chunks.push(
                                truncate_utf8_prefix(&last_msg.content, MAX_SECONDARY_FIELD_BYTES)
                                    .to_string(),
                            );
                        }
                    }
                    let mut json_paths = Vec::new();
                    if !skip_ft && jp_budget > 0 {
                        let mut span_jp_bytes = 0usize;
                        for (k, v) in sp.attributes.iter().take(MAX_SPAN_JSON_PATHS) {
                            if span_jp_bytes >= MAX_SECONDARY_TEXT_BYTES_PER_SPAN
                                || json_paths.len() >= jp_budget
                            {
                                break;
                            }
                            if let JsonValue::String(s) = v
                                && s.len() > MAX_SECONDARY_FIELD_BYTES
                            {
                                let trunc = truncate_utf8_prefix(s, MAX_SECONDARY_JSON_LEAF_BYTES);
                                span_jp_bytes =
                                    span_jp_bytes.saturating_add(k.len() + trunc.len());
                                json_paths.push((k.clone(), trunc.to_string()));
                                continue;
                            }
                            let before_len = json_paths.len();
                            v.flatten_paths(k, &mut json_paths);
                            for (_, leaf) in &mut json_paths[before_len..] {
                                if leaf.len() > MAX_SECONDARY_JSON_LEAF_BYTES {
                                    let end =
                                        truncate_utf8_prefix(leaf, MAX_SECONDARY_JSON_LEAF_BYTES)
                                            .len();
                                    leaf.truncate(end);
                                }
                                span_jp_bytes = span_jp_bytes.saturating_add(leaf.len());
                            }
                            if json_paths.len() >= jp_budget {
                                json_paths.truncate(jp_budget);
                                break;
                            }
                        }
                    }
                    wi = Some(IndexWorkItem {
                        trace_id: sp.trace_id,
                        span_id: sp.span_id,
                        chunks,
                        json_paths,
                        embedding: sp.embedding.clone(),
                        auto_sketch: should_sketch,
                        append_mode: false,
                    });
                }
            }
            let ids = (sp.trace_id, sp.span_id);
            (sp, ids, wi, pii_cnt)
        };

        let n_spans = spans.len();
        let mut out = Vec::with_capacity(n_spans);
        let mut prepared_spans = Vec::with_capacity(n_spans);
        let mut work_items = Vec::with_capacity(if is_stateless { 0 } else { n_spans });
        let mut local_pii_redactions = 0u64;

        // Avoid nested OS thread-spawn oversubscription when multiple concurrent streaming writers
        // are already saturating CPU cores; fan out only for large uncontended single-writer batches.
        let workers = if n_spans >= 128 && concurrent_writers <= 2 {
            std::thread::available_parallelism()
                .map(|p| p.get())
                .unwrap_or(4)
                .clamp(1, 8)
                .min(n_spans / 32)
        } else {
            1
        };
        if workers <= 1 {
            let mut batch_json_paths_used = 0usize;
            for sp in spans {
                let budget = MAX_BATCH_JSON_PATHS
                    .saturating_sub(batch_json_paths_used)
                    .min(MAX_SPAN_JSON_PATHS);
                let (psp, ids, wi, pii) = prep_one(sp, budget);
                local_pii_redactions += pii;
                if let Some(item) = wi {
                    batch_json_paths_used = batch_json_paths_used.saturating_add(item.json_paths.len());
                    work_items.push(item);
                }
                out.push(ids);
                prepared_spans.push(psp);
            }
        } else {
            let per_span_jp = (MAX_BATCH_JSON_PATHS / n_spans).clamp(8, MAX_SPAN_JSON_PATHS);
            let chunk_size = n_spans.div_ceil(workers);
            let mut slots: Vec<Vec<Span>> = Vec::with_capacity(workers);
            let mut it = spans.into_iter();
            loop {
                let c: Vec<Span> = it.by_ref().take(chunk_size).collect();
                if c.is_empty() {
                    break;
                }
                slots.push(c);
            }
            struct PrepChunkOut {
                spans: Vec<Span>,
                ids: Vec<(TraceId, SpanId)>,
                work_items: Vec<IndexWorkItem>,
                pii_redactions: u64,
            }
            let chunk_results: Vec<PrepChunkOut> = std::thread::scope(|s| {
                let handles: Vec<_> = slots
                    .into_iter()
                    .map(|chunk| {
                        s.spawn(move || {
                            let mut c_spans = Vec::with_capacity(chunk.len());
                            let mut c_ids = Vec::with_capacity(chunk.len());
                            let mut c_wis =
                                Vec::with_capacity(if is_stateless { 0 } else { chunk.len() });
                            let mut c_pii = 0u64;
                            for sp in chunk {
                                let (psp, ids, wi, pii) = prep_one(sp, per_span_jp);
                                c_pii += pii;
                                if let Some(item) = wi {
                                    c_wis.push(item);
                                }
                                c_ids.push(ids);
                                c_spans.push(psp);
                            }
                            PrepChunkOut {
                                spans: c_spans,
                                ids: c_ids,
                                work_items: c_wis,
                                pii_redactions: c_pii,
                            }
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().expect("span prep worker panicked"))
                    .collect()
            });
            for mut cr in chunk_results {
                local_pii_redactions += cr.pii_redactions;
                prepared_spans.append(&mut cr.spans);
                out.append(&mut cr.ids);
                work_items.append(&mut cr.work_items);
            }
        }

        // True Stateless S3 Server Mode: bypass local WAL and local disk memtable completely!
        if let Some(ref s3_eng) = self.stateless_s3 {
            // Preserve inline text payloads inside shredded `attributes` since stateless S3
            // micro-segments store `.tseg` + `.tidx` directly without local Merkle `.tpak` files.
            for sp in &mut prepared_spans {
                if !sp.output_text.is_empty() && !sp.attributes.contains_key("output_text") {
                    sp.attributes.insert(
                        "output_text".into(),
                        JsonValue::String(sp.output_text.clone()),
                    );
                }
                if !sp.tool_args.is_empty() && !sp.attributes.contains_key("tool_args") {
                    sp.attributes.insert(
                        "tool_args".into(),
                        JsonValue::String(sp.tool_args.clone()),
                    );
                }
                if !sp.tool_result.is_empty() && !sp.attributes.contains_key("tool_result") {
                    sp.attributes.insert(
                        "tool_result".into(),
                        JsonValue::String(sp.tool_result.clone()),
                    );
                }
            }
            s3_eng.ingest(prepared_spans.clone())?;
            self.mv_catalog.on_spans_ingested(&prepared_spans)?;
            if self
                .mv_catalog
                .list_mvs()
                .map(|mvs| !mvs.is_empty())
                .unwrap_or(false)
            {
                self.sync_stateless_catalog_state()?;
            }
            if let Ok(db) = self.inner.read() {
                db.ingests_total
                    .fetch_add(out.len() as u64, Ordering::Relaxed);
                db.data_generation.fetch_add(1, Ordering::Relaxed);
            }
            if self.streaming_alerts.has_active_rules() {
                for sp in &prepared_spans {
                    let ev = StreamingEvent::from_span(span_tenant_id(sp), sp);
                    let _ = self.streaming_alerts.evaluate_event(&ev);
                }
            }
            return Ok(out);
        }

        // Fast-path (~2 ns atomic check when empty!): capture full-payload streaming alert events
        // BEFORE Merkle offload clears inline text payloads so PII/secret and safety rules inspect
        // 100% of live span payloads, then evaluate non-blockingly AFTER durable commit!
        let alert_events: Option<Vec<StreamingEvent>> = if self.streaming_alerts.has_active_rules()
        {
            Some(
                prepared_spans
                    .iter()
                    .map(|sp| StreamingEvent::from_span(span_tenant_id(sp), sp))
                    .collect(),
            )
        } else {
            None
        };

        // Snapshot spans for incremental Materialized Views only when at least one spans MV exists,
        // and clone heavy raw payloads BEFORE Merkle offload ONLY if an MV actually inspects heavy
        // payloads (or references an attribute map >= ATTR_INTERN_MIN_BYTES that would be offloaded)!
        let has_spans_mvs = self.mv_catalog.has_spans_mvs();
        let mvs_need_payloads = has_spans_mvs
            && (self.mv_catalog.spans_mvs_need_payloads()
                || (self.mv_catalog.spans_mvs_need_attr_maps()
                    && prepared_spans.iter().any(|sp| {
                        ["attrs_string", "metadata", "resource_attrs"]
                            .iter()
                            .any(|k| match sp.attributes.get(*k) {
                                Some(JsonValue::String(s)) => s.len() >= ATTR_INTERN_MIN_BYTES,
                                Some(JsonValue::Object(m)) => m.len() >= 64,
                                Some(JsonValue::Array(a)) => a.len() >= 64,
                                _ => false,
                            })
                    })));
        let mut mv_spans: Option<Vec<Span>> = if mvs_need_payloads {
            Some(prepared_spans.clone())
        } else {
            None
        };

        // 100% lock-free parallel Merkle FastCDC + BLAKE3 + 4 MiB Solid-Block Zstd(3) + `encode_bin()`!
        // Zero-lock fast path: when no span carries Merkle payloads/large attributes, encode WAL
        // frames directly on this writer's core without acquiring `self.inner.read()` or spawning threads!
        let any_merkle_work = prepared_spans.iter().any(|sp| {
            !sp.input_messages.is_empty()
                || !sp.output_text.is_empty()
                || !sp.tool_args.is_empty()
                || !sp.tool_result.is_empty()
                || sp.attributes.iter().any(|(ak, av)| {
                    !ak.starts_with("__tdb_")
                        && match av {
                            JsonValue::String(s) => {
                                s.len() >= ATTR_INTERN_MIN_BYTES
                                    && !s.starts_with(ATTR_CDC_STR_PREFIX)
                                    && !s.starts_with(ATTR_CDC_JSON_PREFIX)
                            }
                            JsonValue::Object(_) | JsonValue::Array(_) => true,
                            _ => false,
                        }
                })
        });
        let pre_merkle = if !any_merkle_work {
            let encoded_bins: Vec<Vec<u8>> = prepared_spans.iter().map(|s| s.encode_bin()).collect();
            if has_spans_mvs && mv_spans.is_none() {
                mv_spans = Some(prepared_spans.clone());
            }
            Some(crate::storage::merkle_dag::PreparedMerkleBatch {
                solid_blocks: Vec::new(),
                passthrough_chunks: Vec::new(),
                dag_nodes: Vec::new(),
                encoded_bins,
                logical_bytes_delta: 0,
                msg_refs_delta: 0,
                deduped_msg_refs_delta: 0,
            })
        } else {
            let merkle_prep_cfg = {
                let db = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if db.merkle.use_solid_blocks() {
                    Some((db.merkle.read_handle(), db.merkle.solid_zstd_level()))
                } else {
                    None
                }
            };
            if let Some((read_handle, zstd_level)) = merkle_prep_cfg {
                let kr = read_handle.key_ring_clone();
                let batch = if concurrent_writers >= 2 || prepared_spans.len() < 16 {
                    prepare_spans_merkle_inline(
                        &mut prepared_spans,
                        &read_handle,
                        zstd_level,
                        kr.as_ref(),
                        ATTR_INTERN_MIN_BYTES,
                        ATTR_CDC_STR_PREFIX,
                        ATTR_CDC_JSON_PREFIX,
                    )?
                } else {
                    crate::storage::merkle_dag::prepare_spans_merkle_parallel(
                        &mut prepared_spans,
                        &read_handle,
                        zstd_level,
                        kr.as_ref(),
                        ATTR_INTERN_MIN_BYTES,
                        ATTR_CDC_STR_PREFIX,
                        ATTR_CDC_JSON_PREFIX,
                    )?
                };
                if has_spans_mvs && mv_spans.is_none() {
                    // Payloads are now 72-byte Merkle refs -> cloning metadata-only spans is ~100× smaller!
                    mv_spans = Some(prepared_spans.clone());
                }
                Some(batch)
            } else {
                if has_spans_mvs && mv_spans.is_none() {
                    mv_spans = Some(prepared_spans.clone());
                }
                None
            }
        };

        let req_has_lww_attrs = !already_lww_reconciled
            && prepared_spans.iter().any(|sp| {
                sp.attributes.contains_key("_version")
                    || sp.attributes.contains_key("_peerdb_version")
                    || sp.attributes.contains_key("is_deleted")
                    || sp.attributes.contains_key("_peerdb_is_deleted")
            });

        // Capture `(tenant_id, context_dag_head)` ownership pairs on the fast `pre_merkle` path
        // BEFORE `prepared_spans` is moved into `local_prepared_batch` (RT4-P0-1).
        let mut dag_owner_pairs: Vec<(String, Hash256)> = prepared_spans
            .iter()
            .filter_map(|sp| {
                sp.context_dag_head
                    .map(|h| (span_tenant_id(sp).to_string(), h))
            })
            .collect();

        // Pre-partition spans into `StripedSpanMemTable` buckets completely OFF-LOCK on this
        // writer's own core whenever solid-block prep succeeded and no span CDC triggers are active!
        let span_count = prepared_spans.len();
        let (local_prepared_batch, fallback_spans) =
            if let Some(ref pm) = pre_merkle
                && !self.has_span_triggers.load(Ordering::Acquire)
            {
                let per_span_lens: Vec<usize> = pm.encoded_bins.iter().map(|b| b.len()).collect();
                let approx_wal_bytes: usize = per_span_lens.iter().sum();
                let batch = self.span_memtable.prepare_batch(
                    prepared_spans,
                    Some(&per_span_lens),
                    approx_wal_bytes,
                );
                (Some(batch), None)
            } else {
                (None, Some(prepared_spans))
            };

        // Phase 2: Acquire SHARED `memtable_flush_gate.read()` (zero contention among writers!),
        // coalesce WAL + Merkle durability through Leader-Follower Group Commit, then append each
        // writer's batch into `StripedSpanMemTable` IN PARALLEL off `DbInner::write()`!
        let flush_read_guard = self
            .memtable_flush_gate
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let done: GroupCommitDone = Arc::new((Mutex::new(None), std::sync::Condvar::new()));
        let req = GroupCommitReq {
            fallback_spans,
            span_count,
            pre_merkle,
            work_items,
            pii_redactions: local_pii_redactions,
            has_lww_attrs: req_has_lww_attrs,
            already_lww_reconciled,
            done: done.clone(),
        };

        let is_leader = {
            let mut st = self
                .group_commit
                .state
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            st.pending.push_back(req);
            if !st.leader_active {
                st.leader_active = true;
                true
            } else {
                false
            }
        };

        if is_leader {
            // Panic-safe RAII guards ensure `leader_active` NEVER stays stuck true AND neither
            // queued nor already-dequeued followers can ever be stranded if an unexpected panic occurs!
            struct LeaderGuard<'a> {
                queue: &'a GroupCommitQueue,
                disarmed: bool,
            }
            impl Drop for LeaderGuard<'_> {
                fn drop(&mut self) {
                    if self.disarmed {
                        return;
                    }
                    if let Ok(mut st) = self.queue.state.lock() {
                        st.leader_active = false;
                        while let Some(r) = st.pending.pop_front() {
                            let (m, cv) = &*r.done;
                            if let Ok(mut slot) = m.lock() {
                                *slot = Some(Err("group commit leader aborted".into()));
                                cv.notify_one();
                            }
                        }
                    }
                }
            }
            struct BatchGuard(Vec<GroupCommitReq>);
            impl Drop for BatchGuard {
                fn drop(&mut self) {
                    for r in self.0.drain(..) {
                        let (m, cv) = &*r.done;
                        if let Ok(mut slot) = m.lock()
                            && slot.is_none()
                        {
                            *slot = Some(Err("group commit batch aborted".into()));
                            cv.notify_one();
                        }
                    }
                }
            }
            let mut leader_guard = LeaderGuard {
                queue: &self.group_commit,
                disarmed: false,
            };

            loop {
                // Drain up to 64 concurrent writers (or 4,096 spans) into ONE single WAL batch!
                let mut batch_guard = BatchGuard(Vec::with_capacity(16));
                let mut total_spans = 0usize;
                {
                    let mut st = self
                        .group_commit
                        .state
                        .lock()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    while let Some(next) = st.pending.pop_front() {
                        total_spans += next.span_count;
                        batch_guard.0.push(next);
                        if batch_guard.0.len() >= 64 || total_spans >= 4_096 {
                            break;
                        }
                    }
                    if batch_guard.0.is_empty() {
                        st.leader_active = false;
                        leader_guard.disarmed = true;
                        break;
                    }
                }

                let writers_in_batch = batch_guard.0.len() as u64;
                let commit_res =
                    self.commit_group_batch(&mut batch_guard.0, flags.async_secondary_indexing);
                self.group_commit
                    .batches_committed
                    .fetch_add(1, Ordering::Relaxed);
                self.group_commit
                    .writers_coalesced
                    .fetch_add(writers_in_batch, Ordering::Relaxed);

                match commit_res {
                    Ok(acks) => {
                        for (r, ack) in batch_guard.0.drain(..).zip(acks) {
                            let (m, cv) = &*r.done;
                            if let Ok(mut slot) = m.lock() {
                                *slot = Some(Ok(ack));
                                cv.notify_one();
                            }
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        for r in batch_guard.0.drain(..) {
                            let (m, cv) = &*r.done;
                            if let Ok(mut slot) = m.lock() {
                                *slot = Some(Err(msg.clone()));
                                cv.notify_one();
                            }
                        }
                    }
                }
            }
        }

        // Wait (instant return for leader; Condvar wakeup for followers) until WAL commit finished!
        let ack = {
            let (m, cv) = &*done;
            let mut slot = m.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            while slot.is_none() {
                slot = cv.wait(slot).map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            }
            match slot.take().unwrap() {
                Ok(a) => a,
                Err(msg) => return Err(DbError::Storage(msg)),
            }
        };

        // Phase 3 (PARALLEL LOCK-STRIPED MEMTABLE APPEND — ZERO `DbInner::write()` HELD!):
        // All coalesced writers insert their spans into `StripedSpanMemTable` concurrently across
        // disjoint `trace_id` stripes while queries execute in parallel!
        // Bracketing with `self.data_generation` strictly inside `in_flight_inserts` guarantees
        // 100% linearizable read-your-own-writes and monotonic query-cache invalidation!
        if let Some(prep_batch) = local_prepared_batch {
            self.span_memtable.insert_prepared_batch_with_epoch(
                prep_batch,
                ack.min_lsn,
                ack.max_lsn,
                Some(&self.data_generation),
            );
        } else if let Some(fb_spans) = ack.fallback_spans {
            for sp in &fb_spans {
                if let Some(h) = sp.context_dag_head {
                    dag_owner_pairs.push((span_tenant_id(sp).to_string(), h));
                }
            }
            self.span_memtable.insert_batch_with_epoch(
                fb_spans,
                ack.min_lsn,
                ack.max_lsn,
                ack.approx_bytes,
                &self.data_generation,
            );
        } else {
            self.data_generation.fetch_add(1, Ordering::SeqCst);
        }

        if !dag_owner_pairs.is_empty() {
            let mh_opt = self.inner.read().ok().map(|db| db.merkle.read_handle());
            if let Some(mh) = mh_opt {
                self.record_dag_chain_owners(&mh, &dag_owner_pairs);
            }
        }

        // Feed incremental Materialized Views strictly AFTER dropping `self.inner` (leaf lock
        // invariant!) and strictly BEFORE releasing `memtable_flush_gate.read()` so no concurrent
        // flush can prune the main WAL ahead of MV persistence!
        if let Some(mv_feed) = mv_spans {
            self.mv_catalog
                .on_spans_ingested_with_sync(&mv_feed, false)?;
        }

        // Release shared flush barrier BEFORE checking flush thresholds!
        drop(flush_read_guard);

        // Non-blocking inline Streaming Continuous Alerts evaluation (zero DB locks held!).
        if let Some(ref events) = alert_events {
            let _ = self.streaming_alerts.evaluate_batch(events);
        }

        // O(1) lock-free atomic flush-threshold check!
        if self
            .span_memtable
            .should_flush(self.flush_rows_threshold, self.flush_bytes_threshold)
        {
            self.maybe_auto_flush_memtable()?;
        }

        Ok(out)
    }

    /// Expose live WAL Group Commit telemetry (`batches_committed`, `writers_coalesced`).
    pub fn group_commit_stats(&self) -> (u64, u64) {
        (
            self.group_commit.batches_committed.load(Ordering::Relaxed),
            self.group_commit.writers_coalesced.load(Ordering::Relaxed),
        )
    }

    fn commit_group_batch(
        &self,
        reqs: &mut [GroupCommitReq],
        async_idx: bool,
    ) -> Result<Vec<GroupCommitAck>> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let total_spans: usize = reqs.iter().map(|r| r.span_count).sum();
        let mut encoded_bins: Vec<Vec<u8>> = Vec::with_capacity(total_spans);
        let mut all_work_items: Vec<IndexWorkItem> = Vec::with_capacity(total_spans);
        let mut pending_cdc: Vec<(String, String)> = Vec::new();
        let mut merkle_touched = false;
        let mut per_req_meta: Vec<(usize, usize, Option<Vec<Span>>)> =
            Vec::with_capacity(reqs.len());

        let mut mark_lww_unreconciled = false;
        let has_fallback_req = reqs.iter().any(|r| r.pre_merkle.is_none());
        if has_fallback_req {
            db.merkle.begin_solid_batch();
        }
        let prep_res: Result<()> = (|| {
            for req in reqs.iter_mut() {
                db.pii_redactions_total += req.pii_redactions;
                all_work_items.append(&mut req.work_items);
                if req.has_lww_attrs {
                    mark_lww_unreconciled = true;
                }
                let check_unreconciled_lww = !req.already_lww_reconciled;
                if let Some(pre) = req.pre_merkle.take() {
                    if !pre.solid_blocks.is_empty()
                        || !pre.passthrough_chunks.is_empty()
                        || !pre.dag_nodes.is_empty()
                    {
                        merkle_touched = true;
                    }
                    db.merkle.commit_precompressed_solid_blocks(
                        pre.solid_blocks,
                        pre.logical_bytes_delta,
                        pre.msg_refs_delta,
                        pre.deduped_msg_refs_delta,
                    )?;
                    db.merkle.commit_passthrough_chunks(pre.passthrough_chunks)?;
                    db.merkle.commit_prepared_dag_nodes(pre.dag_nodes)?;
                    let req_bytes: usize = pre.encoded_bins.iter().map(|b| b.len()).sum();
                    let req_count = pre.encoded_bins.len();
                    let fb_out = if let Some(fb_spans) = req.fallback_spans.take() {
                        if !db.cached_triggers.is_empty() {
                            for sp in &fb_spans {
                                for trig in &db.cached_triggers {
                                    if trig.table_name == "spans" {
                                        let matched =
                                            match trig.field_name.to_ascii_lowercase().as_str() {
                                                "status" => sp
                                                    .status
                                                    .as_str()
                                                    .eq_ignore_ascii_case(&trig.expected_value),
                                                "kind" => sp
                                                    .kind
                                                    .as_str()
                                                    .eq_ignore_ascii_case(&trig.expected_value),
                                                "model" => sp.model == trig.expected_value,
                                                "tool_name" => sp.tool_name == trig.expected_value,
                                                "user_id" => sp.user_id == trig.expected_value,
                                                _ => false,
                                            };
                                        if matched {
                                            pending_cdc.push((
                                                trig.notify_channel.clone(),
                                                format!(
                                                    r#"{{"trigger":"{}","trace_id":"{}","span_id":"{}","status":"{}","tool":"{}"}}"#,
                                                    trig.trigger_name,
                                                    sp.trace_id.to_hex(),
                                                    sp.span_id.to_hex(),
                                                    sp.status.as_str(),
                                                    sp.tool_name
                                                ),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        Some(fb_spans)
                    } else {
                        None
                    };
                    encoded_bins.extend(pre.encoded_bins);
                    per_req_meta.push((req_count, req_bytes, fb_out));
                    continue;
                }

                let raw_spans = req.fallback_spans.take().unwrap_or_default();
                let mut transformed: Vec<Span> = Vec::with_capacity(raw_spans.len());
                let mut req_bytes = 0usize;
                for mut sp in raw_spans {
                    if check_unreconciled_lww
                        && !mark_lww_unreconciled
                        && (sp.attributes.contains_key("_version")
                            || sp.attributes.contains_key("_peerdb_version")
                            || sp.attributes.contains_key("is_deleted")
                            || sp.attributes.contains_key("_peerdb_is_deleted"))
                    {
                        mark_lww_unreconciled = true;
                    }
                    // Merkle-DAG Prefix Deduplication & Content-Addressed Blob Interning (zero per-message fsync!)
                    if !sp.input_messages.is_empty() {
                        let (head, depth) = db.merkle.intern_messages(&sp.input_messages)?;
                        sp.context_dag_head = head;
                        sp.context_depth = depth;
                        merkle_touched = true;
                    }
                    if !sp.output_text.is_empty() {
                        sp.output_blob_ref = Some(db.merkle.intern_blob(sp.output_text.as_bytes())?);
                        merkle_touched = true;
                    }
                    if !sp.tool_args.is_empty() {
                        sp.tool_args_ref = Some(db.merkle.intern_blob(sp.tool_args.as_bytes())?);
                        merkle_touched = true;
                    }
                    if !sp.tool_result.is_empty() {
                        sp.tool_result_ref = Some(db.merkle.intern_blob(sp.tool_result.as_bytes())?);
                        merkle_touched = true;
                    }

                    for (ak, av) in sp.attributes.iter_mut() {
                        if ak.starts_with("__tdb_") {
                            continue;
                        }
                        match av {
                            JsonValue::String(s)
                                if s.len() >= ATTR_INTERN_MIN_BYTES
                                    && !s.starts_with(ATTR_CDC_STR_PREFIX)
                                    && !s.starts_with(ATTR_CDC_JSON_PREFIX) =>
                            {
                                let info = db.merkle.put_blob_fastcdc_large(s.as_bytes())?;
                                *av = JsonValue::String(format!(
                                    "{ATTR_CDC_STR_PREFIX}{}",
                                    info.blob_hash.to_hex()
                                ));
                                merkle_touched = true;
                            }
                            JsonValue::Object(_) | JsonValue::Array(_) => {
                                let raw = av.to_canonical_string();
                                if raw.len() >= ATTR_INTERN_MIN_BYTES {
                                    let info = db.merkle.put_blob_fastcdc_large(raw.as_bytes())?;
                                    *av = JsonValue::String(format!(
                                        "{ATTR_CDC_JSON_PREFIX}{}",
                                        info.blob_hash.to_hex()
                                    ));
                                    merkle_touched = true;
                                }
                            }
                            _ => {}
                        }
                    }

                    sp.input_messages.clear();
                    sp.output_text.clear();
                    sp.tool_args.clear();
                    sp.tool_result.clear();

                    // Stage cached in-memory CDC triggers (published ONLY AFTER Merkle + WAL commit!)
                    if !db.cached_triggers.is_empty() {
                        for trig in &db.cached_triggers {
                            if trig.table_name == "spans" {
                                let matched = match trig.field_name.to_ascii_lowercase().as_str() {
                                    "status" => sp
                                        .status
                                        .as_str()
                                        .eq_ignore_ascii_case(&trig.expected_value),
                                    "kind" => sp
                                        .kind
                                        .as_str()
                                        .eq_ignore_ascii_case(&trig.expected_value),
                                    "model" => sp.model == trig.expected_value,
                                    "tool_name" => sp.tool_name == trig.expected_value,
                                    "user_id" => sp.user_id == trig.expected_value,
                                    _ => false,
                                };
                                if matched {
                                    pending_cdc.push((
                                        trig.notify_channel.clone(),
                                        format!(
                                            r#"{{"trigger":"{}","trace_id":"{}","span_id":"{}","status":"{}","tool":"{}"}}"#,
                                            trig.trigger_name,
                                            sp.trace_id.to_hex(),
                                            sp.span_id.to_hex(),
                                            sp.status.as_str(),
                                            sp.tool_name
                                        ),
                                    ));
                                }
                            }
                        }
                    }

                    let enc = sp.encode_bin();
                    req_bytes = req_bytes.saturating_add(enc.len());
                    encoded_bins.push(enc);
                    transformed.push(sp);
                }
                let req_count = transformed.len();
                per_req_meta.push((req_count, req_bytes, Some(transformed)));
            }
            Ok(())
        })();
        if has_fallback_req {
            let end_res = db.merkle.end_solid_batch();
            prep_res?;
            end_res?;
        } else {
            prep_res?;
        }

        // Crash-safety ordering (P1-1): whenever WAL will fsync or rotate (Always OR EveryN!),
        // fsync any prior or current dirty local Merkle packfile + dag_log strictly BEFORE WAL append
        // (ZERO S3 network I/O under `self.inner.write()` — remote `.tpak` uploads run off-lock!).
        let approx_wal_bytes: usize = encoded_bins.iter().map(|b| b.len()).sum();
        let merkle_must_sync = db
            .wal
            .will_sync_on_batch(encoded_bins.len(), approx_wal_bytes);
        if merkle_touched || merkle_must_sync {
            db.merkle.flush_local_batch(merkle_must_sync)?;
        }

        // Single group-commit WAL write syscall + single fsync for ALL coalesced concurrent writers!
        let (batch_min_lsn, _batch_max_lsn) = db
            .wal
            .append_batch(WalRecordType::Span, &encoded_bins)
            .inspect_err(|_| {
                db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
            })?;

        // Publish CDC events ONLY AFTER Merkle + WAL commit succeeded (P1-5)!
        for (ch, payload) in pending_cdc {
            db.event_bus.publish(&ch, payload);
        }

        if mark_lww_unreconciled && !db.lww_read_dedup_needed.swap(true, Ordering::Release) {
            let _ = fs::write(&db.lww_unreconciled_path, b"1");
        }
        let n_ingested = encoded_bins.len() as u64;
        db.ingests_total.fetch_add(n_ingested, Ordering::Relaxed);

        if async_idx {
            db.indexer.enqueue(all_work_items);
        } else if let Ok(mut idx) = db.indexes.write() {
            apply_index_work_items(&mut idx, all_work_items);
        }
        // Release `self.inner.write()` IMMEDIATELY — memtable insertion runs in parallel across
        // all 16 stripes on each writer's own thread!
        drop(db);

        let mut acks = Vec::with_capacity(per_req_meta.len());
        let mut cur_lsn = batch_min_lsn;
        for (req_count, req_bytes, fb_out) in per_req_meta {
            let (r_min, r_max) = if req_count > 0 {
                let end = cur_lsn + (req_count as u64) - 1;
                let pair = (cur_lsn, end);
                cur_lsn = end + 1;
                pair
            } else {
                (u64::MAX, 0)
            };
            acks.push(GroupCommitAck {
                min_lsn: r_min,
                max_lsn: r_max,
                approx_bytes: req_bytes,
                fallback_spans: fb_out,
            });
        }
        Ok(acks)
    }

    /// Coordinate automatic background or synchronous memtable flush once `StripedSpanMemTable`
    /// crosses `span_memtable_flush_rows` or `span_memtable_flush_bytes`.
    ///
    /// Acquires locks strictly in global hierarchy order:
    /// `memtable_flush_gate.write()` -> `self.inner.write()` -> `span_memtable.drain_for_flush()`,
    /// dropping both locks BEFORE spawning the off-lock `.tseg` + `.tidx` writer thread so all
    /// concurrent writers immediately resume appending into fresh empty stripes!
    fn maybe_auto_flush_memtable(&self) -> Result<()> {
        if self
            .auto_flush_in_progress
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Another writer is already coordinating auto-flush; apply smooth backpressure ONLY if
            // active memtable exceeds 2x the configured threshold to bound RAM under bursts.
            let rows = self.span_memtable.active_len();
            let bytes = self.span_memtable.active_bytes();
            if rows >= self.flush_rows_threshold.saturating_mul(2)
                || bytes >= self.flush_bytes_threshold.saturating_mul(2)
            {
                self.wait_bg_flush_done()?;
            }
            return Ok(());
        }

        struct AutoFlushGuard<'a>(&'a AtomicBool);
        impl Drop for AutoFlushGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _auto_guard = AutoFlushGuard(&self.auto_flush_in_progress);

        struct BgFlushJob {
            spans: Arc<Vec<Arc<Span>>>,
            min_lsn: u64,
            max_lsn: u64,
            target_lsn: u64,
            seg_id: u64,
            allow_mmap: bool,
            seg_dir: PathBuf,
            key_ring: Option<KeyRing>,
            merkle_handle: crate::storage::merkle_dag::MerkleReadHandle,
            has_mvs: bool,
        }

        for _attempt in 0..2 {
            if !self
                .span_memtable
                .should_flush(self.flush_rows_threshold, self.flush_bytes_threshold)
            {
                return Ok(());
            }

            let mut need_offlock_auto_flush = false;
            let mut deferred_mv_prune_lsn: Option<u64> = None;
            let mut bg_flush_job: Option<BgFlushJob> = None;
            let mut need_wait_bg_backpressure = false;
            let has_spans_mvs = self.mv_catalog.has_spans_mvs();

            {
                let _flush_write_guard = self
                    .memtable_flush_gate
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let mut db = self
                    .inner
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

                if !db.span_memtable.should_flush(
                    db.config.span_memtable_flush_rows,
                    db.config.span_memtable_flush_bytes,
                ) {
                    return Ok(());
                }

                if db.config.object_store_primary && db.cold_store.is_some() {
                    need_offlock_auto_flush = true;
                } else {
                    let use_bg_flush = db.span_memtable.active_len() >= 1_024
                        || db.span_memtable.active_bytes() >= 8 * 1024 * 1024;
                    let (bg_m, _) = &*self.bg_flush_state;
                    let can_launch_bg = use_bg_flush
                        && bg_m
                            .lock()
                            .map(|mut st| {
                                if !st.in_flight && db.span_memtable.flushing_is_empty() {
                                    st.in_flight = true;
                                    true
                                } else {
                                    false
                                }
                            })
                            .unwrap_or(false);

                    if can_launch_bg {
                        let needs_affinity_split = db.span_memtable.needs_affinity_split();
                        if !needs_affinity_split {
                            if let Err(e) = db.merkle.sync_local_only() {
                                if let Ok(mut st) = bg_m.lock() {
                                    st.in_flight = false;
                                    self.bg_flush_state.1.notify_all();
                                }
                                return Err(e);
                            }
                            // Flush `eval_lsm` (RBAC roles, RLS policies, scores, memories, triggers)
                            // strictly BEFORE capturing `target_lsn = db.wal.last_lsn()` so background
                            // WAL pruning can NEVER discard unflushed `eval_lsm` records!
                            if let Err(e) = db.eval_lsm.flush() {
                                db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut st) = bg_m.lock() {
                                    st.in_flight = false;
                                    self.bg_flush_state.1.notify_all();
                                }
                                return Err(e);
                            }
                            if let Some(drained) = db.span_memtable.drain_for_flush() {
                                let target_lsn = db.wal.last_lsn();
                                let (seg_id, allow_mmap) =
                                    db.columnar.reserve_offlock_flush_slot();
                                db.data_generation.fetch_add(1, Ordering::Release);
                                bg_flush_job = Some(BgFlushJob {
                                    spans: drained.spans,
                                    min_lsn: drained.min_lsn,
                                    max_lsn: drained.max_lsn,
                                    target_lsn,
                                    seg_id,
                                    allow_mmap,
                                    seg_dir: db.columnar.dir().to_path_buf(),
                                    key_ring: db.columnar.key_ring_clone(),
                                    merkle_handle: db.merkle.read_handle(),
                                    has_mvs: has_spans_mvs,
                                });
                            } else if let Ok(mut st) = bg_m.lock() {
                                st.in_flight = false;
                                self.bg_flush_state.1.notify_all();
                            }
                        } else {
                            if let Ok(mut st) = bg_m.lock() {
                                st.in_flight = false;
                                self.bg_flush_state.1.notify_all();
                            }
                            let (target_lsn, lsm_flushed) =
                                flush_local_data_inner(&mut db, false).inspect_err(|_| {
                                    db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                                })?;
                            if target_lsn > 0 && (db.columnar.flushed_lsn > 0 || lsm_flushed) {
                                if has_spans_mvs {
                                    deferred_mv_prune_lsn = Some(target_lsn);
                                } else {
                                    let _ = db
                                        .wal
                                        .checkpoint_and_prune(target_lsn)
                                        .inspect_err(|_| {
                                            db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                                        })?;
                                }
                            }
                            db.data_generation.fetch_add(1, Ordering::Release);
                        }
                    } else if use_bg_flush {
                        need_wait_bg_backpressure = true;
                    } else {
                        let (target_lsn, lsm_flushed) =
                            flush_local_data_inner(&mut db, false).inspect_err(|_| {
                                db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                            })?;
                        if target_lsn > 0 && (db.columnar.flushed_lsn > 0 || lsm_flushed) {
                            if has_spans_mvs {
                                deferred_mv_prune_lsn = Some(target_lsn);
                            } else {
                                let _ = db
                                    .wal
                                    .checkpoint_and_prune(target_lsn)
                                    .inspect_err(|_| {
                                        db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                                    })?;
                            }
                        }
                        db.data_generation.fetch_add(1, Ordering::Release);
                    }
                }
            }

            if let Some(prune_lsn) = deferred_mv_prune_lsn {
                self.mv_catalog.sync_all_wals()?;
                let _ = fs::write(&self.mv_watermark_path, prune_lsn.to_string());
                let mut db = self
                    .inner
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let _ = db
                    .wal
                    .checkpoint_and_prune(prune_lsn)
                    .inspect_err(|_| {
                        db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                    })?;
            }

            if let Some(job) = bg_flush_job {
                let inner_arc = self.inner.clone();
                let mv_cat_arc = self.mv_catalog.clone();
                let mv_wm_path = self.mv_watermark_path.clone();
                let bg_state = self.bg_flush_state.clone();
                let spawn_res = std::thread::Builder::new()
                    .name(format!("tdb-bg-flush-{}", job.seg_id))
                    .spawn(move || {
                        struct BgResetGuard(Arc<(Mutex<BgFlushState>, std::sync::Condvar)>);
                        impl Drop for BgResetGuard {
                            fn drop(&mut self) {
                                if let Ok(mut st) = self.0.0.lock() {
                                    st.in_flight = false;
                                    self.0.1.notify_all();
                                }
                            }
                        }
                        let _reset_guard = BgResetGuard(bg_state.clone());

                        let owned_spans: Vec<Span> =
                            job.spans.iter().map(|s| (**s).clone()).collect();
                        let write_res =
                            crate::storage::columnar_seg::ColumnarSegment::write_with_options_handle(
                                &job.seg_dir,
                                job.seg_id,
                                job.min_lsn,
                                job.max_lsn,
                                &owned_spans,
                                job.key_ring,
                                Some(&job.merkle_handle),
                                job.allow_mmap,
                            );
                        let seg = match write_res {
                            Ok(s) => s,
                            Err(e) => {
                                if let Ok(db) = inner_arc.write() {
                                    db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                                    db.span_memtable.restore_flushing_to_active();
                                    db.data_generation.fetch_add(1, Ordering::Release);
                                }
                                if let Ok(mut st) = bg_state.0.lock() {
                                    st.last_error = Some(e.to_string());
                                }
                                return;
                            }
                        };

                        // Sync MV WALs OFF-LOCK strictly BEFORE pruning the main WAL!
                        let mv_sync_ok = if job.has_mvs {
                            match mv_cat_arc.sync_all_wals() {
                                Ok(()) => {
                                    let _ = fs::write(&mv_wm_path, job.target_lsn.to_string());
                                    true
                                }
                                Err(_) => false,
                            }
                        } else {
                            true
                        };

                        if let Ok(mut db) = inner_arc.write() {
                            match db.columnar.commit_prebuilt_segment(seg, job.max_lsn) {
                                Ok(arc_seg) => {
                                    if let Some(fname) =
                                        arc_seg.path.file_name().and_then(|n| n.to_str())
                                    {
                                        db.tier_manager.register_hot_segment(
                                            arc_seg.zonemap.segment_id,
                                            fname.to_string(),
                                            arc_seg.zonemap.min_start_ns,
                                            arc_seg.zonemap.max_start_ns,
                                            arc_seg.file_size_bytes,
                                            arc_seg.zonemap.row_count,
                                        );
                                        let _ = db.tier_manager.save();
                                    }
                                    db.span_memtable.clear_flushing();
                                    if job.target_lsn > 0 && mv_sync_ok {
                                        let _ = db.wal.checkpoint_and_prune(job.target_lsn);
                                    }
                                    db.data_generation.fetch_add(1, Ordering::Release);
                                }
                                Err(e) => {
                                    db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                                    db.span_memtable.restore_flushing_to_active();
                                    db.data_generation.fetch_add(1, Ordering::Release);
                                    if let Ok(mut st) = bg_state.0.lock() {
                                        st.last_error = Some(e.to_string());
                                    }
                                }
                            }
                        }
                    });
                if let Err(e) = spawn_res {
                    if let Ok(db) = self.inner.write() {
                        db.span_memtable.restore_flushing_to_active();
                        db.data_generation.fetch_add(1, Ordering::Release);
                    }
                    if let Ok(mut st) = self.bg_flush_state.0.lock() {
                        st.in_flight = false;
                        self.bg_flush_state.1.notify_all();
                    }
                    return Err(DbError::Storage(format!(
                        "spawn bg flush thread failed: {e}"
                    )));
                }
                return Ok(());
            }

            if need_offlock_auto_flush {
                self.flush_with_mode(false)?;
                return Ok(());
            }

            if need_wait_bg_backpressure {
                self.wait_bg_flush_done()?;
                continue;
            }
            return Ok(());
        }
        Ok(())
    }

    /// Block off-lock until any in-flight background immutable memtable flush finishes cleanly.
    pub(crate) fn wait_bg_flush_done(&self) -> Result<()> {
        let (m, cv) = &*self.bg_flush_state;
        let mut st = m.lock().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        while st.in_flight {
            st = cv
                .wait(st)
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        }
        if let Some(err) = st.last_error.take() {
            return Err(DbError::Storage(format!("background flush failed: {err}")));
        }
        Ok(())
    }

    /// Wait off-lock for any in-flight background immutable memtable flush to finish and acquire
    /// `(memtable_flush_gate.write(), inner.write())` in strict global lock order
    /// (`memtable_flush_gate -> self.inner -> span_memtable -> bg_flush_state`), re-verifying
    /// quiescence (`flushing_is_empty() && !bg_flush_state.in_flight`) under both locks to close
    /// any TOCTOU window with concurrent `maybe_auto_flush_memtable()`.
    pub(crate) fn quiesce_bg_flush_and_lock_write(
        &self,
    ) -> Result<(
        std::sync::RwLockWriteGuard<'_, ()>,
        std::sync::RwLockWriteGuard<'_, DbInner>,
    )> {
        loop {
            self.wait_bg_flush_done()?;
            let flush_guard = self
                .memtable_flush_gate
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let flushing_empty = db.span_memtable.flushing_is_empty();
            let (in_flight, bg_err) = {
                let mut st = self
                    .bg_flush_state
                    .0
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                let err = if !st.in_flight {
                    st.last_error.take()
                } else {
                    None
                };
                (st.in_flight, err)
            };
            if let Some(err) = bg_err {
                return Err(DbError::Storage(format!("background flush failed: {err}")));
            }
            if flushing_empty && !in_flight {
                return Ok((flush_guard, db));
            }
            if !in_flight && !flushing_empty {
                // Only reachable if a background flush worker panicked before committing or
                // restoring `flushing`: recover spans back to active so callers never livelock.
                db.span_memtable.restore_flushing_to_active();
                db.data_generation.fetch_add(1, Ordering::Release);
                return Ok((flush_guard, db));
            }
            drop(db);
            drop(flush_guard);
        }
    }

    /// Enforce tenant write-scope isolation for `spans` against `role`'s RLS equality policies on
    /// `spans`/`*`:
    /// - `role == None` or superuser -> `Ok(())`.
    /// - Unknown role -> `Err(DbError::PermissionDenied(...))` (fail-closed).
    /// - If any span ALREADY sets a tenant-scoped field/attribute (e.g. `project_id`, `org_id`,
    ///   `workspace_id`, `user_id`, etc.) to a value DIFFERENT from the role's RLS policy ->
    ///   atomically rejects the entire batch with `DbError::PermissionDenied("cross-tenant span write rejected: ...")`!
    /// - If the tenant field/attribute is omitted/empty/null -> auto-stamps the caller's policy value!
    pub fn validate_span_write_scope(&self, spans: &mut [Span], role: Option<&str>) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!(
                "cross-tenant span write rejected: unknown role '{role_name}'"
            ))
        })?;
        if role_info.is_superuser {
            return Ok(());
        }
        let span_policies: Vec<&RlsPolicy> = role_info
            .rls_policies
            .iter()
            .filter(|p| {
                matches!(
                    p.table_name.as_str(),
                    "*" | "spans" | "observations" | "tracer_observation_span"
                )
            })
            .collect();
        if span_policies.is_empty() {
            return Ok(());
        }

        // Pass 1 (read-only atomic check): reject BEFORE mutating any span if ANY span violates scope!
        for sp in spans.iter() {
            for pol in &span_policies {
                let col = pol.filter_column.trim().to_ascii_lowercase();
                let expected = pol.filter_value.as_str();
                if let Some(actual) = extract_span_write_scope_value(sp, &pol.filter_column, &col)
                    && actual != expected
                {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant span write rejected: {}='{}' violates policy '{}={}' for role '{}'",
                        pol.filter_column, actual, pol.filter_column, expected, role_info.role_name
                    )));
                }
            }
        }

        // Pass 2: auto-stamp any omitted/empty tenant-scoped field or attribute!
        for sp in spans.iter_mut() {
            for pol in &span_policies {
                let col = pol.filter_column.trim().to_ascii_lowercase();
                let expected = pol.filter_value.as_str();
                stamp_span_write_scope_value(sp, &pol.filter_column, &col, expected)?;
            }
        }
        Ok(())
    }

    /// Role-enforced span ingest: verifies RBAC write privilege & table grant on `spans`, runs
    /// `validate_span_write_scope` (rejecting cross-tenant writes & auto-stamping missing tenant tags),
    /// and ingests the validated batch atomically!
    pub fn ingest_spans_as_role(&self, mut spans: Vec<Span>, role: Option<&str>) -> Result<usize> {
        if let Some(role_name) = role {
            let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "write denied: unknown role '{role_name}'"
                ))
            })?;
            if !(role_info.is_superuser || role_info.can_admin || role_info.can_write) {
                return Err(DbError::PermissionDenied(format!(
                    "role '{}' lacks WRITE privilege on spans",
                    role_info.role_name
                )));
            }
            if !role_info.is_superuser
                && !role_info.can_admin
                && !role_info.allowed_tables.is_empty()
                && !role_info.allowed_tables.contains("*")
                && !role_info.allowed_tables.contains("spans")
                && !role_info.allowed_tables.contains("observations")
            {
                return Err(DbError::PermissionDenied(format!(
                    "role '{}' is not granted access to table 'spans'",
                    role_info.role_name
                )));
            }
        }
        self.validate_span_write_scope(&mut spans, role)?;
        let ids = self.ingest_spans(spans)?;
        Ok(ids.len())
    }

    pub fn ingest_otlp_json(&self, body: &str) -> Result<usize> {
        let spans = parse_otlp_json(body)?;
        let n = spans.len();
        self.ingest_spans(spans)?;
        Ok(n)
    }

    pub fn ingest_otlp_protobuf(&self, bytes: &[u8]) -> Result<usize> {
        let spans = parse_otlp_protobuf(bytes)?;
        let n = spans.len();
        self.ingest_spans(spans)?;
        Ok(n)
    }

    /// Intern an arbitrary multimodal binary blob (camera image, LiDAR point cloud, audio) into BLAKE3 packfiles.
    pub fn intern_multimodal_blob(&self, data: &[u8]) -> Result<Hash256> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.intern_blob(data)
    }

    pub fn read_multimodal_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.read_blob(hash)
    }

    /// Validate & auto-stamp tenant RLS write scope on an incoming batch of [`EvalScore`]s before
    /// persisting them into `EvalLsmStore` (uses lock-free `AuthLookupCache`, fail-closed on unknown role):
    /// - `role == None` or superuser -> `Ok(())`.
    /// - Unknown role -> `Err(DbError::PermissionDenied(...))` (fail-closed).
    /// - Direct score policies (`experiment_id`, `dataset_item_id`, `name`, `evaluator_version`,
    ///   `source`, `value_cat`, `rationale`, `trace_id`, `span_id`, `score_id`): rejects any score
    ///   with a conflicting value atomically (`cross-tenant score write rejected: ...`) and
    ///   auto-stamps omitted/empty fields!
    /// - Trace-linked / tenant-attribute policies (`project_id`, `org_id`, `workspace_id`, `user_id`,
    ///   etc. defined on `spans`, `scores`, or `*`): verifies any embedded JSON metadata in `rationale`
    ///   AND checks existing spans for `score.trace_id` / `score.span_id` (using fast Bloom +
    ///   `trace_index` reads outside write locks) so a tenant can NEVER attach or poison scores on
    ///   another tenant's trace or span!
    pub fn validate_score_write_scope(
        &self,
        scores: &mut [EvalScore],
        role: Option<&str>,
    ) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!(
                "cross-tenant score write rejected: unknown role '{role_name}'"
            ))
        })?;
        if role_info.is_superuser {
            return Ok(());
        }

        let mut direct_score_policies: Vec<&RlsPolicy> = Vec::new();
        let mut tenant_span_policies: Vec<RlsPolicy> = Vec::new();
        let mut seen_span_pol: HashSet<(String, String)> = HashSet::new();

        for pol in &role_info.rls_policies {
            let tbl = pol.table_name.as_str();
            let col_low = pol.filter_column.trim().to_ascii_lowercase();
            let is_score_tbl = matches!(
                tbl,
                "*" | "scores"
                    | "eval_results"
                    | "annotations"
                    | "tracer_eval_logger"
                    | "tracer_eval_logger_v2"
                    | "model_hub_score"
            );
            let is_span_tbl = matches!(
                tbl,
                "*" | "spans" | "observations" | "tracer_observation_span"
            );
            if is_score_tbl && is_direct_score_column(&col_low) {
                direct_score_policies.push(pol);
            }
            if (is_span_tbl || (is_score_tbl && !is_direct_score_column(&col_low)))
                && seen_span_pol.insert((col_low, pol.filter_value.clone()))
            {
                tenant_span_policies.push(pol.clone());
            }
        }

        if direct_score_policies.is_empty() && tenant_span_policies.is_empty() {
            return Ok(());
        }

        // Pass 1A & 1B (read-only atomic validation): check direct score fields & any embedded metadata JSON.
        for sc in scores.iter() {
            for pol in &direct_score_policies {
                let col_low = pol.filter_column.trim().to_ascii_lowercase();
                if let Some(actual) = extract_score_write_scope_value(sc, &col_low)
                    && actual != pol.filter_value
                {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant score write rejected: {}='{}' violates policy '{}={}' for role '{}'",
                        pol.filter_column,
                        actual,
                        pol.filter_column,
                        pol.filter_value,
                        role_info.role_name
                    )));
                }
            }
            for pol in &tenant_span_policies {
                let col_low = pol.filter_column.trim().to_ascii_lowercase();
                if let Some(actual) =
                    extract_score_rationale_meta_value(&sc.rationale, &pol.filter_column, &col_low)
                    && actual != pol.filter_value
                {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant score write rejected: {}='{}' violates policy '{}={}' for role '{}'",
                        pol.filter_column,
                        actual,
                        pol.filter_column,
                        pol.filter_value,
                        role_info.role_name
                    )));
                }
            }
        }

        // Pass 1C (trace-linked ownership check): verify target trace/span does not belong to a foreign tenant!
        if !tenant_span_policies.is_empty() && !scores.is_empty() {
            let trace_ids: HashSet<TraceId> = scores.iter().map(|s| s.trace_id).collect();
            let mut spans_by_trace: HashMap<TraceId, Vec<Span>> = HashMap::new();
            let segments_snap: Vec<Arc<ColumnarSegment>> = {
                let db = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                for sp in db.span_memtable.spans_for_traces(&trace_ids) {
                    spans_by_trace
                        .entry(sp.trace_id)
                        .or_default()
                        .push((*sp).clone());
                }
                db.columnar.segments.clone()
            };
            // Probe segments completely off-lock using Split-Block Bloom + O(log T) `trace_index`.
            if let Some(ref s3_eng) = self.stateless_s3 {
                for &tid in &trace_ids {
                    let found = s3_eng.read_trace_spans(tid)?;
                    if !found.is_empty() {
                        spans_by_trace.entry(tid).or_default().extend(found);
                    }
                }
            }
            for seg in &segments_snap {
                if seg.zonemap.row_count == 0 || seg.live_row_count() == 0 {
                    continue;
                }
                for &tid in &trace_ids {
                    if seg.zonemap.may_match_trace(&tid) {
                        let found = seg.read_trace_spans(&tid)?;
                        if !found.is_empty() {
                            spans_by_trace.entry(tid).or_default().extend(found);
                        }
                    }
                }
            }

            for sc in scores.iter() {
                let Some(trace_spans) = spans_by_trace.get(&sc.trace_id) else {
                    continue;
                };
                if trace_spans.is_empty() {
                    continue;
                }
                if let Some(target_sid) = sc.span_id {
                    let matching_span: Vec<&Span> = trace_spans
                        .iter()
                        .filter(|sp| sp.span_id == target_sid)
                        .collect();
                    if !matching_span.is_empty() {
                        if !matching_span
                            .iter()
                            .all(|sp| span_matches_rls_policies(sp, &tenant_span_policies))
                        {
                            return Err(DbError::PermissionDenied(format!(
                                "cross-tenant score write rejected: span '{}:{}' belongs to another tenant outside role '{}'",
                                sc.trace_id.to_hex(),
                                target_sid.to_hex(),
                                role_info.role_name
                            )));
                        }
                    } else if !trace_spans
                        .iter()
                        .all(|sp| span_matches_rls_policies(sp, &tenant_span_policies))
                    {
                        return Err(DbError::PermissionDenied(format!(
                            "cross-tenant score write rejected: trace '{}' belongs to another tenant outside role '{}'",
                            sc.trace_id.to_hex(),
                            role_info.role_name
                        )));
                    }
                } else if !trace_spans
                    .iter()
                    .all(|sp| span_matches_rls_policies(sp, &tenant_span_policies))
                {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant score write rejected: trace '{}' belongs to another tenant outside role '{}'",
                        sc.trace_id.to_hex(),
                        role_info.role_name
                    )));
                }
            }
        }

        // Pass 2: auto-stamp any omitted/empty direct score policy columns!
        for sc in scores.iter_mut() {
            for pol in &direct_score_policies {
                let col_low = pol.filter_column.trim().to_ascii_lowercase();
                stamp_score_write_scope_value(sc, &col_low, &pol.filter_value)?;
            }
        }
        Ok(())
    }

    /// Validate tenant RLS write scope on raw JSON score rows (catching explicit `project_id` /
    /// `tracer_project_id` / `org_id` / `workspace_id` / `user_id` / `session_id` tags even before
    /// target spans are ingested!) AND run [`TrajectDb::validate_score_write_scope`] on parsed `scores`.
    pub fn validate_score_json_write_scope(
        &self,
        rows: &[JsonValue],
        scores: &mut [EvalScore],
        role: Option<&str>,
    ) -> Result<()> {
        if let Some(role_name) = role {
            let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "cross-tenant score write rejected: unknown role '{role_name}'"
                ))
            })?;
            if !role_info.is_superuser {
                let policies: Vec<&RlsPolicy> = role_info
                    .rls_policies
                    .iter()
                    .filter(|p| {
                        matches!(
                            p.table_name.as_str(),
                            "*" | "scores"
                                | "eval_results"
                                | "annotations"
                                | "tracer_eval_logger"
                                | "tracer_eval_logger_v2"
                                | "model_hub_score"
                                | "spans"
                                | "observations"
                                | "tracer_observation_span"
                        )
                    })
                    .collect();
                for row in rows {
                    for pol in &policies {
                        let col_low = pol.filter_column.trim().to_ascii_lowercase();
                        if let Some(actual) =
                            extract_json_score_scope_value(row, &pol.filter_column, &col_low)
                            && actual != pol.filter_value
                        {
                            return Err(DbError::PermissionDenied(format!(
                                "cross-tenant score write rejected: {}='{}' violates policy '{}={}' for role '{}'",
                                pol.filter_column,
                                actual,
                                pol.filter_column,
                                pol.filter_value,
                                role_info.role_name
                            )));
                        }
                    }
                }
            }
        }
        self.validate_score_write_scope(scores, role)
    }

    /// Role-enforced score ingest: verifies RBAC write privilege & table grant on `scores`, runs
    /// `validate_score_write_scope`, honors `is_deleted` tombstones, and persists atomically!
    pub fn ingest_scores_as_role(
        &self,
        mut scores: Vec<EvalScore>,
        role: Option<&str>,
    ) -> Result<usize> {
        self.check_score_write_rbac(role)?;
        self.validate_score_write_scope(&mut scores, role)?;
        let count = scores.len();
        self.put_scores(scores)?;
        Ok(count)
    }

    /// Role-enforced JSON score ingest: parses `EvalScore::from_json`, enforces tenant write-scope
    /// on both raw JSON metadata & trace-linked spans, preserves FutureAGI metadata when present,
    /// and tombstones any row where `is_deleted_score_json` is true!
    pub fn ingest_score_json_as_role(
        &self,
        rows: &[JsonValue],
        role: Option<&str>,
    ) -> Result<usize> {
        self.check_score_write_rbac(role)?;
        let mut scores = Vec::with_capacity(rows.len());
        let mut deleted_flags = Vec::with_capacity(rows.len());
        for v in rows {
            let mut sc = EvalScore::from_json(v)?;
            let is_del = crate::model::eval::is_deleted_score_json(v);
            if sc.rationale.is_empty() {
                let meta = crate::model::eval::extract_futureagi_score_metadata(v);
                if !meta.is_empty() {
                    sc.rationale = JsonValue::Object(meta).to_canonical_string();
                }
            }
            scores.push(sc);
            deleted_flags.push(is_del);
        }
        self.validate_score_json_write_scope(rows, &mut scores, role)?;
        let items: Vec<(EvalScore, bool)> = scores.into_iter().zip(deleted_flags).collect();
        self.put_scores_lww(items)
    }

    fn check_score_write_rbac(&self, role: Option<&str>) -> Result<()> {
        let Some(role_name) = role else {
            return Ok(());
        };
        let role_info = self.lookup_cached_role_by_name(role_name)?.ok_or_else(|| {
            DbError::PermissionDenied(format!("write denied: unknown role '{role_name}'"))
        })?;
        if !(role_info.is_superuser || role_info.can_admin || role_info.can_write) {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' lacks WRITE privilege on scores",
                role_info.role_name
            )));
        }
        if !role_info.is_superuser
            && !role_info.can_admin
            && !role_info.allowed_tables.is_empty()
            && !role_info.allowed_tables.contains("*")
            && !role_info.allowed_tables.contains("scores")
            && !role_info.allowed_tables.contains("eval_results")
            && !role_info.allowed_tables.contains("annotations")
        {
            return Err(DbError::PermissionDenied(format!(
                "role '{}' is not granted access to table 'scores'",
                role_info.role_name
            )));
        }
        Ok(())
    }

    pub fn put_score(&self, score: EvalScore) -> Result<()> {
        let is_del = eval_score_is_deleted(&score);
        let _ = self.put_scores_lww(vec![(score, is_del)])?;
        Ok(())
    }

    pub fn put_scores(&self, scores: Vec<EvalScore>) -> Result<()> {
        let items: Vec<(EvalScore, bool)> = scores
            .into_iter()
            .map(|sc| {
                let is_del = eval_score_is_deleted(&sc);
                (sc, is_del)
            })
            .collect();
        let _ = self.put_scores_lww(items)?;
        Ok(())
    }

    /// Atomically apply a batch of `(EvalScore, is_deleted)` items to WAL + `EvalLsmStore`:
    /// - Items where `is_deleted` (or embedded `is_deleted`/`_peerdb_is_deleted` metadata) is true
    ///   append `WalRecordType::EvalDelete` and write an LWW tombstone at `score.version_ns`
    ///   (falling back to `now_unix_nanos()` when `version_ns == 0`) so deleted scores never resurrect!
    /// - Live items append `WalRecordType::EvalPut` and upsert via LWW `eval_lsm.put_score`.
    pub fn put_scores_lww(&self, items: Vec<(EvalScore, bool)>) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let count = items.len();
        let has_mvs = self
            .mv_catalog
            .list_mvs()
            .map(|mvs| !mvs.is_empty())
            .unwrap_or(false);
        let mut live_scores_for_mv: Vec<EvalScore> = Vec::new();
        {
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for (sc, is_del) in items {
                if is_del || eval_score_is_deleted(&sc) {
                    let lsm_key = sc.lsm_key();
                    let legacy_key = sc.legacy_unscoped_lsm_key();
                    let ver = if sc.version_ns > 0 {
                        sc.version_ns
                    } else {
                        now_unix_nanos()
                    };
                    let mut payload = Vec::with_capacity(8 + lsm_key.len());
                    payload.extend_from_slice(&ver.to_le_bytes());
                    payload.extend_from_slice(lsm_key.as_bytes());
                    db.wal
                        .append(WalRecordType::EvalDelete, &payload)
                        .inspect_err(|_| {
                            db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                        })?;
                    db.eval_lsm.delete_score(&lsm_key, ver)?;
                    if legacy_key != lsm_key {
                        let mut leg_payload = Vec::with_capacity(8 + legacy_key.len());
                        leg_payload.extend_from_slice(&ver.to_le_bytes());
                        leg_payload.extend_from_slice(legacy_key.as_bytes());
                        db.wal
                            .append(WalRecordType::EvalDelete, &leg_payload)
                            .inspect_err(|_| {
                                db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                            })?;
                        db.eval_lsm.delete_score(&legacy_key, ver)?;
                    }
                } else {
                    db.wal
                        .append(WalRecordType::EvalPut, &sc.encode_bin())
                        .inspect_err(|_| {
                            db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                        })?;
                    db.eval_lsm.put_score(&sc)?;
                    if has_mvs {
                        live_scores_for_mv.push(sc);
                    }
                }
            }
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        if !live_scores_for_mv.is_empty() {
            self.mv_catalog.on_scores_ingested(&live_scores_for_mv)?;
            if let Ok(db) = self.inner.read() {
                let _ = fs::write(&self.mv_watermark_path, db.wal.last_lsn().to_string());
            }
            self.sync_stateless_catalog_state()?;
        }
        self.sync_stateless_scores_state()?;
        Ok(count)
    }

    pub fn delete_score(&self, lsm_key: &str) -> Result<()> {
        self.delete_score_at_version(lsm_key, now_unix_nanos())
    }

    /// Delete (tombstone) a score in WAL + `EvalLsmStore` using an explicit LWW `version_ns`
    /// (falling back to `now_unix_nanos()` if `version_ns == 0`).
    pub fn delete_score_at_version(&self, lsm_key: &str, version_ns: u64) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = if version_ns > 0 {
            version_ns
        } else {
            now_unix_nanos()
        };
        let mut payload = Vec::with_capacity(8 + lsm_key.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(lsm_key.as_bytes());
        db.wal
            .append(WalRecordType::EvalDelete, &payload)
            .inspect_err(|_| {
                db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
            })?;
        db.eval_lsm.delete_score(lsm_key, ver)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        drop(db);
        self.sync_stateless_scores_state()?;
        Ok(())
    }

    // ---- RL & Self-Improvement API ----

    pub fn put_generation(&self, generation: PolicyGeneration) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::RlGeneration, &generation.encode_bin())?;
        db.eval_lsm.put_generation(&generation)?;
        Ok(())
    }

    pub fn put_rl_signal(&self, sig: RlSignal) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::RlSignal, &sig.encode_bin())?;
        db.eval_lsm.put_rl_signal(&sig)?;
        Ok(())
    }

    pub fn mine_dpo_pairs(&self, min_margin: f64) -> Result<Vec<DpoPair>> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let sigs = db.eval_lsm.all_rl_signals()?;
        let views = build_rl_views(&spans, &scores, &sigs, &db.merkle);
        Ok(mine_dpo_pairs(&views, min_margin))
    }

    pub fn mine_grpo_groups(&self, min_std: f64) -> Result<Vec<GrpoGroup>> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let sigs = db.eval_lsm.all_rl_signals()?;
        let views = build_rl_views(&spans, &scores, &sigs, &db.merkle);
        Ok(mine_grpo_groups(&views, min_std))
    }

    pub fn mine_clean_sft_traces(&self, min_reward: f64, reject_anomalies: bool) -> Result<Vec<TraceId>> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let sigs = db.eval_lsm.all_rl_signals()?;
        let views = build_rl_views(&spans, &scores, &sigs, &db.merkle);
        Ok(mine_clean_sft(&views, min_reward, reject_anomalies)
            .into_iter()
            .map(|v| v.trace_id)
            .collect())
    }

    pub fn generation_lineage(&self) -> Result<Vec<GenerationProgress>> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let sigs = db.eval_lsm.all_rl_signals()?;
        let gens = db.eval_lsm.all_generations()?;
        let views = build_rl_views(&spans, &scores, &sigs, &db.merkle);
        Ok(compute_generation_lineage(&gens, &views))
    }

    /// Export any SQL/ATQL query result directly to a spec-compliant Apache Parquet v1 binary file.
    pub fn export_query_to_parquet(
        &self,
        sql: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<ParquetWriteReport> {
        let res = self.query(sql)?;
        write_parquet_file(output_path, &res.columns, &res.rows)
    }

    /// Export any SQL/ATQL query result to a streaming Zstd-compressed Apache Parquet v2 file
    /// (verified with the official Apache Arrow/Parquet reader).
    pub fn export_query_to_parquet_zstd(
        &self,
        sql: &str,
        output_path: impl AsRef<Path>,
    ) -> Result<ParquetWriteReport> {
        let res = self.query(sql)?;
        write_zstd_parquet_file(output_path, &res.columns, &res.rows)
    }

    /// Return spec-compliant Apache Parquet v1 binary bytes for streaming over HTTP to trainers.
    pub fn export_query_to_parquet_bytes(&self, sql: &str) -> Result<Vec<u8>> {
        self.export_query_to_parquet_bytes_as_role(sql, None)
    }

    /// Role-scoped Parquet v1 export enforcing RBAC table ACLs, RLS tenant isolation, and HTTP row budget!
    pub fn export_query_to_parquet_bytes_as_role(
        &self,
        sql: &str,
        role: Option<&str>,
    ) -> Result<Vec<u8>> {
        let res = self.query_as_role(sql, role)?;
        if res.rows.len() > crate::codec::arrow_parquet::MAX_HTTP_EXPORT_ROWS {
            return Err(DbError::InvalidArgument(format!(
                "413 export row count {} exceeds HTTP limit {}; paginate with LIMIT/OFFSET",
                res.rows.len(),
                crate::codec::arrow_parquet::MAX_HTTP_EXPORT_ROWS
            )));
        }
        encode_parquet_bytes(&res.columns, &res.rows)
    }

    /// Role-scoped Zstd-compressed Parquet v2 export enforcing RBAC & RLS!
    pub fn export_query_to_parquet_zstd_bytes_as_role(
        &self,
        sql: &str,
        role: Option<&str>,
    ) -> Result<Vec<u8>> {
        let res = self.query_as_role(sql, role)?;
        encode_zstd_parquet_bytes(&res.columns, &res.rows)
    }

    /// Role-scoped zero-copy Apache Arrow IPC Stream (`application/vnd.apache.arrow.stream`)
    /// directly consumable by PyArrow, Ray Data, DuckDB, Polars, and PyTorch GPU dataloaders!
    pub fn export_query_to_arrow_ipc_as_role(
        &self,
        sql: &str,
        role: Option<&str>,
    ) -> Result<Vec<u8>> {
        let res = self.query_as_role(sql, role)?;
        encode_arrow_ipc_stream(&res.columns, &res.rows)
    }

    /// Streaming HTTP chunked Apache Arrow IPC export (emits 4096-row RecordBatches per chunk!).
    pub fn stream_query_to_arrow_ipc_as_role(
        &self,
        sql: &str,
        role: Option<&str>,
    ) -> Result<crate::codec::arrow_parquet::ChunkStreamIter> {
        let res = self.query_as_role(sql, role)?;
        crate::codec::arrow_parquet::stream_arrow_ipc_chunks(res.columns, res.rows, 4096)
    }

    /// Streaming HTTP chunked Zstd Parquet v2 export (streams compressed row groups with zero 64 MiB cap!).
    pub fn stream_query_to_parquet_zstd_as_role(
        &self,
        sql: &str,
        role: Option<&str>,
    ) -> Result<crate::codec::arrow_parquet::ChunkStreamIter> {
        let res = self.query_as_role(sql, role)?;
        crate::codec::arrow_parquet::stream_zstd_parquet_chunks(res.columns, res.rows)
    }

    /// Streaming HTTP chunked Arrow IPC RL dataset export (DPO / GRPO / SFT) with contamination gate!
    pub fn stream_rl_to_arrow_ipc(
        &self,
        mode: &str,
        min_policy_version: Option<u64>,
        exclude_eval_dataset: Option<&str>,
        contamination_threshold: f64,
        canaries: &[String],
    ) -> Result<crate::codec::arrow_parquet::ChunkStreamIter> {
        let (cols, rows) = self.collect_rl_export_table(
            mode,
            min_policy_version,
            exclude_eval_dataset,
            contamination_threshold,
            canaries,
        )?;
        crate::codec::arrow_parquet::stream_arrow_ipc_chunks(cols, rows, 4096)
    }

    fn collect_rl_export_table(
        &self,
        mode: &str,
        min_policy_version: Option<u64>,
        exclude_eval_dataset: Option<&str>,
        contamination_threshold: f64,
        canaries: &[String],
    ) -> Result<(Vec<String>, Vec<Vec<JsonValue>>)> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let views: Vec<_> = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let scores = db.eval_lsm.all_scores()?;
            let sigs = db.eval_lsm.all_rl_signals()?;
            let all_views = build_rl_views(&spans, &scores, &sigs, &db.merkle);

            let contam_ids: HashSet<TraceId> = if let Some(ds_name) = exclude_eval_dataset {
                check_contamination_on_views_inner(
                    &db,
                    &all_views,
                    ds_name,
                    contamination_threshold,
                    canaries,
                )?
                .into_iter()
                .filter_map(|m| TraceId::parse_flexible(&m.candidate_id).ok())
                .collect()
            } else if !canaries.is_empty() {
                let mut idx = ContaminationIndex::new(5);
                for c in canaries {
                    idx.add_canary(c.clone());
                }
                all_views
                    .iter()
                    .filter(|v| {
                        idx.check_candidate(&v.trace_id.to_hex(), &v.full_trajectory_text, 1.0)
                            .is_some()
                    })
                    .map(|v| v.trace_id)
                    .collect()
            } else {
                HashSet::new()
            };

            all_views
                .into_iter()
                .filter(|v| !contam_ids.contains(&v.trace_id))
                .filter(|v| min_policy_version.is_none_or(|min_v| v.policy_version >= min_v))
                .collect()
        };

        match mode.trim().to_ascii_uppercase().as_str() {
            "DPO" => {
                let pairs = mine_dpo_pairs(&views, 0.1);
                let cols = vec![
                    "group_id".into(),
                    "generation_id".into(),
                    "policy_version".into(),
                    "shared_prefix_hash".into(),
                    "prompt_text".into(),
                    "chosen_trace_id".into(),
                    "rejected_trace_id".into(),
                    "chosen_reward".into(),
                    "rejected_reward".into(),
                    "reward_margin".into(),
                    "chosen_output".into(),
                    "rejected_output".into(),
                    "chosen_token_ids".into(),
                    "rejected_token_ids".into(),
                ];
                let rows: Vec<Vec<JsonValue>> = pairs
                    .into_iter()
                    .map(|p| {
                        vec![
                            JsonValue::String(p.group_id),
                            JsonValue::String(p.generation_id),
                            JsonValue::Int(p.policy_version as i64),
                            p.shared_prefix_hash
                                .map(|h| JsonValue::String(h.to_hex()))
                                .unwrap_or(JsonValue::Null),
                            JsonValue::String(p.prompt_text),
                            JsonValue::String(p.chosen_trace_id.to_hex()),
                            JsonValue::String(p.rejected_trace_id.to_hex()),
                            JsonValue::Float(p.chosen_reward),
                            JsonValue::Float(p.rejected_reward),
                            JsonValue::Float(p.reward_margin),
                            JsonValue::String(p.chosen_output_preview),
                            JsonValue::String(p.rejected_output_preview),
                            JsonValue::Array(
                                p.chosen_token_ids
                                    .into_iter()
                                    .map(|t| JsonValue::Int(t as i64))
                                    .collect(),
                            ),
                            JsonValue::Array(
                                p.rejected_token_ids
                                    .into_iter()
                                    .map(|t| JsonValue::Int(t as i64))
                                    .collect(),
                            ),
                        ]
                    })
                    .collect();
                Ok((cols, rows))
            }
            "SFT" => {
                let sft = mine_clean_sft(&views, 0.7, true);
                let cols = vec![
                    "trace_id".into(),
                    "group_id".into(),
                    "generation_id".into(),
                    "policy_version".into(),
                    "reward".into(),
                    "prompt_text".into(),
                    "output_text".into(),
                    "token_ids".into(),
                    "loss_mask".into(),
                ];
                let rows: Vec<Vec<JsonValue>> = sft
                    .into_iter()
                    .map(|v| {
                        vec![
                            JsonValue::String(v.trace_id.to_hex()),
                            JsonValue::String(v.group_id.clone()),
                            JsonValue::String(v.generation_id.clone()),
                            JsonValue::Int(v.policy_version as i64),
                            JsonValue::Float(v.reward.unwrap_or(0.0)),
                            JsonValue::String(v.full_prompt_text.clone()),
                            JsonValue::String(v.output_preview.clone()),
                            JsonValue::Array(
                                v.token_ids
                                    .iter()
                                    .map(|&t| JsonValue::Int(t as i64))
                                    .collect(),
                            ),
                            JsonValue::Array(
                                v.loss_mask
                                    .iter()
                                    .map(|&b| JsonValue::Int(b as i64))
                                    .collect(),
                            ),
                        ]
                    })
                    .collect();
                Ok((cols, rows))
            }
            _ => {
                let groups = crate::rl::mine_grpo_groups_filtered(&views, 0.01, min_policy_version);
                let cols = vec![
                    "group_id".into(),
                    "generation_id".into(),
                    "policy_version".into(),
                    "prompt_text".into(),
                    "trace_id".into(),
                    "reward".into(),
                    "advantage".into(),
                    "group_mean_reward".into(),
                    "group_std_reward".into(),
                    "output_text".into(),
                    "token_ids".into(),
                    "sampler_logprobs".into(),
                    "ref_logprobs".into(),
                    "loss_mask".into(),
                ];
                let mut rows = Vec::new();
                for g in groups {
                    for r in g.rollouts {
                        rows.push(vec![
                            JsonValue::String(g.group_id.clone()),
                            JsonValue::String(g.generation_id.clone()),
                            JsonValue::Int(g.policy_version as i64),
                            JsonValue::String(g.prompt_text.clone()),
                            JsonValue::String(r.trace_id.to_hex()),
                            JsonValue::Float(r.reward),
                            JsonValue::Float(r.advantage),
                            JsonValue::Float(g.mean_reward),
                            JsonValue::Float(g.std_reward),
                            JsonValue::String(r.output_text),
                            JsonValue::Array(
                                r.token_ids
                                    .into_iter()
                                    .map(|t| JsonValue::Int(t as i64))
                                    .collect(),
                            ),
                            JsonValue::Array(
                                r.sampler_logprobs
                                    .into_iter()
                                    .map(|f| JsonValue::Float(f as f64))
                                    .collect(),
                            ),
                            JsonValue::Array(
                                r.ref_logprobs
                                    .into_iter()
                                    .map(|f| JsonValue::Float(f as f64))
                                    .collect(),
                            ),
                            JsonValue::Array(
                                r.loss_mask
                                    .into_iter()
                                    .map(|b| JsonValue::Int(b as i64))
                                    .collect(),
                            ),
                        ]);
                    }
                }
                Ok((cols, rows))
            }
        }
    }

    /// Export verified RLVR rollouts (`GRPO`, `DPO`, or `SFT`) — including full prompt/output text,
    /// native Parquet `List<Int64>` / `List<Float64>` token IDs, sampler/reference logprobs, and loss masks —
    /// directly to a streaming Zstd-compressed Apache Parquet v2 file, excluding any trajectory contaminated
    /// by a held-out evaluation benchmark or canary string (computed under a SINGLE read-lock snapshot!).
    pub fn export_rl_to_parquet(
        &self,
        mode: &str,
        output_path: impl AsRef<Path>,
        min_policy_version: Option<u64>,
        exclude_eval_dataset: Option<&str>,
        contamination_threshold: f64,
        canaries: &[String],
    ) -> Result<ParquetWriteReport> {
        let (cols, rows) = self.collect_rl_export_table(
            mode,
            min_policy_version,
            exclude_eval_dataset,
            contamination_threshold,
            canaries,
        )?;
        write_zstd_parquet_file(output_path, &cols, &rows)
    }

    /// Stream contamination-gated RLVR rollouts (`GRPO`, `DPO`, or `SFT`) as an Apache Arrow IPC Flight
    /// stream directly into Ray Data / PyTorch / PyArrow GPU trainers!
    pub fn export_rl_to_arrow_ipc(
        &self,
        mode: &str,
        min_policy_version: Option<u64>,
        exclude_eval_dataset: Option<&str>,
        contamination_threshold: f64,
        canaries: &[String],
    ) -> Result<Vec<u8>> {
        let (cols, rows) = self.collect_rl_export_table(
            mode,
            min_policy_version,
            exclude_eval_dataset,
            contamination_threshold,
            canaries,
        )?;
        encode_arrow_ipc_stream(&cols, &rows)
    }

    /// Scan ALL traces in the database (including full multi-step tool args/results & outputs AND
    /// any benchmark source traces!) against a held-out evaluation benchmark dataset + optional canary strings.
    pub fn check_dataset_contamination(
        &self,
        benchmark_dataset_name: &str,
        threshold: f64,
        canaries: &[String],
    ) -> Result<Vec<ContaminationMatch>> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let sigs = db.eval_lsm.all_rl_signals()?;
        let views = build_rl_views(&spans, &scores, &sigs, &db.merkle);
        check_contamination_on_views_inner(&db, &views, benchmark_dataset_name, threshold, canaries)
    }

    // ---- Bi-Temporal Agent Cognitive Memory API ----

    pub fn put_memory(&self, mem: MemoryRecord) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::Memory, &mem.encode_bin())?;
        db.eval_lsm.put_memory(&mem)?;
        Ok(())
    }

    /// Supersede an outdated memory without deleting it (preserves full bi-temporal history!).
    pub fn supersede_memory(&self, old_memory_id: &str, new_mem: MemoryRecord) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(mut old) = db.eval_lsm.get_memory(old_memory_id)? {
            old.valid_until_ns = Some(new_mem.valid_from_ns);
            old.superseded_by = Some(new_mem.memory_id.clone());
            old.recorded_ns = now_unix_nanos().max(old.recorded_ns + 1);
            db.wal.append(WalRecordType::Memory, &old.encode_bin())?;
            db.eval_lsm.put_memory(&old)?;
        }
        db.wal.append(WalRecordType::Memory, &new_mem.encode_bin())?;
        db.eval_lsm.put_memory(&new_mem)?;
        Ok(())
    }

    pub fn recall_memories(
        &self,
        query: &str,
        user_id: Option<&str>,
        as_of_ns: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(f64, MemoryRecord)>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let all = db.eval_lsm.all_memories()?;
        Ok(recall_memories(&all, query, user_id, as_of_ns, limit.min(1000)))
    }

    // ---- Embodied Robotics & Hierarchical Plans API ----

    pub fn put_sensor_frame(&self, frame: SensorFrame) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::SensorFrame, &frame.encode_bin())?;
        db.eval_lsm.put_sensor_frame(&frame)?;
        Ok(())
    }

    pub fn export_lerobot_episode(&self, episode_id: &str) -> Result<JsonValue> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let frames: Vec<SensorFrame> = db
            .eval_lsm
            .all_sensor_frames()?
            .into_iter()
            .filter(|f| f.episode_id == episode_id)
            .collect();
        if frames.is_empty() {
            return Err(DbError::NotFound(format!("robotics episode '{episode_id}'")));
        }
        Ok(export_lerobot_episode(episode_id, &frames))
    }

    pub fn put_plan(&self, plan: PlanGraph) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::PlanGraph, &plan.encode_bin())?;
        db.eval_lsm.put_plan(&plan)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    // ---- Multimodal Media (Audio / Video / Screenshots / DOM) & Computer-Use API ----

    /// Store raw media bytes into BLAKE3 content-addressed LZ4 packfiles, persist `MediaAsset`,
    /// and auto-index transcripts/captions into BM25 & HNSW for instant multimodal search!
    pub fn put_media_blob(&self, raw_bytes: &[u8], mut asset: MediaAsset) -> Result<MediaAsset> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let hash = db.merkle.intern_blob(raw_bytes)?;
        asset.blob_hash = hash;
        asset.byte_len = raw_bytes.len() as u64;
        if db.config.wal_sync_mode == SyncMode::Always {
            db.merkle.sync()?;
        }
        db.wal.append(WalRecordType::MediaAsset, &asset.encode_bin())?;
        db.eval_lsm.put_media_asset(&asset)?;

        let search_txt = asset.searchable_text();
        if !search_txt.trim().is_empty() {
            let sid = asset.span_id.unwrap_or_else(SpanId::new_random);
            let mut jpaths = Vec::new();
            for (k, v) in asset.attributes.iter().take(32) {
                v.flatten_paths(k, &mut jpaths);
            }
            if let Ok(mut idx) = db.indexes.write() {
                idx.fulltext
                    .append_to_document(asset.trace_id, sid, &[search_txt.as_str()], &jpaths);
                if db.config.auto_sketch_embeddings {
                    let emb = embed_text_sketch(&search_txt, idx.vector.dim());
                    idx.vector.insert(asset.trace_id, sid, &emb);
                }
                idx.dirty = true;
            }
        }
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(asset)
    }

    /// Retrieve raw content-addressed media bytes (screenshot PNG, audio PCM/WAV, video MP4, DOM) by BLAKE3 hash.
    pub fn get_media_blob(&self, hash: Hash256) -> Result<Vec<u8>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.read_blob(hash)
    }

    /// Store an arbitrary multimodal blob using shift-invariant FastCDC content-defined chunking
    /// (`FM01` manifest keyed by `BLAKE3(0x02 || data)`) + adaptive lossless `TC01` chunk codecs.
    pub fn put_blob_fastcdc(&self, data: &[u8]) -> Result<StoredBlobInfo> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let info = db.merkle.put_blob_fastcdc(data)?;
        if db.config.wal_sync_mode == SyncMode::Always {
            db.merkle.sync()?;
        }
        Ok(info)
    }

    /// Retrieve a FastCDC multimodal blob by `blob_hash`, enforcing `max_bytes` BEFORE allocation.
    pub fn get_blob_fastcdc(
        &self,
        blob_hash: &Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };
        handle.get_blob_fastcdc(blob_hash, max_bytes)
    }

    /// Store a bit-exact lossless raw image (`TI01`) or temporal frame-delta (`FD01`/`TD01`)
    /// keyed by `BLAKE3(0x03 || width || height || fmt || pixels)`.
    pub fn put_raw_image_lossless(
        &self,
        width: u32,
        height: u32,
        fmt: PixelFormat,
        pixels: &[u8],
        prev_frame_hash: Option<&Hash256>,
    ) -> Result<StoredImageInfo> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let info = db
            .merkle
            .put_raw_image_lossless(width, height, fmt, pixels, prev_frame_hash)?;
        if db.config.wal_sync_mode == SyncMode::Always {
            db.merkle.sync()?;
        }
        Ok(info)
    }

    /// Retrieve a bit-exact lossless raw image (iteratively resolving any `FD01` delta chain <= 32 hops).
    pub fn get_raw_image_lossless(
        &self,
        media_hash: &Hash256,
        max_pixels: usize,
    ) -> Result<Option<DecodedRawImage>> {
        let handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };
        handle.get_raw_image_lossless(media_hash, max_pixels)
    }

    /// Retrieve the bit-exact full-precision `f32` vector for `(trace_id, span_id)` from HNSW.
    pub fn get_exact_vector(&self, trace_id: TraceId, span_id: SpanId) -> Result<Option<Vec<f32>>> {
        self.sync_secondary_indexes();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let idx = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx
            .vector
            .get_exact_vector_for_span(trace_id, span_id)
            .map(|v| v.to_vec()))
    }

    /// Record a computer-use GUI/browser/mobile/voice interaction linked to screenshots/audio/spans.
    pub fn put_computer_action(&self, action: ComputerAction) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::ComputerAction, &action.encode_bin())?;
        db.eval_lsm.put_computer_action(&action)?;
        let search_txt = action.searchable_text();
        if !search_txt.trim().is_empty() {
            let sid = action.span_id.unwrap_or_else(SpanId::new_random);
            let mut jpaths = Vec::new();
            for (k, v) in action.attributes.iter().take(32) {
                v.flatten_paths(k, &mut jpaths);
            }
            if let Ok(mut idx) = db.indexes.write() {
                idx.fulltext
                    .append_to_document(action.trace_id, sid, &[search_txt.as_str()], &jpaths);
                if db.config.auto_sketch_embeddings {
                    let emb = embed_text_sketch(&search_txt, idx.vector.dim());
                    idx.vector.insert(action.trace_id, sid, &emb);
                }
                idx.dirty = true;
            }
        }
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Reconstruct a unified nanosecond-ordered multimodal timeline for a trace
    /// (spans + voice turns + clicks/keystrokes + screenshots/video/audio & streams + robotics frames + memories).
    pub fn get_multimodal_timeline(&self, trace_id: &TraceId) -> Result<Vec<TimelineEvent>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut spans = load_trace_spans_inner(&db, trace_id)?;
        for s in &mut spans {
            hydrate_span_inner(s, &db.merkle)?;
        }
        let actions = db.eval_lsm.all_computer_actions()?;
        let media = db.eval_lsm.all_media_assets()?;
        let frames = db.eval_lsm.all_sensor_frames()?;
        let memories = db.eval_lsm.all_memories()?;
        let voice_turns = db.eval_lsm.all_voice_turns()?;
        let media_tracks = db.eval_lsm.all_media_tracks()?;
        Ok(reconstruct_multimodal_timeline(
            *trace_id,
            &spans,
            &actions,
            &media,
            &frames,
            &memories,
            &voice_turns,
            &media_tracks,
        ))
    }

    // ---- Real-Time Voice Telemetry & Chunked Multimodal Media Streams API ----

    /// Ingest or update a Voice AI session / call record (WebRTC/SIP/LiveKit/Pipecat/Realtime QoS).
    pub fn put_voice_session(&self, session: VoiceSession) -> Result<VoiceSession> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::VoiceSession, &session.encode_bin())?;
        db.eval_lsm.put_voice_session(&session)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(session)
    }

    pub fn list_voice_sessions(&self) -> Result<Vec<VoiceSession>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_voice_sessions()
    }

    /// Ingest a Voice AI turn with automatic latency waterfall derivation, PII redaction,
    /// BM25 + SQ8 HNSW indexing (using supplied audio/text embeddings when provided), and CDC triggers.
    pub fn put_voice_turn(&self, mut turn: VoiceTurn) -> Result<VoiceTurn> {
        turn.normalize_latencies();
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.config.enable_pii_redaction {
            if !turn.spoken_text.is_empty() {
                let (clean, rep) = redact_pii(&turn.spoken_text);
                db.pii_redactions_total += rep.total() as u64;
                turn.spoken_text = clean;
            }
            if !turn.generated_text.is_empty() {
                let (clean, rep) = redact_pii(&turn.generated_text);
                db.pii_redactions_total += rep.total() as u64;
                turn.generated_text = clean;
            }
        }
        db.wal.append(WalRecordType::VoiceTurn, &turn.encode_bin())?;
        db.eval_lsm.put_voice_turn(&turn)?;

        let sid = turn.span_id.unwrap_or_else(SpanId::new_random);
        let search_txt = turn.searchable_text();
        if let Ok(mut idx) = db.indexes.write() {
            if !search_txt.trim().is_empty() {
                let mut jpaths = Vec::new();
                for (k, v) in turn.attributes.iter().take(32) {
                    v.flatten_paths(k, &mut jpaths);
                }
                idx.fulltext
                    .append_to_document(turn.trace_id, sid, &[search_txt.as_str()], &jpaths);
                idx.dirty = true;
            }
            if let Some(ref emb) = turn.embedding {
                if emb.len() == idx.vector.dim() {
                    idx.vector.insert(turn.trace_id, sid, emb);
                    idx.dirty = true;
                }
            } else if db.config.auto_sketch_embeddings && !search_txt.trim().is_empty() {
                let emb = embed_text_sketch(&search_txt, idx.vector.dim());
                idx.vector.insert(turn.trace_id, sid, &emb);
                idx.dirty = true;
            }
        }

        // Fire cached in-memory CDC triggers on `voice_turns` (zero SST scans!)
        if !db.cached_triggers.is_empty() {
            for trig in &db.cached_triggers {
                if trig.table_name == "voice_turns" {
                    let matched = match trig.field_name.to_ascii_lowercase().as_str() {
                        "interrupted" => turn.interrupted.to_string() == trig.expected_value,
                        "false_interruption" => {
                            turn.false_interruption.to_string() == trig.expected_value
                        }
                        "speaker" => turn
                            .speaker
                            .as_str()
                            .eq_ignore_ascii_case(&trig.expected_value),
                        "emotion" => turn.emotion.eq_ignore_ascii_case(&trig.expected_value),
                        "user_id" => turn.user_id == trig.expected_value,
                        _ => false,
                    };
                    if matched {
                        db.event_bus.publish(
                            &trig.notify_channel,
                            turn.to_json().to_canonical_string(),
                        );
                    }
                }
            }
        }

        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(turn)
    }

    pub fn list_voice_turns(&self, trace_or_session: Option<&str>) -> Result<Vec<VoiceTurn>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut turns = db.eval_lsm.all_voice_turns()?;
        if let Some(filter) = trace_or_session {
            let f = filter.trim();
            turns.retain(|t| t.session_id == f || t.trace_id.to_hex() == f);
        }
        turns.sort_by_key(|t| (t.turn_index, t.speech_start_ns));
        Ok(turns)
    }

    /// Run automated voice latency waterfall, bottleneck attribution, barge-in & QoS diagnostics
    /// for a given `session_id` OR `trace_id` hex string.
    pub fn analyze_voice(&self, target_id: &str) -> Result<VoiceDiagnosticsReport> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let t = target_id.trim();
        let sessions = db.eval_lsm.all_voice_sessions()?;
        let session = sessions
            .into_iter()
            .find(|s| s.session_id == t || s.trace_id.to_hex() == t);
        let match_sid = session.as_ref().map(|s| s.session_id.as_str());
        let match_tid = session.as_ref().map(|s| s.trace_id.to_hex());

        let turns: Vec<VoiceTurn> = db
            .eval_lsm
            .all_voice_turns()?
            .into_iter()
            .filter(|vt| {
                vt.session_id == t
                    || vt.trace_id.to_hex() == t
                    || match_sid.is_some_and(|sid| vt.session_id == sid)
                    || match_tid.as_deref() == Some(vt.trace_id.to_hex().as_str())
            })
            .collect();
        if session.is_none() && turns.is_empty() {
            return Err(DbError::NotFound(format!("voice session/trace '{t}'")));
        }
        Ok(analyze_voice_session(t, session.as_ref(), &turns))
    }

    /// Register a continuous time-indexed multimodal media track (audio, video, screen, webcam, sensor).
    pub fn create_media_track(&self, track: MediaTrack) -> Result<MediaTrack> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::MediaTrack, &track.encode_bin())?;
        db.eval_lsm.put_media_track(&track)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(track)
    }

    /// Append a time-indexed chunk to a streaming `MediaTrack`:
    /// - For `AUDIO` (`pcm16`): runs pure-Rust DSP/VAD/clipping analysis; collapses pure silence chunks
    ///   to 0 payload bytes (`SILENCE_DTX`), or compresses active speech with `PCM16_DELTA_DTX` + BLAKE3 dedup!
    /// - For `VIDEO` / `SCREEN`: computes 64-bit perceptual `dHash64`; exact duplicate frames deduplicate to
    ///   0 newly stored bytes via BLAKE3; small UI/camera changes compress losslessly with `FRAME_XOR_DELTA`!
    #[allow(clippy::too_many_arguments)]
    pub fn append_media_chunk(
        &self,
        track_id: &str,
        start_ms: u64,
        end_ms: u64,
        raw_bytes: &[u8],
        transcript: Option<&str>,
        embedding: Option<&[f32]>,
    ) -> Result<MediaChunkRef> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut track = db
            .eval_lsm
            .get_media_track_meta(track_id)?
            .ok_or_else(|| DbError::NotFound(format!("media track '{track_id}'")))?;

        let chunk_index = db.eval_lsm.next_media_chunk_index(track_id)?;
        let ts_ns = track.start_ns.saturating_add(start_ms.saturating_mul(1_000_000));
        let raw_len = raw_bytes.len() as u64;
        let is_pcm16_audio =
            track.modality.eq_ignore_ascii_case("AUDIO") && track.codec.eq_ignore_ascii_case("pcm16");
        let is_visual = track.modality.eq_ignore_ascii_case("VIDEO")
            || track.modality.eq_ignore_ascii_case("SCREEN");

        let mut encoding = ChunkEncoding::RawLz4;
        let mut blob_hash = Hash256::ZERO;
        let mut keyframe_hash = None;
        let mut stored_bytes = 0u64;
        let mut is_keyframe = true;
        let mut is_silence = false;
        let mut rms_dbfs = None;
        let mut speech_ratio = None;
        let mut clipping_samples = 0u64;
        let mut dhash64 = None;
        let mut deduplicated = false;
        let mut inferred_end_ms = end_ms;

        if is_pcm16_audio {
            let sr = track.sample_rate_hz.unwrap_or(16_000);
            let ch = track.channels.unwrap_or(1);
            let analysis = analyze_pcm16(raw_bytes, sr, ch);
            if inferred_end_ms <= start_ms && analysis.duration_ms > 0 {
                inferred_end_ms = start_ms + analysis.duration_ms;
            }
            rms_dbfs = Some(analysis.rms_dbfs);
            speech_ratio = Some(analysis.speech_ratio);
            clipping_samples = analysis.clipping_samples;
            is_silence = analysis.is_silence;

            if analysis.is_silence {
                // Zero-byte DTX silence storage! Reconstructed cleanly on slice/WAV export.
                encoding = ChunkEncoding::SilenceDtx;
                blob_hash = Hash256::ZERO;
                stored_bytes = 0;
                track.silence_chunks += 1;
            } else {
                // Bit-exact delta+DTX compression inside active chunks (threshold=160 collapses embedded silence frames!)
                let encoded = encode_pcm16_delta_dtx(raw_bytes, sr, ch, 160);
                let (h, was_dedup, phys) = db.merkle.intern_blob_with_dedup(&encoded)?;
                encoding = ChunkEncoding::Pcm16DeltaDtx;
                blob_hash = h;
                deduplicated = was_dedup;
                stored_bytes = if was_dedup {
                    0
                } else {
                    phys.min(encoded.len() as u64)
                };
                if was_dedup {
                    track.dedup_chunks += 1;
                }
            }
        } else if is_visual {
            let w = track.width.unwrap_or(0);
            let h = track.height.unwrap_or(0);
            let dh = compute_dhash64(raw_bytes, w, h);
            dhash64 = Some(dh);

            // Check if exact frame matches the previous keyframe first (instant 0-byte BLAKE3 dedup!)
            let mut handled = false;
            if let Some(prev_kh) = track.last_keyframe_hash
                && let Ok(prev_raw) = db.merkle.read_blob(prev_kh)
            {
                if prev_raw == raw_bytes {
                    blob_hash = prev_kh;
                    encoding = ChunkEncoding::RawLz4;
                    is_keyframe = true;
                    deduplicated = true;
                    stored_bytes = 0;
                    track.dedup_chunks += 1;
                    handled = true;
                } else if track
                    .last_keyframe_dhash
                    .is_some_and(|pdh| dhash_hamming_distance(dh, pdh) <= 10)
                    && prev_raw.len() == raw_bytes.len()
                {
                    let delta = encode_frame_xor_lz4(raw_bytes, &prev_raw);
                    if delta.len() * 10 < raw_bytes.len() * 8 {
                        let (dh_blob, was_dedup, phys) = db.merkle.intern_blob_with_dedup(&delta)?;
                        encoding = ChunkEncoding::FrameXorDelta;
                        blob_hash = dh_blob;
                        keyframe_hash = Some(prev_kh);
                        is_keyframe = false;
                        deduplicated = was_dedup;
                        stored_bytes = if was_dedup {
                            0
                        } else {
                            phys.min(delta.len() as u64)
                        };
                        track.delta_chunks += 1;
                        if was_dedup {
                            track.dedup_chunks += 1;
                        }
                        handled = true;
                    }
                }
            }
            if !handled {
                let (h_blob, was_dedup, phys) = db.merkle.intern_blob_with_dedup(raw_bytes)?;
                encoding = ChunkEncoding::RawLz4;
                blob_hash = h_blob;
                is_keyframe = true;
                deduplicated = was_dedup;
                stored_bytes = if was_dedup { 0 } else { phys };
                if was_dedup {
                    track.dedup_chunks += 1;
                }
                track.last_keyframe_hash = Some(h_blob);
                track.last_keyframe_dhash = Some(dh);
            }
        } else {
            let (h_blob, was_dedup, phys) = db.merkle.intern_blob_with_dedup(raw_bytes)?;
            encoding = ChunkEncoding::RawLz4;
            blob_hash = h_blob;
            deduplicated = was_dedup;
            stored_bytes = if was_dedup { 0 } else { phys };
            if was_dedup {
                track.dedup_chunks += 1;
            }
        }

        if db.config.wal_sync_mode == SyncMode::Always && blob_hash != Hash256::ZERO {
            db.merkle.sync()?;
        }

        let mut clean_transcript = transcript.unwrap_or("").to_string();
        if db.config.enable_pii_redaction && !clean_transcript.is_empty() {
            let (clean, rep) = redact_pii(&clean_transcript);
            db.pii_redactions_total += rep.total() as u64;
            clean_transcript = clean;
        }

        let chunk = MediaChunkRef {
            chunk_index,
            start_ms,
            end_ms: inferred_end_ms,
            timestamp_ns: ts_ns,
            blob_hash,
            keyframe_hash,
            encoding,
            raw_bytes: raw_len,
            stored_bytes,
            is_keyframe,
            is_silence,
            rms_dbfs,
            speech_ratio,
            clipping_samples,
            dhash64,
            transcript: clean_transcript.clone(),
            deduplicated,
        };

        track.total_duration_ms = track.total_duration_ms.max(inferred_end_ms);
        track.raw_bytes_total = track.raw_bytes_total.saturating_add(raw_len);
        track.stored_bytes_total = track.stored_bytes_total.saturating_add(stored_bytes);
        track.chunks.clear();

        // O(1) WAL & LSM append: write only the new chunk + lightweight metadata header!
        let chunk_wal = encode_media_chunk_wal(track_id, &chunk);
        db.wal.append(WalRecordType::MediaChunk, &chunk_wal)?;
        db.wal
            .append(WalRecordType::MediaTrack, &track.encode_bin())?;
        db.eval_lsm.put_media_chunk(track_id, &chunk)?;
        db.eval_lsm.put_media_track(&track)?;

        // Index transcript or multimodal embedding into BM25 + SQ8 HNSW!
        if (!clean_transcript.is_empty() || embedding.is_some())
            && let Ok(mut idx) = db.indexes.write()
        {
            let sid = SpanId::new_random();
            if !clean_transcript.is_empty() {
                idx.fulltext.append_to_document(
                    track.trace_id,
                    sid,
                    &[clean_transcript.as_str()],
                    &[],
                );
                idx.dirty = true;
            }
            if let Some(emb) = embedding {
                if emb.len() == idx.vector.dim() {
                    idx.vector.insert(track.trace_id, sid, emb);
                    idx.dirty = true;
                }
            } else if db.config.auto_sketch_embeddings && !clean_transcript.is_empty() {
                let emb = embed_text_sketch(&clean_transcript, idx.vector.dim());
                idx.vector.insert(track.trace_id, sid, &emb);
                idx.dirty = true;
            }
        }

        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(chunk)
    }

    pub fn get_media_track(&self, track_id: &str) -> Result<MediaTrack> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm
            .get_media_track(track_id)?
            .ok_or_else(|| DbError::NotFound(format!("media track '{track_id}'")))
    }

    pub fn list_media_tracks(&self) -> Result<Vec<MediaTrack>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_media_tracks()
    }

    /// O(log N) millisecond-range seek & transparent decode of chunks inside a `MediaTrack`
    /// (decodes `SILENCE_DTX`, `PCM16_DELTA_DTX`, `FRAME_XOR_DELTA` against its keyframe, and `RAW_LZ4`).
    #[allow(clippy::type_complexity)]
    pub fn slice_media_track_raw(
        &self,
        track_id: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<(MediaTrack, Vec<(MediaChunkRef, Vec<u8>)>)> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let track = db
            .eval_lsm
            .get_media_track(track_id)?
            .ok_or_else(|| DbError::NotFound(format!("media track '{track_id}'")))?;

        let selected = track.overlapping_chunks(start_ms, end_ms).to_vec();
        let mut decoded = Vec::with_capacity(selected.len());
        for ch in selected {
            let bytes = match ch.encoding {
                ChunkEncoding::SilenceDtx => vec![0u8; ch.raw_bytes as usize],
                ChunkEncoding::Pcm16DeltaDtx => {
                    let enc = db.merkle.read_blob(ch.blob_hash)?;
                    decode_pcm16_delta_dtx(&enc)?
                }
                ChunkEncoding::FrameXorDelta => {
                    let kh = ch.keyframe_hash.ok_or_else(|| {
                        DbError::Corruption("FrameXorDelta missing keyframe_hash".into())
                    })?;
                    let kf = db.merkle.read_blob(kh)?;
                    let enc = db.merkle.read_blob(ch.blob_hash)?;
                    decode_frame_xor_lz4(&enc, &kf)?
                }
                ChunkEncoding::RawLz4 => db.merkle.read_blob(ch.blob_hash)?,
            };
            decoded.push((ch, bytes));
        }
        Ok((track, decoded))
    }

    /// Slice an exact millisecond window `[start_ms, end_ms]` from a PCM16 audio `MediaTrack`
    /// and synthesize a standard playable RIFF/WAVE (`.wav`) file in zero-dependency pure Rust!
    pub fn slice_media_track_wav(
        &self,
        track_id: &str,
        start_ms: u64,
        end_ms: u64,
    ) -> Result<Vec<u8>> {
        let (track, chunks) = self.slice_media_track_raw(track_id, start_ms, end_ms)?;
        let sr = track.sample_rate_hz.unwrap_or(16_000);
        let ch = track.channels.unwrap_or(1);
        let bytes_per_frame = (ch as usize) * 2;
        let mut stitched = Vec::new();

        for (meta, pcm) in chunks {
            let clip_start_ms = start_ms.max(meta.start_ms);
            let clip_end_ms = end_ms.min(meta.end_ms);
            if clip_end_ms <= clip_start_ms && meta.end_ms > meta.start_ms {
                continue;
            }
            let rel_start_ms = clip_start_ms.saturating_sub(meta.start_ms);
            let rel_end_ms = clip_end_ms.saturating_sub(meta.start_ms);
            let start_frame = ((rel_start_ms * sr as u64) / 1000) as usize;
            let end_frame = ((rel_end_ms * sr as u64) / 1000) as usize;
            let byte_start = (start_frame * bytes_per_frame).min(pcm.len());
            let byte_end = if meta.end_ms == meta.start_ms {
                pcm.len()
            } else {
                (end_frame * bytes_per_frame).min(pcm.len())
            };
            if byte_end > byte_start {
                stitched.extend_from_slice(&pcm[byte_start..byte_end]);
            }
        }
        Ok(encode_wav_pcm16(&stitched, sr, ch))
    }

    /// Cross-Modal Millisecond-Synchronized Window (`SYNC MULTIMODAL`):
    /// Aligns Voice Turns, Word Timestamps, Media Track Chunks (Audio/Video/Screen),
    /// Computer-Use Actions, LLM/Tool Spans, Robotics Frames, and Memories onto one shared ms clock.
    pub fn sync_multimodal_window(
        &self,
        trace_id: &TraceId,
        start_ms: Option<u64>,
        end_ms: Option<u64>,
    ) -> Result<JsonValue> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut spans = load_trace_spans_inner(&db, trace_id)?;
        for s in &mut spans {
            hydrate_span_inner(s, &db.merkle)?;
        }
        let voice_turns: Vec<VoiceTurn> = db
            .eval_lsm
            .all_voice_turns()?
            .into_iter()
            .filter(|t| t.trace_id == *trace_id)
            .collect();
        let tracks: Vec<MediaTrack> = db
            .eval_lsm
            .all_media_tracks()?
            .into_iter()
            .filter(|t| t.trace_id == *trace_id)
            .collect();
        let actions: Vec<ComputerAction> = db
            .eval_lsm
            .all_computer_actions()?
            .into_iter()
            .filter(|a| a.trace_id == *trace_id)
            .collect();
        let frames: Vec<SensorFrame> = db
            .eval_lsm
            .all_sensor_frames()?
            .into_iter()
            .filter(|f| f.trace_id == *trace_id)
            .collect();

        // Compute shared trace epoch t=0
        let mut base_ns = u64::MAX;
        for s in &spans {
            base_ns = base_ns.min(s.start_ns);
        }
        for vt in &voice_turns {
            base_ns = base_ns.min(vt.speech_start_ns);
        }
        for trk in &tracks {
            base_ns = base_ns.min(trk.start_ns);
        }
        for act in &actions {
            base_ns = base_ns.min(act.timestamp_ns);
        }
        for f in &frames {
            base_ns = base_ns.min(f.timestamp_ns);
        }
        if base_ns == u64::MAX {
            base_ns = 0;
        }

        let win_start = start_ms.unwrap_or(0);
        let win_end = end_ms.unwrap_or(u64::MAX);
        let in_win = |rel_start: u64, rel_end: u64| rel_end >= win_start && rel_start <= win_end;

        let mut synced_events: Vec<(u64, JsonValue)> = Vec::new();

        for vt in &voice_turns {
            let s_ms = vt
                .audio_start_ms
                .unwrap_or_else(|| vt.speech_start_ns.saturating_sub(base_ns) / 1_000_000);
            let e_ms = vt
                .audio_end_ms
                .unwrap_or_else(|| vt.speech_end_ns.saturating_sub(base_ns) / 1_000_000)
                .max(s_ms);
            if in_win(s_ms, e_ms) {
                let mut m = BTreeMap::new();
                m.insert("offset_ms".into(), JsonValue::Int(s_ms as i64));
                m.insert("end_offset_ms".into(), JsonValue::Int(e_ms as i64));
                m.insert("modality".into(), JsonValue::String("VOICE_TURN".into()));
                m.insert("entity_id".into(), JsonValue::String(vt.turn_id.clone()));
                m.insert(
                    "summary".into(),
                    JsonValue::String(format!(
                        "[{}] v2v={:.0}ms interrupted={} '{}'",
                        vt.speaker.as_str(),
                        vt.v2v_latency_ms,
                        vt.interrupted,
                        vt.spoken_text
                    )),
                );
                synced_events.push((s_ms, JsonValue::Object(m)));
            }
        }

        for trk in &tracks {
            for ch in trk.overlapping_chunks(win_start, win_end) {
                let mut m = BTreeMap::new();
                m.insert("offset_ms".into(), JsonValue::Int(ch.start_ms as i64));
                m.insert("end_offset_ms".into(), JsonValue::Int(ch.end_ms as i64));
                m.insert(
                    "modality".into(),
                    JsonValue::String(format!("TRACK:{}", trk.modality)),
                );
                m.insert(
                    "entity_id".into(),
                    JsonValue::String(format!("{}#{}", trk.track_id, ch.chunk_index)),
                );
                m.insert(
                    "summary".into(),
                    JsonValue::String(format!(
                        "{} enc={} raw={}B stored={}B silence={} dedup={}",
                        trk.track_name,
                        ch.encoding.as_str(),
                        ch.raw_bytes,
                        ch.stored_bytes,
                        ch.is_silence,
                        ch.deduplicated
                    )),
                );
                synced_events.push((ch.start_ms, JsonValue::Object(m)));
            }
        }

        for act in &actions {
            let rel = act.timestamp_ns.saturating_sub(base_ns) / 1_000_000;
            if in_win(rel, rel) {
                let mut m = BTreeMap::new();
                m.insert("offset_ms".into(), JsonValue::Int(rel as i64));
                m.insert("end_offset_ms".into(), JsonValue::Int(rel as i64));
                m.insert("modality".into(), JsonValue::String("COMPUTER_USE".into()));
                m.insert("entity_id".into(), JsonValue::String(act.action_id.clone()));
                m.insert(
                    "summary".into(),
                    JsonValue::String(format!(
                        "{} target={} url={}",
                        act.action_type.as_str(),
                        act.target_selector,
                        act.url
                    )),
                );
                synced_events.push((rel, JsonValue::Object(m)));
            }
        }

        for sp in &spans {
            let s_ms = sp.start_ns.saturating_sub(base_ns) / 1_000_000;
            let e_ms = sp.end_ns.saturating_sub(base_ns) / 1_000_000;
            if in_win(s_ms, e_ms) {
                let mut m = BTreeMap::new();
                m.insert("offset_ms".into(), JsonValue::Int(s_ms as i64));
                m.insert("end_offset_ms".into(), JsonValue::Int(e_ms as i64));
                m.insert("modality".into(), JsonValue::String("SPAN".into()));
                m.insert("entity_id".into(), JsonValue::String(sp.span_id.to_hex()));
                m.insert(
                    "summary".into(),
                    JsonValue::String(format!("[{}] {}", sp.kind.as_str(), sp.name)),
                );
                synced_events.push((s_ms, JsonValue::Object(m)));
            }
        }

        for f in &frames {
            let rel = f.timestamp_ns.saturating_sub(base_ns) / 1_000_000;
            if in_win(rel, rel) {
                let mut m = BTreeMap::new();
                m.insert("offset_ms".into(), JsonValue::Int(rel as i64));
                m.insert("end_offset_ms".into(), JsonValue::Int(rel as i64));
                m.insert("modality".into(), JsonValue::String("ROBOTICS".into()));
                m.insert("entity_id".into(), JsonValue::String(f.frame_id.clone()));
                m.insert(
                    "summary".into(),
                    JsonValue::String(format!("{} step={}", f.embodiment_id, f.step_index)),
                );
                synced_events.push((rel, JsonValue::Object(m)));
            }
        }

        synced_events.sort_by_key(|(ms, _)| *ms);
        let mut out = BTreeMap::new();
        out.insert("trace_id".into(), JsonValue::String(trace_id.to_hex()));
        out.insert("base_ns".into(), JsonValue::Int(base_ns as i64));
        out.insert("window_start_ms".into(), JsonValue::Int(win_start as i64));
        if end_ms.is_some() {
            out.insert("window_end_ms".into(), JsonValue::Int(win_end as i64));
        }
        out.insert(
            "event_count".into(),
            JsonValue::Int(synced_events.len() as i64),
        );
        out.insert(
            "events".into(),
            JsonValue::Array(synced_events.into_iter().map(|(_, v)| v).collect()),
        );
        Ok(JsonValue::Object(out))
    }

    // ---- Cold / Tape Storage Tiering & Retention TTL API ----

    pub fn set_retention_policy(&self, policy: RetentionPolicy) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.tier_manager.policy = policy;
        db.tier_manager.save()
    }

    pub fn tier_records(&self) -> Result<Vec<SegmentTierRecord>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(db.tier_manager.records.values().cloned().collect())
    }

    /// Validate a local filesystem path for admin operations (`backup_to`, `restore_pitr`,
    /// `archive_to_tape`, `restore_from_tape`, local `export_iceberg_v2`):
    /// - Always rejects empty paths, NUL bytes, and `..` path traversal components.
    /// - When `config.copy_allowed_dir` is configured, strictly confines the path inside it via
    ///   [`crate::security::validate_copy_path`] (rejecting escapes, symlinks, and dotfiles).
    /// - When `forbid_storage_root == true`, rejects `storage_root`, any ancestor of
    ///   `storage_root`, and filesystem roots so live DB storage can never be overwritten/deleted.
    pub fn validate_local_admin_path(
        &self,
        raw_path: &str,
        forbid_storage_root: bool,
    ) -> Result<PathBuf> {
        let allowed_dir = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .config
            .copy_allowed_dir
            .clone();
        let forbidden = if forbid_storage_root {
            Some(self.storage_root.as_path())
        } else {
            None
        };
        validate_local_admin_path_with_bounds(raw_path, allowed_dir.as_deref(), forbidden)
    }

    /// Archive segments (and associated chunk packfiles) older than `before_ns` into a WORM `.ttape` file.
    /// If `offload_local` is true, removes archived `.tseg` files from hot local storage after tape verification!
    pub fn archive_to_tape(
        &self,
        tape_path: impl AsRef<Path>,
        before_ns: Option<u64>,
        offload_local: bool,
    ) -> Result<TapeArchiveReport> {
        let validated_tape =
            self.validate_local_admin_path(&tape_path.as_ref().to_string_lossy(), true)?;
        self.flush()?;
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        let mut archived_seg_ids = Vec::new();

        for seg in &db.columnar.segments {
            if let Some(cutoff) = before_ns
                && seg.zonemap.max_start_ns > cutoff {
                    continue;
                }
            if let Some(fname) = seg.path.file_name().and_then(|n| n.to_str()) {
                let bytes = fs::read(&seg.path)?;
                entries.push((format!("segments/{fname}"), bytes));
                archived_seg_ids.push(seg.zonemap.segment_id);
            }
        }

        // Also include Merkle packfiles & dag_nodes so tape archive is 100% self-contained!
        let chunks_dir = db.config.data_dir.join("chunks");
        if chunks_dir.exists() {
            for e in fs::read_dir(&chunks_dir)? {
                let p = e?.path();
                if p.is_file()
                    && let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                        entries.push((format!("chunks/{fname}"), fs::read(&p)?));
                    }
            }
        }

        let report = write_tape_archive(&validated_tape, &entries)?;
        let tp_str = validated_tape.to_string_lossy().into_owned();
        let now = now_unix_nanos();

        for sid in archived_seg_ids {
            if let Some(rec) = db.tier_manager.records.get_mut(&sid) {
                rec.tier = StorageTier::ArchiveTape;
                rec.tape_path = Some(tp_str.clone());
                rec.updated_ns = now;
            }
            if offload_local && !self.branches.is_segment_pinned(sid) {
                let _ = db.columnar.remove_segment_by_id(sid)?;
            }
        }
        db.tier_manager.save()?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(report)
    }

    /// Restore verified `.tseg` segments and `.pak` chunks from a `.ttape` archive back into live hot storage!
    pub fn restore_from_tape(&self, tape_path: impl AsRef<Path>) -> Result<TapeArchiveReport> {
        let validated_tape =
            self.validate_local_admin_path(&tape_path.as_ref().to_string_lossy(), false)?;
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let data_dir = db.config.data_dir.clone();
        let report = restore_tape_archive(&validated_tape, &data_dir)?;

        // Reload Merkle-DAG store to pick up any restored chunks (preserving KeyRing + S3 remote store!)
        let kr = db.config.resolved_key_ring();
        db.merkle = MerkleDagStore::open_with_keyring(data_dir.join("chunks"), kr)?
            .with_profile(db.config.compression_profile)
            .with_max_ram_index_entries(db.config.max_ram_index_entries);
        if db.config.object_store_primary
            && let Some(cs) = db.cold_store.clone()
        {
            let prefix = db.config.object_store_prefix.clone();
            db.merkle.attach_remote_store(cs, &prefix);
        }

        // Re-register every restored .tseg segment in active ColumnarStore & mark Hot
        let now = now_unix_nanos();
        for name in &report.entry_names {
            if name.starts_with("segments/") && name.ends_with(".tseg") {
                let full = data_dir.join(name);
                if full.exists() {
                    let sid = db.columnar.register_restored_segment(&full)?;
                    if let Some(rec) = db.tier_manager.records.get_mut(&sid) {
                        rec.tier = StorageTier::Hot;
                        rec.updated_ns = now;
                    } else if let Some((min_s, max_s, fsz, rcnt)) = db
                        .columnar
                        .segments
                        .iter()
                        .find(|s| s.zonemap.segment_id == sid)
                        .map(|s| {
                            (
                                s.zonemap.min_start_ns,
                                s.zonemap.max_start_ns,
                                s.file_size_bytes,
                                s.zonemap.row_count,
                            )
                        })
                    {
                        let fname = full
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(name)
                            .to_string();
                        db.tier_manager.register_hot_segment(
                            sid, fname, min_s, max_s, fsz, rcnt,
                        );
                    }
                }
            }
        }
        db.tier_manager.save()?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(report)
    }

    /// Evaluate `RetentionPolicy` across all active segments (Hot -> Warm -> Cold -> Tape -> Expired TTL).
    /// Performs all ObjectStore uploads and `.ttape` archive writes OUTSIDE the global DB lock,
    /// verifies `exists()` on cold objects before transitioning state, uses collision-free
    /// `cold/{node_id}/segments/{fname}` keys, and keeps attached cold segments transparently queryable!
    pub fn apply_retention(
        &self,
        cold_store: Option<&dyn ObjectStore>,
        tape_dir: Option<&Path>,
        now_ns: Option<u64>,
    ) -> Result<JsonValue> {
        self.flush()?;
        let now = now_ns.unwrap_or_else(now_unix_nanos);

        // Phase 0 (Audit #8b): Reclaim `.tdv` soft-deleted rows BEFORE Cold S3 offload or
        // `.ttape` archival so GDPR/TTL-deleted rows can NEVER resurrect in Cold/ArchiveTape!
        // Zero-live segments are dropped directly; partially-deleted Cold/Tape segments are
        // materialized into fresh live-only `.tseg` files (preserving tier metadata).
        {
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let policy = db.tier_manager.policy.clone();
            let reclaimed = reclaim_tdv_segments_matching(&mut db, |s| {
                if self.branches.is_segment_pinned(s.zonemap.segment_id) {
                    return false;
                }
                if s.live_row_count() == 0 {
                    return true;
                }
                let age_secs = now.saturating_sub(s.zonemap.max_start_ns) / 1_000_000_000;
                matches!(
                    policy.evaluate_tier(age_secs),
                    StorageTier::Cold | StorageTier::ArchiveTape
                )
            })?;
            if reclaimed > 0 {
                db.tier_manager.save()?;
                db.data_generation.fetch_add(1, Ordering::Relaxed);
            }
        }

        // Phase 1: Snapshot candidate segments under brief READ lock (never hold write lock over network I/O!)
        let (policy, node_id, default_tape_dir, attached_cold, seg_meta) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let meta: Vec<(u64, PathBuf, String, u64, bool, u64)> = db
                .columnar
                .segments
                .iter()
                .filter(|s| s.live_row_count() > 0)
                .map(|s| {
                    let fname = s
                        .path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("seg.tseg")
                        .to_string();
                    (
                        s.zonemap.segment_id,
                        s.path.clone(),
                        fname,
                        s.zonemap.max_start_ns,
                        s.is_cold_remote(),
                        s.deleted_row_count(),
                    )
                })
                .collect();
            (
                db.tier_manager.policy.clone(),
                db.config.node_id.clone(),
                db.config.data_dir.join("tapes"),
                db.cold_store.clone(),
                meta,
            )
        };

        // Phase 2: Perform network uploads & tape disk writes COMPLETELY LOCK-FREE!
        let mut warm_sids = Vec::new();
        // (sid, cold_key, use_attached_arc_queryable)
        let mut cold_uploaded: Vec<(u64, String, bool)> = Vec::new();
        let mut cold_meta_only: Vec<u64> = Vec::new();
        let mut tape_entries = Vec::new();
        let mut tape_sids = Vec::new();
        let mut expire_sids = Vec::new();

        for (sid, path, fname, max_start, is_cold_remote, del_cnt) in seg_meta {
            let age_secs = now.saturating_sub(max_start) / 1_000_000_000;
            let target_tier = policy.evaluate_tier(age_secs);
            let is_pinned = self.branches.is_segment_pinned(sid);
            match target_tier {
                StorageTier::Hot => {}
                StorageTier::Warm => {
                    if !is_cold_remote {
                        warm_sids.push(sid);
                    }
                }
                StorageTier::Cold => {
                    if is_cold_remote || del_cnt > 0 {
                        continue; // already offloaded, or needs `.tdv` reclamation first
                    }
                    let cold_key = format!("cold/{node_id}/segments/{fname}");
                    if let Some(store) = cold_store {
                        if is_pinned {
                            continue; // CoW branch pin protects local `.tseg` from unattached cold unlink
                        }
                        let bytes = fs::read(&path)?;
                        store.put(&cold_key, &bytes)?;
                        if !store.exists(&cold_key)? {
                            return Err(DbError::Io(std::io::Error::other(format!(
                                "cold offload verification failed: '{cold_key}' not present after PUT"
                            ))));
                        }
                        cold_uploaded.push((sid, cold_key, false));
                    } else if let Some(ref arc_store) = attached_cold {
                        let bytes = fs::read(&path)?;
                        arc_store.put(&cold_key, &bytes)?;
                        if !arc_store.exists(&cold_key)? {
                            return Err(DbError::Io(std::io::Error::other(format!(
                                "cold offload verification failed: '{cold_key}' not present after PUT"
                            ))));
                        }
                        cold_uploaded.push((sid, cold_key, true));
                    } else {
                        cold_meta_only.push(sid);
                    }
                }
                StorageTier::ArchiveTape => {
                    if !is_pinned && del_cnt == 0 && path.exists() {
                        tape_entries.push((format!("segments/{fname}"), fs::read(&path)?));
                        tape_sids.push(sid);
                    }
                }
                StorageTier::Expired => {
                    if !is_pinned {
                        expire_sids.push(sid);
                    }
                }
            }
        }

        let tape_path_written = if !tape_entries.is_empty() {
            let tdir = tape_dir
                .map(|p| p.to_path_buf())
                .unwrap_or(default_tape_dir);
            let tpath = tdir.join(format!("retention_{now}.ttape"));
            let _ = write_tape_archive(&tpath, &tape_entries)?;
            Some(tpath.to_string_lossy().into_owned())
        } else {
            None
        };

        // Phase 3: Atomically commit metadata & manifests under brief WRITE lock
        // (TierManager persisted BEFORE unlinking any hot local segment!).
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        let mut moved_warm = 0usize;
        let mut moved_cold = 0usize;
        let mut moved_tape = 0usize;
        let mut expired = 0usize;

        for sid in warm_sids {
            if let Some(rec) = db.tier_manager.records.get_mut(&sid)
                && rec.tier == StorageTier::Hot
            {
                rec.tier = StorageTier::Warm;
                rec.updated_ns = now;
                moved_warm += 1;
            }
        }

        // Verify candidate segments still exist WITHOUT newly arrived `.tdv` deletions
        // (protects against concurrent compaction/GDPR purge during Phase 2 network/tape I/O —
        // immediately deletes any stale uploaded Cold object or `.ttape` file!).
        let mut live_cold_uploaded = Vec::new();
        let mut stale_cold_keys = Vec::new();
        for (sid, cold_key, use_attached) in cold_uploaded {
            let pinned_unattached = !use_attached && self.branches.is_segment_pinned(sid);
            let still_present = !pinned_unattached
                && db.columnar.segments.iter().any(|s| {
                    s.zonemap.segment_id == sid
                        && !s.is_cold_remote()
                        && s.deleted_row_count() == 0
                });
            if still_present {
                live_cold_uploaded.push((sid, cold_key, use_attached));
            } else {
                stale_cold_keys.push((cold_key, use_attached));
            }
        }
        let tape_all_clean = tape_path_written.is_some()
            && tape_sids.iter().all(|&sid| {
                !self.branches.is_segment_pinned(sid)
                    && db.columnar.segments.iter().any(|s| {
                        s.zonemap.segment_id == sid
                            && !s.is_cold_remote()
                            && s.deleted_row_count() == 0
                    })
            });
        let expire_sids: Vec<u64> = expire_sids
            .into_iter()
            .filter(|&sid| !self.branches.is_segment_pinned(sid))
            .collect();
        let stale_tape_path = if !tape_all_clean {
            tape_path_written.clone()
        } else {
            None
        };
        let committed_tape_path = if tape_all_clean {
            tape_path_written
        } else {
            None
        };

        // Record tier transitions and save TierManager durably BEFORE any local hot unlink!
        for (sid, cold_key, _) in &live_cold_uploaded {
            if let Some(rec) = db.tier_manager.records.get_mut(sid) {
                rec.tier = StorageTier::Cold;
                rec.cold_key = Some(cold_key.clone());
                rec.updated_ns = now;
            }
        }
        for sid in &cold_meta_only {
            if let Some(rec) = db.tier_manager.records.get_mut(sid) {
                rec.tier = StorageTier::Cold;
                rec.updated_ns = now;
                moved_cold += 1;
            }
        }
        if let Some(ref tp_str) = committed_tape_path {
            for sid in &tape_sids {
                if let Some(rec) = db.tier_manager.records.get_mut(sid) {
                    rec.tier = StorageTier::ArchiveTape;
                    rec.tape_path = Some(tp_str.clone());
                    rec.updated_ns = now;
                }
            }
        }
        for sid in &expire_sids {
            if let Some(rec) = db.tier_manager.records.get_mut(sid) {
                rec.tier = StorageTier::Expired;
                rec.updated_ns = now;
            }
        }
        db.tier_manager.save()?;

        // Now safely transition columnar manifest & unlink local hot copies!
        for (sid, cold_key, use_attached) in live_cold_uploaded {
            if use_attached {
                if let Some(ref arc_store) = attached_cold {
                    let _ = db
                        .columnar
                        .mark_segment_cold(sid, cold_key, arc_store.clone())?;
                }
            } else {
                let _ = db.columnar.remove_segment_by_id(sid)?;
            }
            moved_cold += 1;
        }
        if committed_tape_path.is_some() {
            for sid in tape_sids {
                let _ = db.columnar.remove_segment_by_id(sid)?;
                moved_tape += 1;
            }
        }
        for sid in expire_sids {
            // Expiring a cold remote segment deletes its S3 object too AFTER manifest commit!
            let _ = db.columnar.remove_segment_by_id_ex(sid, true)?;
            expired += 1;
        }

        if moved_cold > 0 || moved_tape > 0 || expired > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        drop(db);

        // Clean up any stale cold objects or tape archives whose segments were purged/compacted mid-flight!
        if let Some(stale_tp) = stale_tape_path {
            let _ = fs::remove_file(stale_tp);
        }
        for (stale_key, use_attached) in stale_cold_keys {
            if use_attached {
                if let Some(ref arc_store) = attached_cold {
                    let _ = arc_store.delete(&stale_key);
                }
            } else if let Some(store) = cold_store {
                let _ = store.delete(&stale_key);
            }
        }

        let mut m = BTreeMap::new();
        m.insert("policy_id".into(), JsonValue::String(policy.policy_id));
        m.insert("moved_warm".into(), JsonValue::Int(moved_warm as i64));
        m.insert("moved_cold".into(), JsonValue::Int(moved_cold as i64));
        m.insert("moved_tape".into(), JsonValue::Int(moved_tape as i64));
        m.insert("expired".into(), JsonValue::Int(expired as i64));
        Ok(JsonValue::Object(m))
    }

    // ---- Postgres & ClickHouse Operational Features (Views, Backup, GDPR Purge, Vacuum, Auth) ----

    pub fn create_materialized_view(&self, name: &str, query_sql: &str) -> Result<MaterializedView> {
        self.create_materialized_view_as_role(name, query_sql, None)
    }

    pub fn create_materialized_view_as_role(
        &self,
        name: &str,
        query_sql: &str,
        role: Option<&str>,
    ) -> Result<MaterializedView> {
        let parsed = parse_query(query_sql)?;
        if !is_pure_select_stmt(&parsed) {
            return Err(DbError::InvalidArgument(
                "CREATE MATERIALIZED VIEW only permits pure SELECT / UNION read-only queries".into(),
            ));
        }
        let (caller_is_admin, caller_low) = self.role_admin_info(role)?;
        let low_name = name.to_ascii_lowercase();
        if is_builtin_table_name(&low_name) {
            return Err(DbError::InvalidArgument(format!(
                "cannot create materialized view '{name}': name conflicts with a built-in table"
            )));
        }
        // Prevent non-admin roles from overwriting a view owned by another principal/admin
        // AND prevent shadowing an existing custom user table!
        let existing_opt = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if db.eval_lsm.get_user_table(&low_name)?.is_some() {
                return Err(DbError::InvalidArgument(format!(
                    "cannot create materialized view '{name}': name conflicts with an existing user table"
                )));
            }
            db.eval_lsm.get_materialized_view(&low_name)?
        };
        if let Some(existing) = existing_opt
            && !caller_is_admin
            && existing.owner_role != caller_low
        {
            return Err(DbError::InvalidArgument(format!(
                "permission denied: materialized view '{name}' is owned by another role"
            )));
        }
        let res = self.query_as_role(query_sql, role)?;
        let now = now_unix_nanos();
        let owner_role = if caller_is_admin { None } else { caller_low };
        let mv = MaterializedView {
            name: name.to_string(),
            query_sql: query_sql.to_string(),
            columns: res.columns,
            rows: res.rows,
            created_ns: now,
            last_refreshed_ns: now,
            owner_role,
        };
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::MaterializedView, &mv.encode_bin())?;
        db.eval_lsm.put_materialized_view(&mv)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(mv)
    }

    pub fn refresh_materialized_view(&self, name: &str) -> Result<MaterializedView> {
        self.refresh_materialized_view_as_role(name, None)
    }

    pub fn refresh_materialized_view_as_role(
        &self,
        name: &str,
        caller_role: Option<&str>,
    ) -> Result<MaterializedView> {
        let existing = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.eval_lsm
                .get_materialized_view(name)?
                .ok_or_else(|| DbError::NotFound(format!("materialized view '{name}'")))?
        };
        let (caller_is_admin, caller_low) = self.role_admin_info(caller_role)?;
        if !caller_is_admin && existing.owner_role != caller_low {
            return Err(DbError::InvalidArgument(format!(
                "permission denied: only the owner or an admin may refresh materialized view '{name}'"
            )));
        }
        let parsed = parse_query(&existing.query_sql)?;
        if !is_pure_select_stmt(&parsed) {
            return Err(DbError::InvalidArgument(
                "materialized view contains non-SELECT query and cannot be refreshed".into(),
            ));
        }
        // ALWAYS execute the view query under `existing.owner_role` (DEFINER semantics) so an
        // admin refreshing a tenant's view NEVER populates it with other tenants' rows!
        let res = self.query_as_role(&existing.query_sql, existing.owner_role.as_deref())?;
        let mv = MaterializedView {
            name: existing.name,
            query_sql: existing.query_sql,
            columns: res.columns,
            rows: res.rows,
            created_ns: existing.created_ns,
            last_refreshed_ns: now_unix_nanos(),
            owner_role: existing.owner_role,
        };
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::MaterializedView, &mv.encode_bin())?;
        db.eval_lsm.put_materialized_view(&mv)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(mv)
    }

    pub fn drop_materialized_view(&self, name: &str) -> Result<()> {
        self.drop_materialized_view_as_role(name, None)
    }

    pub fn drop_materialized_view_as_role(
        &self,
        name: &str,
        caller_role: Option<&str>,
    ) -> Result<()> {
        let (caller_is_admin, caller_low) = self.role_admin_info(caller_role)?;
        let existing_opt = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.eval_lsm.get_materialized_view(name)?
        };
        if let Some(existing) = existing_opt
            && !caller_is_admin
            && existing.owner_role != caller_low
        {
            return Err(DbError::InvalidArgument(format!(
                "permission denied: only the owner or an admin may drop materialized view '{name}'"
            )));
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = now_unix_nanos();
        let mut payload = Vec::with_capacity(8 + name.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        db.wal
            .append(WalRecordType::MaterializedViewDrop, &payload)?;
        db.eval_lsm.delete_materialized_view(name, ver)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn role_admin_info(&self, role: Option<&str>) -> Result<(bool, Option<String>)> {
        let Some(rname) = role else {
            return Ok((true, None));
        };
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let r = db.eval_lsm.get_role(rname)?.ok_or_else(|| {
            DbError::InvalidArgument(format!("permission denied: unknown role '{rname}'"))
        })?;
        Ok((r.is_superuser || r.can_admin, Some(r.role_name.to_ascii_lowercase())))
    }

    pub fn list_materialized_views(&self) -> Result<Vec<MaterializedView>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_materialized_views()
    }

    /// Hot consistent snapshot backup with BLAKE3 per-file manifest across ALL stores
    /// (spans/WAL/segments/indexes/Merkle/eval_lsm/KMS, `.ctseg` custom tables, incremental MVs,
    /// dictionaries, migrations, databases, and built-in schema extensions).
    pub fn backup_to(&self, backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
        let backup_path =
            self.validate_local_admin_path(&backup_dir.as_ref().to_string_lossy(), true)?;
        self.flush()?;
        self.mv_catalog.flush()?;
        // Hold custom_tables snapshot lock (which flushes all memtables & blocks concurrent
        // flushes/compactions) alongside `self.inner.read()` across `create_backup`!
        self.custom_tables.with_consistent_snapshot_lock(|| {
            let _db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            create_backup(&self.storage_root, &backup_path)
        })
    }

    /// Verify every file in `backup_dir` against its BLAKE3-256 digest in `BACKUP_MANIFEST.json`.
    pub fn verify_backup(backup_dir: impl AsRef<Path>) -> Result<BackupReport> {
        verify_backup(backup_dir)
    }

    /// Verify BLAKE3 backup manifest and restore into `target_dir`.
    pub fn restore_from_backup(
        backup_dir: impl AsRef<Path>,
        target_dir: impl AsRef<Path>,
    ) -> Result<BackupReport> {
        restore_backup(backup_dir, target_dir)
    }

    /// GDPR Right-to-Be-Forgotten: soft-delete matching spans in immutable local `.tseg` segments
    /// via O(1) Roaring `.tdv` deletion vectors (dropping 100%-deleted segments directly, and
    /// physically rewriting any cold remote S3 segments), purge memories/media/voice/actions,
    /// and rebuild clean secondary indexes.
    pub fn delete_user_data(&self, user_id: &str) -> Result<JsonValue> {
        self.sync_secondary_indexes();
        let _s3_pub = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        if db.columnar.has_pending_cold() {
            return Err(DbError::InvalidArgument(
                "cannot complete GDPR purge while cold segment(s) are detached; attach cold object store first".into(),
            ));
        }
        let ver = now_unix_nanos();
        let wal_payload = encode_gdpr_wal_payload(ver, user_id);
        db.wal
            .append(WalRecordType::GdprPurgeUser, &wal_payload)?;

        let mem_removed = db.span_memtable.retain_active(|s| s.user_id != user_id);
        let (segs_rewritten, seg_removed) =
            soft_delete_user_segments_inner(&mut db, user_id, |sid| {
                self.branches.is_segment_pinned(sid)
            })?;

        let mut lsm_deleted = 0usize;
        for m in db.eval_lsm.all_memories()? {
            if m.user_id == user_id {
                db.eval_lsm.delete_memory(&m.memory_id, ver)?;
                lsm_deleted += 1;
            }
        }
        for a in db.eval_lsm.all_media_assets()? {
            if a.user_id == user_id {
                db.eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for c in db.eval_lsm.all_computer_actions()? {
            if c.user_id == user_id {
                db.eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for vs in db.eval_lsm.all_voice_sessions()? {
            if vs.user_id == user_id {
                db.eval_lsm.delete_voice_session(&vs.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for vt in db.eval_lsm.all_voice_turns()? {
            if vt.user_id == user_id {
                db.eval_lsm.delete_voice_turn(&vt.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for mt in db.eval_lsm.all_media_tracks()? {
            if mt.user_id == user_id {
                db.eval_lsm.delete_media_track(&mt.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }

        rebuild_secondary_indexes_inner(&mut db)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        if mem_removed + seg_removed > 0 {
            self.mv_catalog.invalidate_span_coverage();
        }

        let mut m = BTreeMap::new();
        m.insert("user_id".into(), JsonValue::String(user_id.into()));
        m.insert(
            "spans_purged".into(),
            JsonValue::Int((mem_removed + seg_removed) as i64),
        );
        m.insert(
            "segments_rewritten".into(),
            JsonValue::Int(segs_rewritten as i64),
        );
        m.insert(
            "lsm_records_purged".into(),
            JsonValue::Int(lsm_deleted as i64),
        );
        drop(db);
        drop(_flush_write_guard);
        drop(_s3_pub);
        let _ = self.audit_logger.log_event(
            "admin",
            "admin",
            user_id,
            "gdpr.delete",
            format!(
                "user_id={user_id},spans={},lsm={lsm_deleted}",
                mem_removed + seg_removed
            ),
            "success",
        );
        Ok(JsonValue::Object(m))
    }

    /// SQL `DELETE FROM spans [WHERE ...]` powered by O(1) Roaring `.tdv` Deletion Vectors:
    /// immutable local `.tseg` segments with partial matches are NEVER rewritten (only an atomic
    /// `<seg>.tdv` sidecar is persisted); 100%-deleted segments are unlinked directly; `COMPACT`
    /// physically reclaims `.tdv` tombstones.
    pub fn delete_spans_where(
        &self,
        where_clause: Option<&crate::query::ast::Expr>,
        rls_policies: &[RlsPolicy],
    ) -> Result<usize> {
        self.sync_secondary_indexes();
        let _s3_pub = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        if db.columnar.has_pending_cold() {
            return Err(DbError::InvalidArgument(
                "cannot DELETE spans while cold segment(s) are detached; attach cold object store first".into(),
            ));
        }

        // Check if any unflushed memtable span matches; if so, flush memtable FIRST so `flushed_lsn`
        // advances past WAL records and deleted rows NEVER resurrect on restart, without touching
        // any pre-existing `.tseg` files!
        let merkle_handle = db.merkle.read_handle();
        let mut mem_has_match = false;
        for sp in db.snapshot_all_memtable() {
            if !rls_policies.is_empty() && !span_matches_rls_policies(&sp, rls_policies) {
                continue;
            }
            let matched = match where_clause {
                None => true,
                Some(wc) => {
                    let mut tmp = (*sp).clone();
                    let _ = hydrate_span_with_handle(&mut tmp, &merkle_handle);
                    crate::query::executor::eval_where_on_span(wc, &tmp)
                }
            };
            if matched {
                mem_has_match = true;
                break;
            }
        }
        if mem_has_match {
            flush_local_data_inner(&mut db, false)?;
        }

        // Fast-path: simple `user_id = '...'` or `trace_id = '...'` without RLS skips full span decode!
        let removed = if rls_policies.is_empty()
            && let Some(wc) = where_clause
            && let Some(simple_uid) = extract_simple_col_eq_str(wc, "user_id")
        {
            soft_delete_user_segments_inner(&mut db, &simple_uid, |sid| {
                self.branches.is_segment_pinned(sid)
            })?
            .1
        } else if rls_policies.is_empty()
            && let Some(wc) = where_clause
            && let Some(simple_tid_s) = extract_simple_col_eq_str(wc, "trace_id")
            && let Ok(tid) = TraceId::parse_flexible(&simple_tid_s)
        {
            let mut set = HashSet::new();
            set.insert(tid);
            soft_delete_traces_segments_inner(&mut db, &set, |sid| {
                self.branches.is_segment_pinned(sid)
            })?
            .1
        } else {
            // General arbitrary SQL WHERE + RLS soft-delete via `.tdv`
            let mut cold_ids: HashSet<u64> = HashSet::new();
            let mut local_actions: Vec<(u64, Vec<u32>, bool)> = Vec::new();
            let mh = db.merkle.read_handle();

            for seg in &db.columnar.segments {
                let n = seg.zonemap.row_count as usize;
                let live_before = seg.live_row_count();
                if n == 0 || live_before == 0 {
                    continue;
                }
                if seg.is_cold_remote() {
                    cold_ids.insert(seg.zonemap.segment_id);
                    continue;
                }
                if where_clause.is_none() && rls_policies.is_empty() {
                    if self.branches.is_segment_pinned(seg.zonemap.segment_id) {
                        let live_row_ids: Vec<u32> = (0..n)
                            .filter(|&i| !seg.is_row_deleted(i))
                            .map(|i| i as u32)
                            .collect();
                        local_actions.push((seg.zonemap.segment_id, live_row_ids, false));
                    } else {
                        local_actions.push((seg.zonemap.segment_id, Vec::new(), true));
                    }
                    continue;
                }
                let live_row_ids: Vec<u32> = (0..n)
                    .filter(|&i| !seg.is_row_deleted(i))
                    .map(|i| i as u32)
                    .collect();
                let live_spans = seg.read_all_spans()?;
                let mut matching_rows: Vec<u32> = Vec::new();
                for (row_idx, mut sp) in live_row_ids.into_iter().zip(live_spans) {
                    if !rls_policies.is_empty() && !span_matches_rls_policies(&sp, rls_policies) {
                        continue;
                    }
                    let matched = match where_clause {
                        None => true,
                        Some(wc) => {
                            let _ = hydrate_span_with_handle(&mut sp, &mh);
                            crate::query::executor::eval_where_on_span(wc, &sp)
                        }
                    };
                    if matched {
                        matching_rows.push(row_idx);
                    }
                }
                if !matching_rows.is_empty() {
                    let drop_all = (matching_rows.len() as u64) >= live_before;
                    local_actions.push((seg.zonemap.segment_id, matching_rows, drop_all));
                }
            }

            let mut total_deleted = 0usize;
            for (seg_id, rows, drop_all) in local_actions {
                if drop_all && !self.branches.is_segment_pinned(seg_id) {
                    let live = db
                        .columnar
                        .segments
                        .iter()
                        .find(|s| s.zonemap.segment_id == seg_id)
                        .map_or(0, |s| s.live_row_count() as usize);
                    db.columnar.remove_segment_by_id(seg_id)?;
                    db.tier_manager.records.remove(&seg_id);
                    total_deleted += live;
                } else {
                    let newly = db.columnar.soft_delete_rows_in_segment(seg_id, &rows)?;
                    total_deleted += newly as usize;
                }
            }
            if !cold_ids.is_empty() {
                let mh_cold = db.merkle.read_handle();
                let (_, cold_removed) = db.columnar.purge_matching_pruned(
                    |zm| cold_ids.contains(&zm.segment_id),
                    |sp| {
                        if !rls_policies.is_empty() && !span_matches_rls_policies(sp, rls_policies) {
                            return false;
                        }
                        match where_clause {
                            None => true,
                            Some(wc) => {
                                let mut tmp = sp.clone();
                                let _ = hydrate_span_with_handle(&mut tmp, &mh_cold);
                                crate::query::executor::eval_where_on_span(wc, &tmp)
                            }
                        }
                    },
                )?;
                total_deleted += cold_removed;
            }
            total_deleted
        };

        if removed > 0 {
            rebuild_secondary_indexes_inner(&mut db)?;
            db.data_generation.fetch_add(1, Ordering::Relaxed);
            self.mv_catalog.invalidate_span_coverage();
        }
        Ok(removed)
    }

    /// Rebalance-safe span-only trace prune: writes a durable `WalRecordType::RebalancePruneSpans`
    /// record and removes ONLY the spans of `trace_id` from `span_memtable` and `columnar` segments
    /// WITHOUT deleting scores, memories, media, or evals in `eval_lsm` (so pruned spans NEVER
    /// resurrect on crash recovery and non-span data stays 100% intact!).
    pub fn purge_trace_spans_only(&self, trace_id: &TraceId) -> Result<usize> {
        self.purge_trace_spans_batch(&[*trace_id])
    }

    /// Single-pass O(N) batch span purge for live zero-downtime shard rebalancing:
    /// appends all `RebalancePruneSpans` WAL tombstones in one batched fsync and applies O(1)
    /// `.tdv` deletion vectors to affected local `.tseg` segments without rewriting `.tseg`!
    pub fn purge_trace_spans_batch(&self, trace_ids: &[TraceId]) -> Result<usize> {
        if trace_ids.is_empty() {
            return Ok(0);
        }
        let target_set: HashSet<TraceId> = trace_ids.iter().copied().collect();
        let _s3_pub = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        if db.columnar.has_pending_cold() {
            return Err(DbError::InvalidArgument(
                "cannot purge rebalance traces while cold segments are detached; attach cold object store first".into(),
            ));
        }
        let wal_recs: Vec<Vec<u8>> = target_set.iter().map(|tid| tid.0.to_vec()).collect();
        db.wal
            .append_batch(WalRecordType::RebalancePruneSpans, &wal_recs)?;
        let mem_removed = db
            .span_memtable
            .retain_active_for_traces(&target_set, |s| !target_set.contains(&s.trace_id));
        let (_, seg_removed) =
            soft_delete_traces_segments_inner(&mut db, &target_set, |sid| {
                self.branches.is_segment_pinned(sid)
            })?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        if mem_removed + seg_removed > 0 {
            self.mv_catalog.invalidate_span_coverage();
        }
        Ok(mem_removed + seg_removed)
    }

    /// Rebalance-safe score-only trace prune: writes durable `WalRecordType::EvalDelete`
    /// tombstones for every `EvalScore` belonging to `trace_ids` and deletes them from `eval_lsm`
    /// WITHOUT touching spans, memories, media, or other data (prevents 2x `scores` counts after
    /// live shard rebalancing!).
    pub fn purge_trace_scores_batch(&self, trace_ids: &[TraceId]) -> Result<usize> {
        if trace_ids.is_empty() {
            return Ok(0);
        }
        let target_set: HashSet<TraceId> = trace_ids.iter().copied().collect();
        let _s3_pub = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        let ver = now_unix_nanos();
        let mut keys_to_delete: Vec<String> = Vec::new();
        for tid in &target_set {
            for sc in db.eval_lsm.scores_for_trace(tid)? {
                keys_to_delete.push(sc.lsm_key());
            }
        }
        if keys_to_delete.is_empty() {
            return Ok(0);
        }
        let mut wal_payloads: Vec<Vec<u8>> = Vec::with_capacity(keys_to_delete.len());
        for key in &keys_to_delete {
            let mut p = Vec::with_capacity(8 + key.len());
            p.extend_from_slice(&ver.to_le_bytes());
            p.extend_from_slice(key.as_bytes());
            wal_payloads.push(p);
        }
        db.wal
            .append_batch(WalRecordType::EvalDelete, &wal_payloads)?;
        for key in &keys_to_delete {
            db.eval_lsm.delete_score(key, ver)?;
        }
        let deleted = keys_to_delete.len();
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(deleted)
    }

    /// Purge a single trace across all segments (via O(1) `.tdv` on local `.tseg`) and LSM overlays!
    pub fn purge_trace(&self, trace_id: &TraceId) -> Result<JsonValue> {
        self.sync_secondary_indexes();
        let _s3_pub = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        if db.columnar.has_pending_cold() {
            return Err(DbError::InvalidArgument(
                "cannot complete trace purge while cold segment(s) are detached; attach cold object store first".into(),
            ));
        }
        let hex = trace_id.to_hex();
        let ver = now_unix_nanos();
        let wal_payload = encode_gdpr_wal_payload(ver, &hex);
        db.wal
            .append(WalRecordType::GdprPurgeTrace, &wal_payload)?;

        let mut tset = HashSet::new();
        tset.insert(*trace_id);
        let mem_removed = db
            .span_memtable
            .retain_active_for_traces(&tset, |s| s.trace_id != *trace_id);
        let (segs_rewritten, seg_removed) =
            soft_delete_traces_segments_inner(&mut db, &tset, |sid| {
                self.branches.is_segment_pinned(sid)
            })?;

        let mut lsm_deleted = 0usize;
        for sc in db.eval_lsm.scores_for_trace(trace_id)? {
            db.eval_lsm.delete_score(&sc.lsm_key(), ver)?;
            lsm_deleted += 1;
        }
        for m in db.eval_lsm.all_memories()? {
            if m.source_trace_id == Some(*trace_id) {
                db.eval_lsm.delete_memory(&m.memory_id, ver)?;
                lsm_deleted += 1;
            }
        }
        for a in db.eval_lsm.all_media_assets()? {
            if a.trace_id == *trace_id {
                db.eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for c in db.eval_lsm.all_computer_actions()? {
            if c.trace_id == *trace_id {
                db.eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for vs in db.eval_lsm.all_voice_sessions()? {
            if vs.trace_id == *trace_id {
                db.eval_lsm.delete_voice_session(&vs.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for vt in db.eval_lsm.all_voice_turns()? {
            if vt.trace_id == *trace_id {
                db.eval_lsm.delete_voice_turn(&vt.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }
        for mt in db.eval_lsm.all_media_tracks()? {
            if mt.trace_id == *trace_id {
                db.eval_lsm.delete_media_track(&mt.lsm_key(), ver)?;
                lsm_deleted += 1;
            }
        }

        rebuild_secondary_indexes_inner(&mut db)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        if mem_removed + seg_removed > 0 {
            self.mv_catalog.invalidate_span_coverage();
        }

        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(hex));
        m.insert(
            "spans_purged".into(),
            JsonValue::Int((mem_removed + seg_removed) as i64),
        );
        m.insert(
            "segments_rewritten".into(),
            JsonValue::Int(segs_rewritten as i64),
        );
        m.insert(
            "lsm_records_purged".into(),
            JsonValue::Int(lsm_deleted as i64),
        );
        Ok(JsonValue::Object(m))
    }

    /// Postgres-style `VACUUM`: flush, compact segments & LSM tombstones, rebuild clean indexes, save tier manifest.
    pub fn vacuum(&self) -> Result<JsonValue> {
        self.sync_secondary_indexes();
        self.flush()?;
        let (paused, segs_compacted, ssts_compacted) = {
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let paused = self.merges_paused();
            let (segs_compacted, ssts_compacted) = if paused {
                (0usize, 0usize)
            } else {
                let no_pinned_before = self.branches.pinned_segment_refcounts().is_empty();
                let mut sc = if no_pinned_before {
                    db.columnar.compact_all()?
                } else {
                    let merkle_handle = db.merkle.read_handle();
                    compact_local_unpinned_segments(
                        &mut db.columnar,
                        Some(&merkle_handle),
                        |seg_id| self.branches.is_segment_pinned(seg_id),
                    )?
                };
                sc += reclaim_tdv_segments_matching(&mut db, |s| {
                    !self.branches.is_segment_pinned(s.zonemap.segment_id)
                })?;
                if sc > 0 {
                    let _ = db.tier_manager.save();
                }
                if no_pinned_before
                    && self.branches.pinned_segment_refcounts().is_empty()
                    && sc > 0
                    && db.span_memtable.is_empty()
                    && !db.columnar.has_pending_cold()
                    && db.columnar.segments.iter().all(|s| !s.is_cold_remote())
                {
                    db.lww_read_dedup_needed.store(false, Ordering::Release);
                    let _ = fs::remove_file(&db.lww_unreconciled_path);
                }
                let sst = db.eval_lsm.compact()?;
                (sc, sst)
            };
            rebuild_secondary_indexes_inner(&mut db)?;
            db.data_generation.fetch_add(1, Ordering::Relaxed);
            (paused, segs_compacted, ssts_compacted)
        };
        self.flush()?;

        let mut m = BTreeMap::new();
        m.insert(
            "segments_compacted".into(),
            JsonValue::Int(segs_compacted as i64),
        );
        m.insert(
            "eval_ssts_compacted".into(),
            JsonValue::Int(ssts_compacted as i64),
        );
        m.insert("merges_paused".into(), JsonValue::Bool(paused));
        m.insert("indexes_rebuilt".into(), JsonValue::Bool(true));
        Ok(JsonValue::Object(m))
    }

    pub fn recent_queries(&self, limit: usize) -> Result<Vec<QueryLogEntry>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let log = db
            .query_log
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(log.iter().rev().take(limit.max(1)).cloned().collect())
    }

    /// Rebuild `self.auth_cache` atomically while already holding `self.inner` (read or write),
    /// respecting strict lock ordering (`self.inner` -> `self.auth_cache`) so deadlocks are impossible!
    fn rebuild_auth_cache_locked(&self, db: &DbInner) {
        let fresh = match (db.eval_lsm.all_roles(), db.eval_lsm.all_policies()) {
            (Ok(roles), Ok(policies)) => AuthLookupCache::build(
                &db.config.api_keys,
                &roles,
                &policies,
                self.oidc.is_configured(),
                db.config.auth_required,
            ),
            _ => AuthLookupCache::invalidated(),
        };
        if let Ok(mut guard) = self.auth_cache.write() {
            *guard = fresh;
        }
    }

    /// Ensure `self.auth_cache` is populated; on the 99.999% hot path this acquires ONLY
    /// `self.auth_cache.read()` and NEVER touches the global `self.inner` lock!
    fn with_auth_cache<T, F>(&self, f: F) -> Result<T>
    where
        F: Fn(&AuthLookupCache) -> T,
    {
        {
            let guard = self
                .auth_cache
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if guard.valid {
                return Ok(f(&guard));
            }
        }
        // Slow path (only after rare rebuild failure): acquire `inner.read()` BEFORE `auth_cache.write()`!
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let roles = db.eval_lsm.all_roles()?;
        let policies = db.eval_lsm.all_policies()?;
        let fresh = AuthLookupCache::build(
            &db.config.api_keys,
            &roles,
            &policies,
            self.oidc.is_configured(),
            db.config.auth_required,
        );
        let out = f(&fresh);
        if let Ok(mut guard) = self.auth_cache.write() {
            *guard = fresh;
        }
        Ok(out)
    }

    fn lookup_cached_role_by_name(&self, role_name: &str) -> Result<Option<CachedRoleInfo>> {
        let low = role_name.trim().to_ascii_lowercase();
        self.with_auth_cache(|c| c.roles_by_name.get(&low).cloned())
    }

    /// Returns true if authentication is active (OIDC, static `config.api_keys`, OR any DB RBAC role with an API key!).
    /// Runs completely lock-free against `self.auth_cache` (zero `self.inner` contention!).
    pub fn requires_auth(&self) -> bool {
        if self.oidc.is_configured() {
            return true;
        }
        self.with_auth_cache(|c| c.requires_auth || c.has_key_auth)
            .unwrap_or(true)
    }

    pub fn copy_allowed_dir(&self) -> Result<PathBuf> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(db
            .config
            .copy_allowed_dir
            .clone()
            .unwrap_or_else(|| db.config.data_dir.join("exports")))
    }

    pub fn role_exists(&self, role_name: &str) -> bool {
        self.lookup_cached_role_by_name(role_name)
            .ok()
            .flatten()
            .is_some()
    }

    /// Resolve persisted SCRAM-SHA-256 verifier for a named RBAC role plus in-memory admin API keys
    /// (enables RFC 7677 SCRAM-SHA-256 authentication on PGwire without storing role passwords in plaintext!).
    pub fn pg_scram_credentials(
        &self,
        username: Option<&str>,
    ) -> (Option<(crate::security::ScramVerifier, String)>, Vec<String>) {
        let Ok(db) = self.inner.read() else {
            return (None, Vec::new());
        };
        let role_ver = username.and_then(|u| {
            db.eval_lsm
                .get_role(&u.to_ascii_lowercase())
                .ok()
                .flatten()
                .and_then(|r| r.scram_verifier().map(|v| (v, r.role_name)))
        });
        (role_ver, db.config.api_keys.clone())
    }

    /// Snapshot all active table & column schemas for PGwire `pg_catalog` / `information_schema` introspection.
    pub fn list_user_table_schemas(&self) -> Vec<(String, Vec<(String, String)>)> {
        let Ok(db) = self.inner.read() else {
            return Vec::new();
        };
        db.eval_lsm
            .all_user_tables()
            .unwrap_or_default()
            .into_iter()
            .map(|t| {
                let cols = t
                    .columns
                    .into_iter()
                    .map(|c| (c.name, c.col_type))
                    .collect();
                (t.name, cols)
            })
            .collect()
    }

    pub fn audit_logger(&self) -> &Arc<AuditLogger> {
        &self.audit_logger
    }

    pub fn media_acl(&self) -> &Arc<MediaAclStore> {
        &self.media_acl
    }

    pub fn oidc_verifier(&self) -> &Arc<OidcVerifier> {
        &self.oidc
    }

    pub fn has_oidc_configured(&self) -> bool {
        self.oidc.is_configured()
    }

    pub fn configure_oidc(&self, cfg: OidcConfig) -> Result<()> {
        let actor = current_audit_actor();
        self.configure_oidc_as_actor(cfg, &actor)
    }

    /// Alias for `configure_oidc` that updates OIDC verifier, rebuilds `auth_cache`, and logs real `actor`.
    pub fn set_oidc_config(&self, cfg: OidcConfig) -> Result<()> {
        self.configure_oidc(cfg)
    }

    pub fn configure_oidc_as_actor(&self, cfg: OidcConfig, actor: &str) -> Result<()> {
        let iss = cfg.issuer.clone();
        let aud = cfg.audience.clone();
        self.oidc.configure(cfg)?;
        if let Ok(db) = self.inner.read() {
            self.rebuild_auth_cache_locked(&db);
        } else if let Ok(mut c) = self.auth_cache.write() {
            c.requires_auth = true;
        }
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "oidc.configure",
            format!("iss={iss},aud={aud}"),
            "success",
        );
        Ok(())
    }

    /// Atomically replace static admin `config.api_keys` and rebuild the lock-free `auth_cache`.
    pub fn set_api_key(&self, api_keys: Vec<String>) -> Result<()> {
        let actor = current_audit_actor();
        self.set_api_key_as_actor(api_keys, &actor)
    }

    pub fn set_api_key_as_actor(&self, api_keys: Vec<String>, actor: &str) -> Result<()> {
        let count = api_keys.len();
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.config.api_keys = api_keys;
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("set_api_key:count={count}"),
            "success",
        );
        Ok(())
    }

    /// Rotate or clear a named RBAC role's API key (stored strictly as BLAKE3 + SCRAM verifier)
    /// and atomically rebuild `auth_cache`!
    pub fn set_role_api_key(&self, role_name: &str, api_key: Option<&str>) -> Result<()> {
        let actor = current_audit_actor();
        self.set_role_api_key_as_actor(role_name, api_key, &actor)
    }

    pub fn set_role_api_key_as_actor(
        &self,
        role_name: &str,
        api_key: Option<&str>,
        actor: &str,
    ) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut role = db
            .eval_lsm
            .get_role(role_name)?
            .ok_or_else(|| DbError::NotFound(format!("role '{role_name}' not found")))?;
        role.api_key = api_key
            .filter(|k| !k.is_empty())
            .map(crate::security::ensure_hashed_api_key);
        role.created_ns = now_unix_nanos();
        db.wal.append(WalRecordType::RolePut, &role.encode_bin())?;
        db.eval_lsm.put_role(&role)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("set_role_api_key:{role_name}:bound={}", api_key.is_some()),
            "success",
        );
        Ok(())
    }

    pub fn kms_envelope_manager(&self) -> Option<Arc<KmsEnvelopeManager>> {
        self.kms_manager.read().ok().and_then(|g| g.clone())
    }

    /// Attach or replace the active Cloud/Local `KmsProvider` envelope manager at runtime.
    pub fn set_kms_provider(
        &self,
        provider: Arc<dyn KmsProvider>,
        key_id: &str,
    ) -> Result<Arc<KmsEnvelopeManager>> {
        let (env_path, ttl, kr) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (
                db.config.data_dir.join("kms").join("envelopes.json"),
                std::time::Duration::from_secs(db.config.kms_cache_ttl_secs.max(1)),
                db.config.resolved_key_ring(),
            )
        };
        let mgr = Arc::new(KmsEnvelopeManager::open(provider, key_id, &env_path, ttl)?);
        if let Some(keyring) = kr {
            mgr.attach_keyring(keyring)?;
        }
        let mut guard = self
            .kms_manager
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *guard = Some(mgr.clone());
        Ok(mgr)
    }

    /// Rotate the active KMS envelope DEK (`old_kid -> new_kid`) and emit a tamper-evident `kms.rotate` audit event.
    /// Fails closed when no persistent `KmsEnvelopeManager` is configured (NEVER synthesizes an ephemeral RAM master key!).
    pub fn rotate_kms_key(&self, actor: &str) -> Result<KmsRotationReport> {
        let Some(mgr) = self.kms_envelope_manager() else {
            let _ = self.audit_logger.log_event(
                actor,
                "admin",
                "*",
                "kms.rotate",
                "kms_provider_not_configured",
                "deny",
            );
            return Err(DbError::InvalidArgument(
                "KMS key rotation requires a configured persistent KMS provider (`--kms-provider` or `set_kms_provider`); refusing to generate an ephemeral in-memory master key".into(),
            ));
        };
        let report = mgr.rotate_active_key()?;
        self.sync_stateless_kms_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            "admin",
            "*",
            "kms.rotate",
            format!(
                "provider={},key_id={},kid={}->{}",
                report.provider, report.key_id, report.old_kid, report.new_kid
            ),
            "success",
        );
        Ok(report)
    }

    /// Fail-closed check whether `principal` is allowed to read content-addressed `media_hash`.
    pub fn can_read_media_for_principal(
        &self,
        media_hash: &str,
        principal: &AuthenticatedPrincipal,
    ) -> bool {
        if principal.is_admin {
            return true;
        }
        if self
            .media_acl
            .can_read_any(media_hash, &principal.tenant_scopes, false)
        {
            return true;
        }
        principal.unscoped_single_tenant && !self.media_acl.has_entry(media_hash)
    }

    /// Record `principal` as an authorized owner of `media_hash` in durable `media_acl.json`.
    pub fn record_media_owner_for_principal(
        &self,
        media_hash: &str,
        principal: &AuthenticatedPrincipal,
    ) -> Result<()> {
        self.media_acl
            .grant_owners(media_hash, &principal.tenant_scopes)
    }

    /// Unified fail-closed HTTP Bearer / API-Key / OIDC JWT authenticator resolving caller identity,
    /// RBAC role, write/admin privileges, and tenant isolation scopes in **O(1) WITHOUT touching the
    /// global `DbInner` lock**!
    pub fn authenticate_http_bearer(
        &self,
        supplied: Option<&str>,
    ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
        if let Some(tok) = supplied
            && self.oidc.is_configured()
            && OidcVerifier::looks_like_jwt(tok)
        {
            match self.oidc.verify_jwt(tok) {
                Ok(claims) => {
                    let principal = self.resolve_oidc_principal(&claims)?;
                    let _ = self.audit_logger.log_event(
                        &principal.actor,
                        principal.resolved_role.as_deref().unwrap_or("admin"),
                        principal.tenant_label(),
                        "auth.oidc.success",
                        format!("alg={},iss={}", claims.alg, claims.iss),
                        "allow",
                    );
                    return Ok(principal);
                }
                Err(e) => {
                    let _ = self.audit_logger.log_event(
                        "unknown",
                        "none",
                        "none",
                        "auth.oidc.denied",
                        e.to_string(),
                        "deny",
                    );
                    return Err(HttpAuthFailure::Unauthorized(format!(
                        "unauthorized: OIDC JWT verification failed: {e}"
                    )));
                }
            }
        }

        let oidc_on = self.oidc.is_configured();
        let supplied_hash = supplied.map(hash_api_key_bytes);

        enum CacheAuthDecision {
            MatchedRole(AuthenticatedPrincipal),
            MatchedStaticAdmin,
            Denied { actor: &'static str, reason: &'static str },
            OpenAnonymous,
        }

        let decision = self
            .with_auth_cache(|cache| {
                let auth_required = cache.requires_auth || cache.has_key_auth || oidc_on;
                if let Some(kh) = supplied_hash {
                    if let Some(role) = cache.key_to_role.get(&kh)
                        && let Some(expected) = role.api_key_hash
                        && ct_bytes_eq(&expected, &kh)
                    {
                        let is_admin = role.is_superuser || role.can_admin;
                        let can_write = is_admin || role.can_write;
                        return CacheAuthDecision::MatchedRole(AuthenticatedPrincipal {
                            actor: role.role_name.clone(),
                            resolved_role: Some(role.role_name.clone()),
                            is_admin,
                            is_superuser: role.is_superuser,
                            can_write,
                            tenant_scopes: role.tenant_scopes.clone(),
                            unscoped_single_tenant: role.unscoped_single_tenant,
                            auth_method: "api_key",
                        });
                    }
                    if let Some(expected) = cache.static_admin_keys.get(&kh)
                        && ct_bytes_eq(expected, &kh)
                    {
                        return CacheAuthDecision::MatchedStaticAdmin;
                    }
                    if auth_required {
                        return CacheAuthDecision::Denied {
                            actor: "unknown",
                            reason: "invalid_credentials",
                        };
                    }
                } else if auth_required {
                    return CacheAuthDecision::Denied {
                        actor: "anonymous",
                        reason: "missing_credentials",
                    };
                }
                CacheAuthDecision::OpenAnonymous
            })
            .map_err(|e| HttpAuthFailure::Unavailable(format!("auth store unavailable: {e}")))?;

        match decision {
            CacheAuthDecision::MatchedRole(principal) => Ok(principal),
            CacheAuthDecision::MatchedStaticAdmin => Ok(AuthenticatedPrincipal {
                actor: "admin".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: vec!["scope:admin".into()],
                unscoped_single_tenant: false,
                auth_method: "api_key",
            }),
            CacheAuthDecision::Denied { actor, reason } => {
                let _ = self.audit_logger.log_event(
                    actor,
                    "none",
                    "none",
                    "auth.denied",
                    reason,
                    "deny",
                );
                Err(HttpAuthFailure::Unauthorized(
                    "unauthorized: valid API key or OIDC JWT required".into(),
                ))
            }
            CacheAuthDecision::OpenAnonymous => Ok(AuthenticatedPrincipal {
                actor: "anonymous".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: vec!["*".into()],
                unscoped_single_tenant: true,
                auth_method: "anonymous",
            }),
        }
    }

    fn resolve_oidc_principal(
        &self,
        claims: &VerifiedJwtClaims,
    ) -> std::result::Result<AuthenticatedPrincipal, HttpAuthFailure> {
        // Admin JWT with no tenant restriction -> full admin access
        if claims.is_admin && claims.tenant_id.is_none() {
            return Ok(AuthenticatedPrincipal {
                actor: claims.sub.clone(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: vec!["scope:admin".into()],
                unscoped_single_tenant: false,
                auth_method: "oidc_jwt",
            });
        }

        // Tenant-scoped JWT -> bind deterministically to a least-privilege RBAC RoleDef + RLS Policy!
        if let Some(ref tenant) = claims.tenant_id {
            let col_norm = claims.tenant_rls_column.trim().to_ascii_lowercase();
            let role_ident = sanitize_oidc_role_ident(&claims.role);
            let mut h = crate::crypto::blake3::Blake3Hasher::new();
            h.update(b"trajectdb-oidc-role-v1:");
            h.update(role_ident.as_bytes());
            h.update(b":");
            h.update(if claims.can_write { b"rw" } else { b"ro" });
            h.update(b":");
            h.update(col_norm.as_bytes());
            h.update(b":");
            h.update(tenant.as_bytes());
            let short = crate::codec::base64::hex_encode(&h.finalize())[..12].to_string();
            let scoped_role = format!("oidc_{role_ident}_{short}");
            let policy_name = format!("oidc_rls_{short}");

            // Fast lock-free cache check: skip `self.inner` completely once this OIDC tenant role is provisioned!
            let already_provisioned = self
                .with_auth_cache(|cache| {
                    cache
                        .roles_by_name
                        .get(&scoped_role)
                        .is_some_and(|r| {
                            !r.is_superuser
                                && !r.can_admin
                                && r.can_write == claims.can_write
                                && r.rls_policies.iter().any(|p| {
                                    p.table_name == "*"
                                        && p.filter_column.eq_ignore_ascii_case(&col_norm)
                                        && p.filter_value == *tenant
                                })
                        })
                })
                .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;

            if !already_provisioned {
                let mut db = self
                    .inner
                    .write()
                    .map_err(|e| HttpAuthFailure::Unavailable(format!("lock poisoned: {e}")))?;
                let rdef = RoleDef {
                    role_name: scoped_role.clone(),
                    is_superuser: false,
                    can_write: claims.can_write,
                    can_admin: false,
                    allowed_tables: HashSet::new(),
                    api_key: None,
                    created_ns: now_unix_nanos(),
                };
                db.wal
                    .append(WalRecordType::RolePut, &rdef.encode_bin())
                    .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;
                db.eval_lsm
                    .put_role(&rdef)
                    .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;

                let pol = RlsPolicy {
                    policy_name,
                    table_name: "*".into(),
                    role_name: scoped_role.clone(),
                    filter_column: claims.tenant_rls_column.clone(),
                    filter_value: tenant.clone(),
                    created_ns: now_unix_nanos(),
                };
                db.wal
                    .append(WalRecordType::PolicyPut, &pol.encode_bin())
                    .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;
                db.eval_lsm
                    .put_policy(&pol)
                    .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;
                db.data_generation.fetch_add(1, Ordering::Relaxed);
                self.rebuild_auth_cache_locked(&db);
            }

            let scope = format!("rls:{col_norm}={tenant}");
            return Ok(AuthenticatedPrincipal {
                actor: claims.sub.clone(),
                resolved_role: Some(scoped_role),
                is_admin: false,
                is_superuser: false,
                can_write: claims.can_write,
                tenant_scopes: vec![scope],
                unscoped_single_tenant: false,
                auth_method: "oidc_jwt",
            });
        }

        // Non-admin JWT without tenant_id -> must match an explicitly pre-registered RBAC role (fail-closed!)
        let role_info = self
            .lookup_cached_role_by_name(&claims.role)
            .map_err(|e| HttpAuthFailure::Unavailable(e.to_string()))?;
        let Some(rdef) = role_info else {
            let _ = self.audit_logger.log_event(
                &claims.sub,
                &claims.role,
                "none",
                "auth.oidc.denied",
                "unregistered_role_without_tenant",
                "deny",
            );
            return Err(HttpAuthFailure::Forbidden(format!(
                "forbidden: OIDC role '{}' is not registered and token carries no tenant scope",
                claims.role
            )));
        };
        let is_admin = rdef.is_superuser || rdef.can_admin;
        let can_write = is_admin || rdef.can_write;
        Ok(AuthenticatedPrincipal {
            actor: claims.sub.clone(),
            resolved_role: Some(rdef.role_name),
            is_admin,
            is_superuser: rdef.is_superuser,
            can_write,
            tenant_scopes: rdef.tenant_scopes,
            unscoped_single_tenant: rdef.unscoped_single_tenant,
            auth_method: "oidc_jwt",
        })
    }

    pub fn is_api_key_authorized(&self, supplied: Option<&str>) -> bool {
        let oidc_on = self.oidc.is_configured();
        let supplied_hash = supplied.map(hash_api_key_bytes);
        self.with_auth_cache(|cache| {
            let auth_required = cache.requires_auth || cache.has_key_auth || oidc_on;
            if let Some(kh) = supplied_hash {
                if let Some(expected) = cache.static_admin_keys.get(&kh)
                    && ct_bytes_eq(expected, &kh)
                {
                    return true;
                }
                if let Some(role) = cache.key_to_role.get(&kh)
                    && let Some(expected) = role.api_key_hash
                    && ct_bytes_eq(&expected, &kh)
                {
                    return true;
                }
                return !auth_required;
            }
            !auth_required
        })
        .unwrap_or(false)
    }

    /// Returns true if the caller is permitted to execute privileged admin / WAL replication endpoints.
    /// Non-admin RBAC roles (e.g. `analyst`, `ingestor`, tenant-scoped keys) are explicitly denied with HTTP 403!
    pub fn is_admin_authorized(&self, supplied: Option<&str>) -> bool {
        let oidc_on = self.oidc.is_configured();
        let supplied_hash = supplied.map(hash_api_key_bytes);
        self.with_auth_cache(|cache| {
            let auth_required = cache.requires_auth || cache.has_key_auth || oidc_on;
            if let Some(kh) = supplied_hash {
                if let Some(role) = cache.key_to_role.get(&kh)
                    && let Some(expected) = role.api_key_hash
                    && ct_bytes_eq(&expected, &kh)
                {
                    return role.is_superuser || role.can_admin;
                }
                if let Some(expected) = cache.static_admin_keys.get(&kh)
                    && ct_bytes_eq(expected, &kh)
                {
                    return true;
                }
                return !auth_required;
            }
            !auth_required
        })
        .unwrap_or(false)
    }

    /// Returns true if the caller is permitted to perform write/ingest mutations.
    pub fn is_write_authorized(&self, supplied: Option<&str>) -> bool {
        let oidc_on = self.oidc.is_configured();
        let supplied_hash = supplied.map(hash_api_key_bytes);
        self.with_auth_cache(|cache| {
            let auth_required = cache.requires_auth || cache.has_key_auth || oidc_on;
            if let Some(kh) = supplied_hash {
                if let Some(role) = cache.key_to_role.get(&kh)
                    && let Some(expected) = role.api_key_hash
                    && ct_bytes_eq(&expected, &kh)
                {
                    return role.is_superuser || role.can_admin || role.can_write;
                }
                if let Some(expected) = cache.static_admin_keys.get(&kh)
                    && ct_bytes_eq(expected, &kh)
                {
                    return true;
                }
                return !auth_required;
            }
            !auth_required
        })
        .unwrap_or(false)
    }

    /// Fail-closed API-key role resolver: O(1) lock-free lookup via `auth_cache`; returns `Err` on
    /// lock poison or role-store I/O failure so callers NEVER fall through to `None` (unscoped admin)!
    pub fn resolve_api_key_role_checked(&self, supplied: Option<&str>) -> Result<Option<String>> {
        let Some(k) = supplied else {
            return Ok(None);
        };
        let kh = hash_api_key_bytes(k);
        self.with_auth_cache(|cache| {
            cache
                .key_to_role
                .get(&kh)
                .filter(|r| r.api_key_hash.is_some_and(|exp| ct_bytes_eq(&exp, &kh)))
                .map(|r| r.role_name.clone())
        })
    }

    pub fn resolve_api_key_role(&self, supplied: Option<&str>) -> Option<String> {
        self.resolve_api_key_role_checked(supplied).ok().flatten()
    }

    // ---- Per-Session Isolated ACID Transactions (BEGIN / SAVEPOINT / ROLLBACK / COMMIT) ----

    pub fn in_transaction(&self) -> bool {
        self.in_transaction_in(DEFAULT_TX_SESSION)
    }

    pub fn in_transaction_in(&self, session_id: &str) -> bool {
        self.inner
            .read()
            .map(|db| db.active_txs.contains_key(session_id))
            .unwrap_or(false)
    }

    pub fn begin_tx(&self) -> Result<u64> {
        self.begin_tx_in(DEFAULT_TX_SESSION)
    }

    pub fn begin_tx_in(&self, session_id: &str) -> Result<u64> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.active_txs.contains_key(session_id) {
            return Err(DbError::InvalidArgument("transaction already active".into()));
        }
        let tx_id = db.next_tx_id;
        db.next_tx_id += 1;
        db.active_txs
            .insert(session_id.to_string(), TransactionState::new(tx_id));
        Ok(tx_id)
    }

    pub fn savepoint(&self, name: &str) -> Result<()> {
        self.savepoint_in(DEFAULT_TX_SESSION, name)
    }

    pub fn savepoint_in(&self, session_id: &str, name: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let tx = db
            .active_txs
            .get_mut(session_id)
            .ok_or_else(|| DbError::InvalidArgument("no active transaction for SAVEPOINT".into()))?;
        tx.savepoint(name);
        Ok(())
    }

    pub fn rollback_to_savepoint(&self, name: &str) -> Result<()> {
        self.rollback_to_savepoint_in(DEFAULT_TX_SESSION, name)
    }

    pub fn rollback_to_savepoint_in(&self, session_id: &str, name: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let tx = db
            .active_txs
            .get_mut(session_id)
            .ok_or_else(|| DbError::InvalidArgument("no active transaction".into()))?;
        tx.rollback_to_savepoint(name)
    }

    pub fn rollback_tx(&self) -> Result<()> {
        self.rollback_tx_in(DEFAULT_TX_SESSION)
    }

    pub fn rollback_tx_in(&self, session_id: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if db.active_txs.remove(session_id).is_some() {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    pub fn commit_tx(&self) -> Result<usize> {
        self.commit_tx_in(DEFAULT_TX_SESSION)
    }

    pub fn commit_tx_in(&self, session_id: &str) -> Result<usize> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(tx) = db.active_txs.remove(session_id) else {
            return Err(DbError::InvalidArgument("no active transaction to COMMIT".into()));
        };
        let mut committed = 0usize;
        for (name, maybe_tbl) in tx.staged_tables {
            match maybe_tbl {
                Some(tbl) => {
                    if db.eval_lsm.get_materialized_view(&name)?.is_some()
                        || is_builtin_table_name(&name)
                    {
                        return Err(DbError::InvalidArgument(format!(
                            "cannot commit table '{name}': conflicts with an existing materialized view or built-in table"
                        )));
                    }
                    db.wal.append(WalRecordType::UserTablePut, &tbl.encode_bin())?;
                    db.eval_lsm.put_user_table(&tbl)?;
                    committed += 1;
                }
                None => {
                    let ver = now_unix_nanos();
                    let mut p = Vec::with_capacity(8 + name.len());
                    p.extend_from_slice(&ver.to_le_bytes());
                    p.extend_from_slice(name.as_bytes());
                    db.wal.append(WalRecordType::UserTableDrop, &p)?;
                    db.eval_lsm.delete_user_table(&name, ver)?;
                    committed += 1;
                }
            }
        }
        db.wal.sync()?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(committed)
    }

    // ---- Custom Relational User Tables (CREATE / ALTER / DROP / INSERT / UPDATE / DELETE) ----

    pub fn create_table(&self, name: &str, columns: Vec<ColumnDef>) -> Result<()> {
        self.create_table_in(DEFAULT_TX_SESSION, name, columns)
    }

    pub fn create_table_in(&self, session_id: &str, name: &str, columns: Vec<ColumnDef>) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = name.to_ascii_lowercase();
        if is_builtin_table_name(&key) {
            return Err(DbError::InvalidArgument(format!(
                "cannot create table '{name}': name conflicts with a built-in table"
            )));
        }
        if db.eval_lsm.get_materialized_view(&key)?.is_some() {
            return Err(DbError::InvalidArgument(format!(
                "cannot create table '{name}': name conflicts with an existing materialized view"
            )));
        }
        let tbl = UserTable::new(key.clone(), columns);
        if let Some(tx) = db.active_txs.get_mut(session_id) {
            tx.staged_tables.insert(key, Some(tbl));
        } else {
            db.wal.append(WalRecordType::UserTablePut, &tbl.encode_bin())?;
            db.eval_lsm.put_user_table(&tbl)?;
        }
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn alter_table_add_column(&self, name: &str, col: ColumnDef) -> Result<()> {
        self.alter_table_add_column_in(DEFAULT_TX_SESSION, name, col)
    }

    pub fn alter_table_add_column_in(&self, session_id: &str, name: &str, col: ColumnDef) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = name.to_ascii_lowercase();
        let mut tbl = load_effective_table_in(&db, session_id, &key)?
            .ok_or_else(|| DbError::NotFound(format!("table '{name}' not found")))?;
        if !tbl.columns.iter().any(|c| c.name == col.name) {
            for r in &mut tbl.rows {
                r.entry(col.name.clone()).or_insert(JsonValue::Null);
            }
            tbl.columns.push(col);
            tbl.updated_ns = now_unix_nanos();
        }
        save_effective_table_in(&mut db, session_id, key, tbl)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn drop_table(&self, name: &str) -> Result<()> {
        self.drop_table_in(DEFAULT_TX_SESSION, name)
    }

    pub fn drop_table_in(&self, session_id: &str, name: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = name.to_ascii_lowercase();
        if let Some(tx) = db.active_txs.get_mut(session_id) {
            tx.staged_tables.insert(key, None);
        } else {
            let ver = now_unix_nanos();
            let mut p = Vec::with_capacity(8 + key.len());
            p.extend_from_slice(&ver.to_le_bytes());
            p.extend_from_slice(key.as_bytes());
            db.wal.append(WalRecordType::UserTableDrop, &p)?;
            db.eval_lsm.delete_user_table(&key, ver)?;
        }
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn insert_into_table(
        &self,
        name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<usize> {
        self.insert_into_table_in(DEFAULT_TX_SESSION, name, rows)
    }

    pub fn insert_into_table_in(
        &self,
        session_id: &str,
        name: &str,
        rows: Vec<BTreeMap<String, JsonValue>>,
    ) -> Result<usize> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = name.to_ascii_lowercase();
        let mut tbl = load_effective_table_in(&db, session_id, &key)?
            .ok_or_else(|| DbError::NotFound(format!("table '{name}' not found")))?;
        let count = rows.len();
        for r in rows {
            tbl.validate_and_insert(r)?;
        }
        save_effective_table_in(&mut db, session_id, key, tbl)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(count)
    }

    pub fn mutate_user_table<F>(&self, name: &str, f: F) -> Result<usize>
    where
        F: FnOnce(&mut UserTable) -> Result<usize>,
    {
        self.mutate_user_table_in(DEFAULT_TX_SESSION, name, f)
    }

    pub fn mutate_user_table_in<F>(&self, session_id: &str, name: &str, f: F) -> Result<usize>
    where
        F: FnOnce(&mut UserTable) -> Result<usize>,
    {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = name.to_ascii_lowercase();
        let mut tbl = load_effective_table_in(&db, session_id, &key)?
            .ok_or_else(|| DbError::NotFound(format!("table '{name}' not found")))?;
        let affected = f(&mut tbl)?;
        tbl.updated_ns = now_unix_nanos();
        save_effective_table_in(&mut db, session_id, key, tbl)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(affected)
    }

    pub fn list_user_tables(&self) -> Result<Vec<UserTable>> {
        self.list_user_tables_in(DEFAULT_TX_SESSION)
    }

    pub fn list_user_tables_in(&self, session_id: &str) -> Result<Vec<UserTable>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut map: BTreeMap<String, UserTable> = db
            .eval_lsm
            .all_user_tables()?
            .into_iter()
            .map(|t| (t.name.to_ascii_lowercase(), t))
            .collect();
        if let Some(tx) = db.active_txs.get(session_id) {
            for (k, v) in &tx.staged_tables {
                match v {
                    Some(t) => {
                        map.insert(k.clone(), t.clone());
                    }
                    None => {
                        map.remove(k);
                    }
                }
            }
        }
        Ok(map.into_values().collect())
    }

    // ---- Secondary Skipping Indexes & ANALYZE TABLE Statistics ----

    pub fn create_index(&self, idx: SecondaryIndexDef) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::SecondaryIndex, &idx.encode_bin())?;
        db.eval_lsm.put_secondary_index(&idx)?;
        Ok(())
    }

    pub fn drop_index(&self, name: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = now_unix_nanos();
        let mut payload = Vec::with_capacity(8 + name.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        db.wal.append(WalRecordType::SecondaryIndexDrop, &payload)?;
        db.eval_lsm.delete_secondary_index(name, ver)?;
        Ok(())
    }

    pub fn list_indexes(&self) -> Result<Vec<SecondaryIndexDef>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_secondary_indexes()
    }

    pub fn analyze_table(&self, table_name: &str) -> Result<Vec<ColumnStat>> {
        let res = self.query(&format!("SELECT * FROM {table_name}"))?;
        let mut stats = Vec::with_capacity(res.columns.len());
        for (c_idx, col) in res.columns.iter().enumerate() {
            let vals: Vec<&JsonValue> = res
                .rows
                .iter()
                .map(|r| r.get(c_idx).unwrap_or(&JsonValue::Null))
                .collect();
            stats.push(ColumnStat::compute(table_name, col, &vals));
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.table_stats
            .insert(table_name.to_ascii_lowercase(), stats.clone());
        Ok(stats)
    }

    // ---- RBAC Roles & Row-Level Security (RLS) ----

    /// Strictly create a new RBAC role; rejects duplicate role names with `DbError::InvalidArgument`
    /// so an existing role's privileges or API key can NEVER be silently overwritten!
    pub fn create_role(&self, role: RoleDef) -> Result<()> {
        let actor = current_audit_actor();
        self.create_role_as_actor(role, &actor)
    }

    pub fn create_role_as_actor(&self, role: RoleDef, actor: &str) -> Result<()> {
        self.create_role_impl(role, actor, false)
    }

    /// Explicit upsert variant for operator bootstrap flows that intentionally replace an existing role.
    pub fn create_role_or_replace(&self, role: RoleDef) -> Result<()> {
        let actor = current_audit_actor();
        self.create_role_or_replace_as_actor(role, &actor)
    }

    pub fn create_role_or_replace_as_actor(&self, role: RoleDef, actor: &str) -> Result<()> {
        self.create_role_impl(role, actor, true)
    }

    fn create_role_impl(&self, mut role: RoleDef, actor: &str, allow_replace: bool) -> Result<()> {
        // Store only the BLAKE3 + SCRAM hash of any API key (never persist plaintext credentials to WAL/LSM!).
        if let Some(raw_key) = role.api_key.as_deref()
            && !raw_key.is_empty()
        {
            role.api_key = Some(crate::security::ensure_hashed_api_key(raw_key));
        }
        let role_name = role.role_name.clone();
        let new_key_hash = role.api_key_b3_bytes();
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !allow_replace && db.eval_lsm.get_role(&role_name)?.is_some() {
            drop(db);
            let _ = self.audit_logger.log_event(
                actor,
                actor,
                "*",
                "rbac.change",
                format!("create_role:{role_name}:already_exists"),
                "deny",
            );
            return Err(DbError::InvalidArgument(format!(
                "role '{role_name}' already exists"
            )));
        }
        // Fail-closed: reject duplicate API keys mapped to a different role so authentication
        // can NEVER be ambiguous or hijack another role's privileges!
        if let Some(kh) = new_key_hash {
            for existing in db.eval_lsm.all_roles()? {
                if !existing.role_name.eq_ignore_ascii_case(&role_name)
                    && existing
                        .api_key_b3_bytes()
                        .is_some_and(|eh| ct_bytes_eq(&eh, &kh))
                {
                    let conflict = existing.role_name;
                    drop(db);
                    let _ = self.audit_logger.log_event(
                        actor,
                        actor,
                        "*",
                        "rbac.change",
                        format!("create_role:{role_name}:duplicate_api_key:{conflict}"),
                        "deny",
                    );
                    return Err(DbError::InvalidArgument(format!(
                        "API key is already bound to another role '{conflict}'"
                    )));
                }
            }
        }
        db.wal.append(WalRecordType::RolePut, &role.encode_bin())?;
        db.eval_lsm.put_role(&role)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("create_role:{role_name}"),
            "success",
        );
        Ok(())
    }

    pub fn drop_role(&self, name: &str) -> Result<()> {
        let actor = current_audit_actor();
        self.drop_role_as_actor(name, &actor)
    }

    pub fn drop_role_as_actor(&self, name: &str, actor: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = now_unix_nanos();
        let mut payload = Vec::with_capacity(8 + name.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        db.wal.append(WalRecordType::RoleDrop, &payload)?;
        db.eval_lsm.delete_role(name, ver)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("drop_role:{name}"),
            "success",
        );
        Ok(())
    }

    pub fn grant_role_table(&self, role_name: &str, table: &str, can_write: bool) -> Result<()> {
        let actor = current_audit_actor();
        self.grant_role_table_as_actor(role_name, table, can_write, &actor)
    }

    pub fn grant_role_table_as_actor(
        &self,
        role_name: &str,
        table: &str,
        can_write: bool,
        actor: &str,
    ) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut role = db
            .eval_lsm
            .get_role(role_name)?
            .ok_or_else(|| DbError::NotFound(format!("role '{role_name}' not found")))?;
        if table != "*" && !table.eq_ignore_ascii_case("ALL") {
            role.allowed_tables.insert(table.to_ascii_lowercase());
        }
        if can_write {
            role.can_write = true;
        }
        role.created_ns = now_unix_nanos();
        db.wal.append(WalRecordType::RolePut, &role.encode_bin())?;
        db.eval_lsm.put_role(&role)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("grant:{role_name}:{table}:write={can_write}"),
            "success",
        );
        Ok(())
    }

    pub fn revoke_role_table(
        &self,
        role_name: &str,
        table: &str,
        revoke_write: bool,
    ) -> Result<()> {
        let actor = current_audit_actor();
        self.revoke_role_table_as_actor(role_name, table, revoke_write, &actor)
    }

    pub fn revoke_role_table_as_actor(
        &self,
        role_name: &str,
        table: &str,
        revoke_write: bool,
        actor: &str,
    ) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut role = db
            .eval_lsm
            .get_role(role_name)?
            .ok_or_else(|| DbError::NotFound(format!("role '{role_name}' not found")))?;
        if table != "*" && !table.eq_ignore_ascii_case("ALL") {
            role.allowed_tables.remove(&table.to_ascii_lowercase());
        }
        if revoke_write {
            role.can_write = false;
        }
        role.created_ns = now_unix_nanos();
        db.wal.append(WalRecordType::RolePut, &role.encode_bin())?;
        db.eval_lsm.put_role(&role)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("revoke:{role_name}:{table}:write={revoke_write}"),
            "success",
        );
        Ok(())
    }

    pub fn list_roles(&self) -> Result<Vec<RoleDef>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_roles()
    }

    /// Look up a role's `(is_superuser_or_admin, allowed_tables)` for RBAC-scoped autocomplete
    /// directly from the lock-free `auth_cache`.
    pub fn role_table_scope(
        &self,
        role_name: &str,
    ) -> Result<Option<(bool, std::collections::HashSet<String>)>> {
        Ok(self
            .lookup_cached_role_by_name(role_name)?
            .map(|r| (r.is_superuser || r.can_admin, r.allowed_tables)))
    }

    /// Prefix + bounded Levenshtein fuzzy search-term completion from the BM25 lexicon.
    pub fn suggest_search_terms(&self, prefix: &str, limit: usize) -> Result<Vec<(String, usize)>> {
        let idx_arc = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.indexes.clone()
        };
        let idx = idx_arc
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.fulltext.suggest_terms(prefix, limit))
    }

    pub fn create_policy(&self, policy: RlsPolicy) -> Result<()> {
        let actor = current_audit_actor();
        self.create_policy_as_actor(policy, &actor)
    }

    pub fn create_policy_as_actor(&self, policy: RlsPolicy, actor: &str) -> Result<()> {
        let pol_desc = format!(
            "create_policy:{}:{}:{}={}",
            policy.policy_name, policy.role_name, policy.filter_column, policy.filter_value
        );
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::PolicyPut, &policy.encode_bin())?;
        db.eval_lsm.put_policy(&policy)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self
            .audit_logger
            .log_event(actor, actor, "*", "rbac.change", pol_desc, "success");
        Ok(())
    }

    pub fn drop_policy(&self, name: &str) -> Result<()> {
        let actor = current_audit_actor();
        self.drop_policy_as_actor(name, &actor)
    }

    pub fn drop_policy_as_actor(&self, name: &str, actor: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = now_unix_nanos();
        let mut payload = Vec::with_capacity(8 + name.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        db.wal.append(WalRecordType::PolicyDrop, &payload)?;
        db.eval_lsm.delete_policy(name, ver)?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        self.rebuild_auth_cache_locked(&db);
        drop(db);
        self.sync_stateless_rbac_state()?;
        let _ = self.audit_logger.log_event(
            actor,
            actor,
            "*",
            "rbac.change",
            format!("drop_policy:{name}"),
            "success",
        );
        Ok(())
    }

    pub fn list_policies(&self) -> Result<Vec<RlsPolicy>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_policies()
    }

    /// Set or reset the **per-thread** session RBAC role (`SET ROLE` / `RESET ROLE`).
    /// Strictly isolated in `thread_local!` storage keyed by `self.instance_id` so one thread
    /// or connection can NEVER mutate another concurrent thread's RLS or privilege context!
    pub fn set_role(&self, role: Option<String>) -> Result<()> {
        let id = self.instance_id;
        THREAD_SESSION_ROLES.with(|m| {
            let mut map = m.borrow_mut();
            match role.map(|r| r.trim().to_ascii_lowercase()).filter(|r| !r.is_empty()) {
                Some(norm) => {
                    map.insert(id, norm);
                }
                None => {
                    map.remove(&id);
                }
            }
        });
        Ok(())
    }

    /// Inspect the current thread's active `SET ROLE` session binding for this database instance.
    pub fn active_thread_role(&self) -> Option<String> {
        let id = self.instance_id;
        THREAD_SESSION_ROLES.with(|m| m.borrow().get(&id).cloned())
    }

    /// Race-free execution of a SQL/ATQL query explicitly scoped to an RBAC role
    /// (enforcing statement privileges, table grants & RLS policies without inheriting or leaking
    /// any thread-local `SET ROLE` state across shared HTTP/gRPC worker threads!).
    pub fn query_as_role(&self, sql: &str, role: Option<&str>) -> Result<QueryResult> {
        self.query_as_role_with_cache(sql, role, true)
    }

    /// Race-free execution of a SQL/ATQL query explicitly scoped to an RBAC role with explicit
    /// control over the per-shard query cache (internal `TDBR` coordinator RPCs pass `false` to
    /// skip redundant 4,000-row intermediate deep-clones because Coordinator caches merged results).
    pub fn query_as_role_with_cache(
        &self,
        sql: &str,
        role: Option<&str>,
        use_query_cache: bool,
    ) -> Result<QueryResult> {
        let _restore = ThreadRoleRestoreGuard::save(self.instance_id);
        let normalized = role.map(|r| r.to_ascii_lowercase());
        self.query_inner_with_cancel(
            sql,
            normalized.as_deref(),
            DEFAULT_TX_SESSION,
            None,
            false,
            use_query_cache,
        )
    }

    /// Race-free execution of a SQL/ATQL query scoped to BOTH an explicit RBAC role AND an isolated transaction session.
    pub fn query_in_session(
        &self,
        sql: &str,
        role: Option<&str>,
        session_id: &str,
    ) -> Result<QueryResult> {
        let _restore = ThreadRoleRestoreGuard::save(self.instance_id);
        let normalized = role.map(|r| r.to_ascii_lowercase());
        self.query_inner_with_cancel(sql, normalized.as_deref(), session_id, None, false, true)
    }

    // ---- Role-Isolated Prepared Statements (prevents cross-tenant statement poisoning!) ----

    fn prepared_stmt_key(role: Option<&str>, name: &str) -> String {
        let ns = role
            .map(|r| r.to_ascii_lowercase())
            .unwrap_or_else(|| "__admin__".to_string());
        format!("{ns}\0{}", name.to_ascii_lowercase())
    }

    pub fn prepare_statement(&self, name: &str, sql_template: &str) -> Result<()> {
        self.prepare_statement_as_role(name, sql_template, None)
    }

    pub fn prepare_statement_as_role(
        &self,
        name: &str,
        sql_template: &str,
        role: Option<&str>,
    ) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = Self::prepared_stmt_key(role, name);
        db.prepared_stmts.insert(key, sql_template.to_string());
        Ok(())
    }

    pub fn execute_prepared(&self, name: &str, params: &[String]) -> Result<QueryResult> {
        self.execute_prepared_as_role_in_session(name, params, None, DEFAULT_TX_SESSION)
    }

    pub fn execute_prepared_as_role(
        &self,
        name: &str,
        params: &[String],
        role: Option<&str>,
    ) -> Result<QueryResult> {
        self.execute_prepared_as_role_in_session(name, params, role, DEFAULT_TX_SESSION)
    }

    pub fn execute_prepared_as_role_in_session(
        &self,
        name: &str,
        params: &[String],
        role: Option<&str>,
        session_id: &str,
    ) -> Result<QueryResult> {
        let template = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let key = Self::prepared_stmt_key(role, name);
            db.prepared_stmts
                .get(&key)
                .cloned()
                .ok_or_else(|| DbError::NotFound(format!("prepared statement '{name}' not found")))?
        };
        let bound_sql = bind_prepared_params(&template, params)?;
        self.query_in_session(&bound_sql, role, session_id)
    }

    pub fn deallocate_prepared(&self, name: &str) -> Result<()> {
        self.deallocate_prepared_as_role(name, None)
    }

    pub fn deallocate_prepared_as_role(&self, name: &str, role: Option<&str>) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let key = Self::prepared_stmt_key(role, name);
        db.prepared_stmts.remove(&key);
        Ok(())
    }

    // ---- Real-Time CDC / LISTEN / NOTIFY / Triggers ----

    pub fn notify(&self, channel: &str, payload: &str) -> Result<StreamEvent> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(db.event_bus.publish(channel, payload.to_string()))
    }

    pub fn poll_events(
        &self,
        channel: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<StreamEvent>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(db.event_bus.poll(channel, since_seq, limit))
    }

    pub fn create_trigger(&self, trig: TriggerDef) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::TriggerPut, &trig.encode_bin())?;
        db.eval_lsm.put_trigger(&trig)?;
        db.cached_triggers = db.eval_lsm.all_triggers().unwrap_or_default();
        self.has_span_triggers.store(
            db.cached_triggers.iter().any(|t| t.table_name == "spans"),
            Ordering::Release,
        );
        Ok(())
    }

    pub fn drop_trigger(&self, name: &str) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ver = now_unix_nanos();
        let mut payload = Vec::with_capacity(8 + name.len());
        payload.extend_from_slice(&ver.to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        db.wal.append(WalRecordType::TriggerDrop, &payload)?;
        db.eval_lsm.delete_trigger(name, ver)?;
        db.cached_triggers = db.eval_lsm.all_triggers().unwrap_or_default();
        self.has_span_triggers.store(
            db.cached_triggers.iter().any(|t| t.table_name == "spans"),
            Ordering::Release,
        );
        Ok(())
    }

    pub fn list_triggers(&self) -> Result<Vec<TriggerDef>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.all_triggers()
    }

    // ---- Live Async WAL Shipping Replication & Point-in-Time Recovery (PITR) ----

    /// Return the durably persisted last replicated leader LSN applied on this follower.
    pub fn last_replicated_lsn(&self) -> u64 {
        self.inner
            .read()
            .map(|db| db.last_replicated_lsn)
            .unwrap_or(0)
    }

    pub fn wal_entries_since(&self, from_lsn: u64, limit: usize) -> Result<Vec<WalEntry>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut entries = db.wal.read_entries_since(from_lsn, limit.clamp(1, 5000))?;
        let merkle_handle = db.merkle.read_handle();
        for entry in &mut entries {
            if entry.record_type == WalRecordType::Span
                && let Ok(mut sp) = Span::decode_bin(&entry.payload)
            {
                // Hydrate Merkle-DAG prompt history, output/tool blobs, and interned large
                // attributes so followers receive self-contained spans and never lose Merkle payloads!
                hydrate_span_with_handle(&mut sp, &merkle_handle)?;
                let json_str = sp.to_json().to_canonical_string();
                let mut payload =
                    Vec::with_capacity(REPLICATED_HYDRATED_SPAN_MAGIC.len() + json_str.len());
                payload.extend_from_slice(REPLICATED_HYDRATED_SPAN_MAGIC);
                payload.extend_from_slice(json_str.as_bytes());
                entry.payload = payload;
            }
        }
        Ok(entries)
    }

    /// Apply replicated WAL entries idempotently on a follower replica shard.
    pub fn apply_replicated_wal_entries(&self, entries: Vec<WalEntry>) -> Result<usize> {
        let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
        let prev_replicated_lsn = db.last_replicated_lsn;
        let mut applied = 0usize;
        let mut invalidated_span_mvs = false;
        for entry in entries {
            if entry.lsn <= db.last_replicated_lsn {
                continue;
            }
            match entry.record_type {
                WalRecordType::Span => {
                    let parsed_span: Option<(Span, Vec<u8>)> = if entry
                        .payload
                        .starts_with(REPLICATED_HYDRATED_SPAN_MAGIC)
                    {
                        let json_bytes = &entry.payload[REPLICATED_HYDRATED_SPAN_MAGIC.len()..];
                        if let Ok(json_str) = std::str::from_utf8(json_bytes)
                            && let Ok(jv) = crate::codec::json::parse(json_str)
                            && let Ok(mut sp) = Span::from_json(&jv)
                        {
                            // Clear leader-side refs and re-intern hydrated payloads into this
                            // follower's local Merkle-DAG store, flushing Merkle BEFORE WAL append!
                            sp.context_dag_head = None;
                            sp.context_depth = 0;
                            sp.output_blob_ref = None;
                            sp.tool_args_ref = None;
                            sp.tool_result_ref = None;
                            let mut merkle_touched = false;
                            if !sp.input_messages.is_empty() {
                                let (head, depth) =
                                    db.merkle.intern_messages(&sp.input_messages)?;
                                sp.context_dag_head = head;
                                sp.context_depth = depth;
                                merkle_touched = true;
                            }
                            if !sp.output_text.is_empty() {
                                sp.output_blob_ref =
                                    Some(db.merkle.intern_blob(sp.output_text.as_bytes())?);
                                merkle_touched = true;
                            }
                            if !sp.tool_args.is_empty() {
                                sp.tool_args_ref =
                                    Some(db.merkle.intern_blob(sp.tool_args.as_bytes())?);
                                merkle_touched = true;
                            }
                            if !sp.tool_result.is_empty() {
                                sp.tool_result_ref =
                                    Some(db.merkle.intern_blob(sp.tool_result.as_bytes())?);
                                merkle_touched = true;
                            }
                            for (ak, av) in sp.attributes.iter_mut() {
                                if ak.starts_with("__tdb_") {
                                    continue;
                                }
                                match av {
                                    JsonValue::String(s)
                                        if s.len() >= ATTR_INTERN_MIN_BYTES
                                            && !s.starts_with(ATTR_CDC_STR_PREFIX)
                                            && !s.starts_with(ATTR_CDC_JSON_PREFIX) =>
                                    {
                                        let info =
                                            db.merkle.put_blob_fastcdc_large(s.as_bytes())?;
                                        *av = JsonValue::String(format!(
                                            "{ATTR_CDC_STR_PREFIX}{}",
                                            info.blob_hash.to_hex()
                                        ));
                                        merkle_touched = true;
                                    }
                                    JsonValue::Object(_) | JsonValue::Array(_) => {
                                        let raw = av.to_canonical_string();
                                        if raw.len() >= ATTR_INTERN_MIN_BYTES {
                                            let info =
                                                db.merkle.put_blob_fastcdc_large(raw.as_bytes())?;
                                            *av = JsonValue::String(format!(
                                                "{ATTR_CDC_JSON_PREFIX}{}",
                                                info.blob_hash.to_hex()
                                            ));
                                            merkle_touched = true;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            if merkle_touched {
                                db.merkle.flush_local_batch(true)?;
                            }
                            sp.input_messages.clear();
                            sp.output_text.clear();
                            sp.tool_args.clear();
                            sp.tool_result.clear();
                            let wal_bin = sp.encode_bin();
                            Some((sp, wal_bin))
                        } else {
                            None
                        }
                    } else if let Ok(sp) = Span::decode_bin(&entry.payload) {
                        Some((sp, entry.payload.clone()))
                    } else {
                        None
                    };
                    if let Some((sp, wal_bin)) = parsed_span {
                        let lsn = db.wal.append(WalRecordType::Span, &wal_bin)?;
                        let auto_sketch = db.config.auto_sketch_embeddings;
                        if let Ok(mut idx) = db.indexes.write() {
                            let SecondaryIndexes {
                                ref mut fulltext,
                                ref mut vector,
                                ref mut dirty,
                                ..
                            } = *idx;
                            index_span_into_secondary(&sp, &db.merkle, fulltext, vector, auto_sketch);
                            *dirty = true;
                        }
                        db.span_memtable.insert_one(sp, lsn, wal_bin.len());
                        applied += 1;
                    }
                }
                WalRecordType::EvalPut => {
                    if let Ok(sc) = EvalScore::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::EvalPut, &entry.payload)?;
                        db.eval_lsm.put_score(&sc)?;
                        applied += 1;
                    }
                }
                WalRecordType::Memory => {
                    if let Ok(m) = MemoryRecord::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::Memory, &entry.payload)?;
                        db.eval_lsm.put_memory(&m)?;
                        applied += 1;
                    }
                }
                WalRecordType::UserTablePut => {
                    if let Ok(t) = UserTable::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::UserTablePut, &entry.payload)?;
                        db.eval_lsm.put_user_table(&t)?;
                        applied += 1;
                    }
                }
                WalRecordType::MediaAsset => {
                    if let Ok(a) = MediaAsset::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::MediaAsset, &entry.payload)?;
                        db.eval_lsm.put_media_asset(&a)?;
                        applied += 1;
                    }
                }
                WalRecordType::ComputerAction => {
                    if let Ok(c) = ComputerAction::decode_bin(&entry.payload) {
                        db.wal
                            .append(WalRecordType::ComputerAction, &entry.payload)?;
                        db.eval_lsm.put_computer_action(&c)?;
                        applied += 1;
                    }
                }
                WalRecordType::VoiceSession => {
                    if let Ok(vs) = VoiceSession::decode_bin(&entry.payload) {
                        db.wal
                            .append(WalRecordType::VoiceSession, &entry.payload)?;
                        db.eval_lsm.put_voice_session(&vs)?;
                        applied += 1;
                    }
                }
                WalRecordType::VoiceTurn => {
                    if let Ok(vt) = VoiceTurn::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::VoiceTurn, &entry.payload)?;
                        db.eval_lsm.put_voice_turn(&vt)?;
                        applied += 1;
                    }
                }
                WalRecordType::MediaTrack => {
                    if let Ok(mt) = MediaTrack::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::MediaTrack, &entry.payload)?;
                        db.eval_lsm.put_media_track(&mt)?;
                        applied += 1;
                    }
                }
                WalRecordType::MediaChunk => {
                    if let Some((tid, chunk)) = decode_media_chunk_wal(&entry.payload) {
                        db.wal.append(WalRecordType::MediaChunk, &entry.payload)?;
                        db.eval_lsm.put_media_chunk(&tid, &chunk)?;
                        applied += 1;
                    }
                }
                WalRecordType::RlGeneration => {
                    if let Ok(g) = PolicyGeneration::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::RlGeneration, &entry.payload)?;
                        db.eval_lsm.put_generation(&g)?;
                        applied += 1;
                    }
                }
                WalRecordType::RlSignal => {
                    if let Ok(s) = RlSignal::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::RlSignal, &entry.payload)?;
                        db.eval_lsm.put_rl_signal(&s)?;
                        applied += 1;
                    }
                }
                WalRecordType::EvalDelete => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(key) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::EvalDelete, &entry.payload)?;
                            db.eval_lsm.delete_score(key, ver)?;
                            applied += 1;
                        }
                    }
                }
                WalRecordType::UserTableDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::UserTableDrop, &entry.payload)?;
                            db.eval_lsm.delete_user_table(name, ver)?;
                            applied += 1;
                        }
                    }
                }
                WalRecordType::RolePut => {
                    if let Ok(r) = RoleDef::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::RolePut, &entry.payload)?;
                        db.eval_lsm.put_role(&r)?;
                        self.rebuild_auth_cache_locked(&db);
                        applied += 1;
                    }
                }
                WalRecordType::RoleDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::RoleDrop, &entry.payload)?;
                            db.eval_lsm.delete_role(name, ver)?;
                            self.rebuild_auth_cache_locked(&db);
                            applied += 1;
                        }
                    }
                }
                WalRecordType::PolicyPut => {
                    if let Ok(p) = RlsPolicy::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::PolicyPut, &entry.payload)?;
                        db.eval_lsm.put_policy(&p)?;
                        self.rebuild_auth_cache_locked(&db);
                        applied += 1;
                    }
                }
                WalRecordType::PolicyDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::PolicyDrop, &entry.payload)?;
                            db.eval_lsm.delete_policy(name, ver)?;
                            self.rebuild_auth_cache_locked(&db);
                            applied += 1;
                        }
                    }
                }
                WalRecordType::TriggerPut => {
                    if let Ok(t) = TriggerDef::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::TriggerPut, &entry.payload)?;
                        db.eval_lsm.put_trigger(&t)?;
                        db.cached_triggers = db.eval_lsm.all_triggers().unwrap_or_default();
                        self.has_span_triggers.store(
                            db.cached_triggers.iter().any(|tr| tr.table_name == "spans"),
                            Ordering::Release,
                        );
                        applied += 1;
                    }
                }
                WalRecordType::TriggerDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::TriggerDrop, &entry.payload)?;
                            db.eval_lsm.delete_trigger(name, ver)?;
                            db.cached_triggers = db.eval_lsm.all_triggers().unwrap_or_default();
                            self.has_span_triggers.store(
                                db.cached_triggers.iter().any(|tr| tr.table_name == "spans"),
                                Ordering::Release,
                            );
                            applied += 1;
                        }
                    }
                }
                WalRecordType::SecondaryIndex => {
                    if let Ok(idx) = SecondaryIndexDef::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::SecondaryIndex, &entry.payload)?;
                        db.eval_lsm.put_secondary_index(&idx)?;
                        applied += 1;
                    }
                }
                WalRecordType::SecondaryIndexDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal.append(WalRecordType::SecondaryIndexDrop, &entry.payload)?;
                            db.eval_lsm.delete_secondary_index(name, ver)?;
                            applied += 1;
                        }
                    }
                }
                WalRecordType::GdprPurgeUser => {
                    if let Some((ver, uid)) = decode_gdpr_wal_payload(&entry.payload) {
                        db.wal.append(WalRecordType::GdprPurgeUser, &entry.payload)?;
                        db.span_memtable.retain_active(|s| s.user_id != uid);
                        db.columnar.purge_matching(|s| s.user_id == uid)?;
                        for m in db.eval_lsm.all_memories()?.into_iter().filter(|m| m.user_id == uid) {
                            db.eval_lsm.delete_memory(&m.memory_id, ver)?;
                        }
                        for a in db.eval_lsm.all_media_assets()?.into_iter().filter(|a| a.user_id == uid) {
                            db.eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                        }
                        for c in db.eval_lsm.all_computer_actions()?.into_iter().filter(|c| c.user_id == uid) {
                            db.eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                        }
                        for s in db.eval_lsm.all_voice_sessions()?.into_iter().filter(|s| s.user_id == uid) {
                            db.eval_lsm.delete_voice_session(&s.lsm_key(), ver)?;
                        }
                        for t in db.eval_lsm.all_voice_turns()?.into_iter().filter(|t| t.user_id == uid) {
                            db.eval_lsm.delete_voice_turn(&t.lsm_key(), ver)?;
                        }
                        for trk in db.eval_lsm.all_media_tracks()?.into_iter().filter(|t| t.user_id == uid) {
                            db.eval_lsm.delete_media_track(&trk.lsm_key(), ver)?;
                        }
                        applied += 1;
                        invalidated_span_mvs = true;
                    }
                }
                WalRecordType::GdprPurgeTrace => {
                    if let Some((ver, tid_s)) = decode_gdpr_wal_payload(&entry.payload)
                        && let Ok(tid) = TraceId::parse_flexible(tid_s)
                    {
                        db.wal.append(WalRecordType::GdprPurgeTrace, &entry.payload)?;
                        let mut tset = HashSet::new();
                        tset.insert(tid);
                        db.span_memtable
                            .retain_active_for_traces(&tset, |s| s.trace_id != tid);
                        db.columnar.purge_matching(|s| s.trace_id == tid)?;
                        for sc in db.eval_lsm.scores_for_trace(&tid)? {
                            db.eval_lsm.delete_score(&sc.lsm_key(), ver)?;
                        }
                        for m in db.eval_lsm.all_memories()?.into_iter().filter(|m| m.source_trace_id == Some(tid)) {
                            db.eval_lsm.delete_memory(&m.memory_id, ver)?;
                        }
                        for a in db.eval_lsm.all_media_assets()?.into_iter().filter(|a| a.trace_id == tid) {
                            db.eval_lsm.delete_media_asset(&a.lsm_key(), ver)?;
                        }
                        for c in db.eval_lsm.all_computer_actions()?.into_iter().filter(|c| c.trace_id == tid) {
                            db.eval_lsm.delete_computer_action(&c.lsm_key(), ver)?;
                        }
                        for s in db.eval_lsm.all_voice_sessions()?.into_iter().filter(|s| s.trace_id == tid) {
                            db.eval_lsm.delete_voice_session(&s.lsm_key(), ver)?;
                        }
                        for t in db.eval_lsm.all_voice_turns()?.into_iter().filter(|t| t.trace_id == tid) {
                            db.eval_lsm.delete_voice_turn(&t.lsm_key(), ver)?;
                        }
                        for trk in db.eval_lsm.all_media_tracks()?.into_iter().filter(|t| t.trace_id == tid) {
                            db.eval_lsm.delete_media_track(&trk.lsm_key(), ver)?;
                        }
                        applied += 1;
                        invalidated_span_mvs = true;
                    }
                }
                WalRecordType::DatasetSnapshot => {
                    if let Ok(ds) = DatasetSnapshot::decode_bin(&entry.payload) {
                        db.wal
                            .append(WalRecordType::DatasetSnapshot, &entry.payload)?;
                        db.eval_lsm.put_dataset(&ds)?;
                        applied += 1;
                    }
                }
                WalRecordType::Experiment => {
                    if let Ok(exp) = Experiment::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::Experiment, &entry.payload)?;
                        db.eval_lsm.put_experiment(&exp)?;
                        applied += 1;
                    }
                }
                WalRecordType::Checkpoint => {
                    if let Ok(cp) = crate::model::eval::ReplayCheckpoint::decode_bin(&entry.payload)
                    {
                        db.wal.append(WalRecordType::Checkpoint, &entry.payload)?;
                        db.eval_lsm.put_checkpoint(&cp)?;
                        applied += 1;
                    }
                }
                WalRecordType::SensorFrame => {
                    if let Ok(f) = SensorFrame::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::SensorFrame, &entry.payload)?;
                        db.eval_lsm.put_sensor_frame(&f)?;
                        applied += 1;
                    }
                }
                WalRecordType::PlanGraph => {
                    if let Ok(p) = PlanGraph::decode_bin(&entry.payload) {
                        db.wal.append(WalRecordType::PlanGraph, &entry.payload)?;
                        db.eval_lsm.put_plan(&p)?;
                        applied += 1;
                    }
                }
                WalRecordType::MaterializedView => {
                    if let Ok(mv) = MaterializedView::decode_bin(&entry.payload) {
                        db.wal
                            .append(WalRecordType::MaterializedView, &entry.payload)?;
                        db.eval_lsm.put_materialized_view(&mv)?;
                        applied += 1;
                    }
                }
                WalRecordType::MaterializedViewDrop => {
                    if entry.payload.len() >= 8 {
                        let ver = u64::from_le_bytes(entry.payload[0..8].try_into().unwrap());
                        if let Ok(name) = std::str::from_utf8(&entry.payload[8..]) {
                            db.wal
                                .append(WalRecordType::MaterializedViewDrop, &entry.payload)?;
                            db.eval_lsm.delete_materialized_view(name, ver)?;
                            applied += 1;
                        }
                    }
                }
                WalRecordType::RebalancePruneSpans => {
                    if entry.payload.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(&entry.payload);
                        let tid = TraceId(b);
                        db.wal
                            .append(WalRecordType::RebalancePruneSpans, &entry.payload)?;
                        let mut tset = HashSet::with_capacity(1);
                        tset.insert(tid);
                        db.span_memtable
                            .retain_active_for_traces(&tset, |s| s.trace_id != tid);
                        let _ = soft_delete_traces_segments_inner(&mut db, &tset, |sid| {
                            self.branches.is_segment_pinned(sid)
                        })?;
                        applied += 1;
                        invalidated_span_mvs = true;
                    }
                }
                WalRecordType::FlushMarker => {}
            }
            db.last_replicated_lsn = db.last_replicated_lsn.max(entry.lsn);
        }
        if db.last_replicated_lsn > prev_replicated_lsn {
            persist_replicated_lsn(&db.config.data_dir.join("wal"), db.last_replicated_lsn)?;
        }
        if applied > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        drop(db);
        if invalidated_span_mvs {
            self.mv_catalog.invalidate_span_coverage();
        }
        Ok(applied)
    }

    /// Pull & apply new WAL records from a remote leader shard over HTTP (`/api/v1/replication/wal`).
    pub fn replicate_from_leader(&self, leader_url: &str) -> Result<usize> {
        let default_key = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .config
            .api_keys
            .first()
            .cloned();
        self.replicate_from_leader_with_key(leader_url, default_key.as_deref())
    }

    /// Pull & apply new WAL records from a remote leader shard over HTTP with optional `X-API-Key` authentication.
    pub fn replicate_from_leader_with_key(
        &self,
        leader_url: &str,
        api_key: Option<&str>,
    ) -> Result<usize> {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::time::Duration;

        let from_lsn = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .last_replicated_lsn;
        let host_port = leader_url
            .trim()
            .strip_prefix("http://")
            .unwrap_or(leader_url.trim())
            .trim_end_matches('/');
        let mut stream = TcpStream::connect(host_port)?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        let auth_hdr = match api_key {
            Some(k) if !k.is_empty() => {
                let safe_k: String = k.chars().filter(|&c| c != '\r' && c != '\n').collect();
                format!("X-API-Key: {safe_k}\r\n")
            }
            _ => String::new(),
        };
        let req = format!(
            "GET /api/v1/replication/wal?from_lsn={from_lsn}&limit=1000 HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| DbError::Http("malformed leader replication response".into()))?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = String::from_utf8_lossy(&raw[split + 4..]);
        if status != 200 {
            return Err(DbError::Http(format!(
                "leader replication HTTP {status}: {body}"
            )));
        }
        let val = crate::codec::json::parse(&body)?;
        let arr = val
            .get("entries")
            .and_then(|v| v.as_array())
            .ok_or_else(|| DbError::Http("replication payload missing entries".into()))?;
        let mut entries = Vec::with_capacity(arr.len());
        for item in arr {
            let lsn = item.get("lsn").and_then(|v| v.as_u64()).unwrap_or(0);
            let rtype = item.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
            let b64 = item
                .get("payload_b64")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let payload = crate::codec::base64::base64_decode(b64)?;
            entries.push(WalEntry {
                lsn,
                record_type: WalRecordType::from_u8(rtype)?,
                payload,
            });
        }
        self.apply_replicated_wal_entries(entries)
    }

    /// Postgres-style Point-in-Time Recovery (PITR):
    /// Replays archived + active WAL records from `source_dir` up to exact `target_lsn` into a fresh `target_dir`!
    pub fn restore_pitr(
        source_dir: impl AsRef<Path>,
        target_dir: impl AsRef<Path>,
        target_lsn: u64,
    ) -> Result<usize> {
        let (src, dst) = validate_pitr_paths(source_dir.as_ref(), target_dir.as_ref())?;
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&dst)?;

        // Copy content-addressed chunks so Merkle-DAG message/media references resolve cleanly
        let src_chunks = src.join("chunks");
        if src_chunks.exists() {
            let dst_chunks = dst.join("chunks");
            fs::create_dir_all(&dst_chunks)?;
            for e in fs::read_dir(&src_chunks)? {
                let p = e?.path();
                if p.is_file()
                    && let Some(n) = p.file_name() {
                        fs::copy(&p, dst_chunks.join(n))?;
                    }
            }
        }

        let entries = read_wal_history_up_to_with_keyring(&src, target_lsn, None)?;
        let restored_db = TrajectDb::open(DbConfig::new(&dst))?;
        let replayed = restored_db.apply_replicated_wal_entries(entries)?;
        restored_db.flush()?;
        Ok(replayed)
    }

    /// Encrypted-aware Point-in-Time Recovery (PITR) using a KMS `KeyRing`.
    pub fn restore_point_in_time_with_keyring(
        source_dir: impl AsRef<Path>,
        target_dir: impl AsRef<Path>,
        target_lsn: u64,
        key_ring: Option<KeyRing>,
    ) -> Result<usize> {
        let (src, dst) = validate_pitr_paths(source_dir.as_ref(), target_dir.as_ref())?;
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&dst)?;

        let src_chunks = src.join("chunks");
        if src_chunks.exists() {
            let dst_chunks = dst.join("chunks");
            fs::create_dir_all(&dst_chunks)?;
            for e in fs::read_dir(&src_chunks)? {
                let p = e?.path();
                if p.is_file()
                    && let Some(n) = p.file_name()
                {
                    fs::copy(&p, dst_chunks.join(n))?;
                }
            }
        }

        let entries = read_wal_history_up_to_with_keyring(&src, target_lsn, key_ring.as_ref())?;
        let mut cfg = DbConfig::new(&dst);
        cfg.key_ring = key_ring;
        let restored_db = TrajectDb::open(cfg)?;
        let replayed = restored_db.apply_replicated_wal_entries(entries)?;
        restored_db.flush()?;
        Ok(replayed)
    }

    // ---- Datasets, Experiments, Replay, Search, Integrity ----

    pub fn put_dataset(&self, snapshot: DatasetSnapshot) -> Result<DatasetSnapshot> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal
            .append(WalRecordType::DatasetSnapshot, &snapshot.encode_bin())?;
        db.eval_lsm.put_dataset(&snapshot)?;
        Ok(snapshot)
    }

    pub fn promote_traces_to_dataset(
        &self,
        name: &str,
        trace_ids: &[TraceId],
        description: &str,
    ) -> Result<DatasetSnapshot> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let prev = db.eval_lsm.get_dataset(name, None)?;
        let (version, parent_version, mut items) = match prev {
            Some(p) => (p.version + 1, Some(p.version), p.items),
            None => (1, None, Vec::new()),
        };

        let mut existing_traces: HashSet<TraceId> =
            items.iter().filter_map(|i| i.source_trace_id).collect();
        for &tid in trace_ids {
            if !existing_traces.insert(tid) {
                continue;
            }
            let spans = load_trace_spans_inner(&db, &tid)?;
            let root_sid = spans.first().map(|s| s.span_id);
            let mut meta = BTreeMap::new();
            if let Some(first) = spans.first() {
                if !first.agent_name.is_empty() {
                    meta.insert("agent_name".into(), JsonValue::String(first.agent_name.clone()));
                }
                if !first.model.is_empty() {
                    meta.insert("model".into(), JsonValue::String(first.model.clone()));
                }
            }
            items.push(DatasetItem {
                item_id: format!("trace_{}", &tid.to_hex()[..12]),
                input: None,
                expected: None,
                source_trace_id: Some(tid),
                source_span_id: root_sid,
                metadata: meta,
                tags: vec!["promoted_from_prod".into()],
            });
        }

        let snap = DatasetSnapshot {
            name: name.to_string(),
            version,
            parent_version,
            description: description.to_string(),
            created_ns: now_unix_nanos(),
            items,
        };
        db.wal.append(WalRecordType::DatasetSnapshot, &snap.encode_bin())?;
        db.eval_lsm.put_dataset(&snap)?;
        Ok(snap)
    }

    pub fn get_dataset(&self, name: &str, version: Option<u32>) -> Result<Option<DatasetSnapshot>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.eval_lsm.get_dataset(name, version)
    }

    pub fn resolve_dataset_item_messages(&self, item: &DatasetItem) -> Result<Vec<ChatMessage>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(tid) = item.source_trace_id else {
            return Ok(Vec::new());
        };
        let spans = load_trace_spans_inner(&db, &tid)?;
        let head = item
            .source_span_id
            .and_then(|sid| spans.iter().find(|s| s.span_id == sid).and_then(|s| s.context_dag_head))
            .or_else(|| spans.iter().find_map(|s| s.context_dag_head));
        match head {
            Some(h) => db.merkle.reconstruct_messages(h),
            None => Ok(Vec::new()),
        }
    }

    pub fn put_experiment(&self, exp: Experiment) -> Result<()> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.wal.append(WalRecordType::Experiment, &exp.encode_bin())?;
        db.eval_lsm.put_experiment(&exp)?;
        Ok(())
    }

    pub fn get_trace_spans(&self, trace_id: &TraceId) -> Result<Vec<Span>> {
        if let Some(ref s3_eng) = self.stateless_s3 {
            // Bloom-pruned per-segment lookup via `StatelessS3ServerEngine::read_trace_spans`
            // (NO full S3 scan; already applies cross-segment `SpanLwwKey` LWW + tombstone suppression!).
            let mut spans = s3_eng.read_trace_spans(*trace_id)?;
            for sp in &mut spans {
                restore_stateless_inline_payloads(sp);
            }
            spans.sort_by_key(|a| (a.start_ns, a.step_index));
            return Ok(spans);
        }
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        load_trace_spans_inner(&db, trace_id)
    }

    /// Look up spans for a raw trace ID string (accepting canonical 32-hex, dashed UUIDs,
    /// ULIDs, or arbitrary string trace IDs via [`TraceId::parse_lossless`]).
    pub fn get_trace_spans_by_str(&self, raw_trace_id: &str) -> Result<Vec<Span>> {
        let (tid, _) = TraceId::parse_lossless(raw_trace_id);
        if tid.is_zero() {
            return Ok(Vec::new());
        }
        self.get_trace_spans(&tid)
    }

    pub fn get_trace_spans_hydrated(&self, trace_id: &TraceId) -> Result<Vec<Span>> {
        if self.stateless_s3.is_some() {
            return self.get_trace_spans(trace_id);
        }
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut spans = load_trace_spans_inner(&db, trace_id)?;
        for s in &mut spans {
            hydrate_span_inner(s, &db.merkle)?;
        }
        Ok(spans)
    }

    /// Look up hydrated spans for a raw trace ID string (dashed UUID or arbitrary string).
    pub fn get_trace_spans_hydrated_by_str(&self, raw_trace_id: &str) -> Result<Vec<Span>> {
        let (tid, _) = TraceId::parse_lossless(raw_trace_id);
        if tid.is_zero() {
            return Ok(Vec::new());
        }
        self.get_trace_spans_hydrated(&tid)
    }

    pub fn get_trace_tree(&self, trace_id: &TraceId) -> Result<TraceTree> {
        let spans = self.get_trace_spans(trace_id)?;
        if spans.is_empty() {
            return Err(DbError::NotFound(format!("trace {}", trace_id.to_hex())));
        }
        Ok(TraceTree::build(*trace_id, spans))
    }

    /// Build a [`TraceTree`] for a raw trace ID string (accepting dashed UUIDs & arbitrary strings).
    pub fn get_trace(&self, raw_trace_id: &str) -> Result<TraceTree> {
        let (tid, _) = TraceId::parse_lossless(raw_trace_id);
        if tid.is_zero() {
            return Err(DbError::NotFound(format!("trace {raw_trace_id}")));
        }
        self.get_trace_tree(&tid)
    }

    pub fn reconstruct_messages(&self, head: Hash256) -> Result<Vec<ChatMessage>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.reconstruct_messages(head)
    }

    pub fn analyze_prompt_cache(&self, trace_id: &TraceId) -> Result<PromptCacheReport> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut spans = load_trace_spans_inner(&db, trace_id)?;
        spans.sort_by_key(|s| (s.start_ns, s.step_index));
        let turns: Vec<(SpanId, u32, Hash256)> = spans
            .iter()
            .filter_map(|s| s.context_dag_head.map(|h| (s.span_id, s.step_index, h)))
            .collect();
        db.merkle.analyze_prefix_reuse(&turns)
    }

    pub fn diff_experiments(
        &self,
        exp_a: &str,
        exp_b: &str,
        metric: &str,
    ) -> Result<ExperimentDiffReport> {
        let mut exp_set = HashSet::new();
        exp_set.insert(exp_a.to_string());
        exp_set.insert(exp_b.to_string());
        let filter = SpanScanFilter {
            experiment_ids: Some(&exp_set),
            ..Default::default()
        };
        let spans = self.scan_spans_bounded(&filter)?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let items_a = collect_experiment_traces(exp_a, metric, &spans, &scores);
        let items_b = collect_experiment_traces(exp_b, metric, &spans, &scores);
        Ok(diff_experiments(exp_a, exp_b, metric, &items_a, &items_b))
    }

    pub fn pareto_experiments(&self, metric: &str) -> Result<(Vec<ExperimentSummary>, Vec<String>)> {
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let scores = db.eval_lsm.all_scores()?;
        let exps = db.eval_lsm.all_experiments()?;
        let mut exp_ids: HashSet<String> = exps.into_iter().map(|e| e.experiment_id).collect();
        for s in &spans {
            if !s.experiment_id.is_empty() {
                exp_ids.insert(s.experiment_id.clone());
            }
        }
        let mut summaries = Vec::new();
        for eid in exp_ids {
            let items = collect_experiment_traces(&eid, metric, &spans, &scores);
            if !items.is_empty() {
                summaries.push(summarize_experiment(&eid, &items));
            }
        }
        summaries.sort_by(|a, b| b.mean_score.total_cmp(&a.mean_score));
        let frontier = pareto_frontier(&summaries);
        Ok((summaries, frontier))
    }

    pub fn diff_trajectories(
        &self,
        trace_a: &TraceId,
        trace_b: &TraceId,
    ) -> Result<TrajectoryDiffReport> {
        let sa = self.get_trace_spans(trace_a)?;
        let sb = self.get_trace_spans(trace_b)?;
        if sa.is_empty() {
            return Err(DbError::NotFound(format!("trace {}", trace_a.to_hex())));
        }
        if sb.is_empty() {
            return Err(DbError::NotFound(format!("trace {}", trace_b.to_hex())));
        }
        Ok(diff_trajectories(*trace_a, sa, *trace_b, sb))
    }

    pub fn create_replay_plan(&self, trace_id: &TraceId, target_step: u32) -> Result<ReplayPlan> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let spans = load_trace_spans_inner(&db, trace_id)?;
        let plan = build_replay_plan(*trace_id, spans, target_step, &db.merkle)?;
        db.wal
            .append(WalRecordType::Checkpoint, &plan.checkpoint.encode_bin())?;
        db.eval_lsm.put_checkpoint(&plan.checkpoint)?;
        Ok(plan)
    }

    pub fn search_fulltext(&self, query: &str, limit: usize) -> Result<Vec<SearchHit>> {
        self.sync_secondary_indexes();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let idx = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.fulltext.search(query, limit.min(10_000)))
    }

    pub fn search_vector_text(&self, query_text: &str, k: usize) -> Result<Vec<VectorHit>> {
        self.sync_secondary_indexes();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let idx = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let emb = embed_text_sketch(query_text, idx.vector.dim());
        Ok(idx.vector.search(&emb, k.min(10_000)))
    }

    pub fn search_vector_raw(&self, query_vec: &[f32], k: usize) -> Result<Vec<VectorHit>> {
        self.sync_secondary_indexes();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let idx = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(ref ivf) = idx.ivf_vector
            && ivf.dim() == query_vec.len()
            && (idx.vector.is_empty() || ivf.len() as usize > idx.vector.len())
        {
            return ivf.search(query_vec, k.min(10_000), 0, None);
        }
        Ok(idx.vector.search(query_vec, k.min(10_000)))
    }

    /// Build a disk-paged billion-scale IVF-RaBitQ + SQ8 + lossless `TV01` vector index
    /// (`indexes/vectors.tivf`), persist atomically to disk, and hot-attach it in bounded RAM.
    pub fn build_ivf_vector_index(
        &self,
        items: &[IvfVectorItem],
        cfg: &IvfBuildConfig,
    ) -> Result<IvfIndexSummary> {
        let (tivf_path, db_key_ring) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (
                db.config.data_dir.join("indexes").join("vectors.tivf"),
                db.config.resolved_key_ring(),
            )
        };
        let mut eff_cfg = cfg.clone();
        if eff_cfg.key_ring.is_none() {
            eff_cfg.key_ring = db_key_ring.filter(|kr| kr.has_master_key());
        }
        let built = Arc::new(IvfVectorIndex::build_and_save(items, &eff_cfg, &tivf_path)?);
        let summary = built.summary();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut idx = db
            .indexes
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        idx.ivf_vector = Some(built);
        Ok(summary)
    }

    /// Attach a stateless Cold S3/GCS `.tivf` IVF-RaBitQ vector index using only 2 tiny Range GETs.
    pub fn attach_remote_ivf_vector_index(
        &self,
        remote_key: &str,
        file_bytes: u64,
        store: Arc<dyn ObjectStore>,
    ) -> Result<IvfIndexSummary> {
        let db_key_ring = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.config
                .resolved_key_ring()
                .filter(|kr| kr.has_master_key())
        };
        let remote = Arc::new(IvfVectorIndex::open_remote_with_keyring(
            remote_key,
            file_bytes,
            store,
            db_key_ring,
        )?);
        let summary = remote.summary();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut idx = db
            .indexes
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        idx.ivf_vector = Some(remote);
        Ok(summary)
    }

    /// Execute disk/S3-paged IVF-RaBitQ Top-K search with inline ACORN-style tenant pre-filtering.
    pub fn search_vector_ivf(
        &self,
        query_vec: &[f32],
        k: usize,
        nprobe: usize,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<VectorHit>, IvfSearchStats)> {
        let ivf = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let idx = db
                .indexes
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            idx.ivf_vector.clone()
        };
        match ivf {
            Some(index) => index.search_with_stats(query_vec, k.min(10_000), nprobe, tenant_id),
            None => {
                // Fail-closed on tenant-filtered HNSW fallback: never return unfiltered HNSW
                // hits when a caller explicitly requested `tenant_id = Some(...)`!
                if let Some(want_t) = tenant_id {
                    let over_k = (k.saturating_mul(8)).clamp(64, 10_000);
                    let raw_hits = self.search_vector_raw(query_vec, over_k)?;
                    let mut filtered = Vec::with_capacity(k.min(raw_hits.len()));
                    let mut filtered_out = 0usize;
                    for h in raw_hits {
                        let matches_tenant = self
                            .get_trace_spans(&h.trace_id)
                            .ok()
                            .map(|spans| {
                                spans.iter().any(|sp| {
                                    sp.span_id == h.span_id
                                        && ["project_id", "org_id", "workspace_id", "customer_id", "tenant_id"]
                                            .iter()
                                            .any(|key| {
                                                sp.attributes.get(*key).and_then(|v| v.as_str())
                                                    == Some(want_t)
                                            })
                                })
                            })
                            .unwrap_or(false);
                        if matches_tenant {
                            filtered.push(h);
                            if filtered.len() >= k {
                                break;
                            }
                        } else {
                            filtered_out += 1;
                        }
                    }
                    let st = IvfSearchStats {
                        tenant_filtered_out: filtered_out,
                        ..Default::default()
                    };
                    Ok((filtered, st))
                } else {
                    let hits = self.search_vector_raw(query_vec, k)?;
                    Ok((hits, IvfSearchStats::default()))
                }
            }
        }
    }

    /// Return footprint & metadata summary for the attached `.tivf` index (if built/attached).
    pub fn ivf_vector_summary(&self) -> Result<Option<IvfIndexSummary>> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let idx = db
            .indexes
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(idx.ivf_vector.as_ref().map(|v| v.summary()))
    }

    pub fn search_hybrid(&self, query: &str, limit: usize) -> Result<Vec<HybridSearchHit>> {
        self.sync_secondary_indexes();
        let limit = limit.clamp(1, 1000);
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let fetch = (limit.saturating_mul(3)).clamp(20, 10_000);
        let (bm25_hits, vec_hits) = {
            let idx = db
                .indexes
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let b = idx.fulltext.search(query, fetch);
            let qvec = embed_text_sketch(query, idx.vector.dim());
            let v = idx.vector.search(&qvec, fetch);
            (b, v)
        };

        let rrf_k = 60.0f64;
        type FusedEntry = (f64, Option<usize>, Option<usize>, Option<f32>);
        let mut fused: HashMap<(TraceId, SpanId), FusedEntry> = HashMap::new();

        for (rank, h) in bm25_hits.iter().enumerate() {
            let e = fused
                .entry((h.doc_ref.trace_id, h.doc_ref.span_id))
                .or_insert((0.0, None, None, None));
            e.0 += 1.0 / (rrf_k + (rank + 1) as f64);
            e.1 = Some(rank + 1);
        }
        for (rank, h) in vec_hits.iter().enumerate() {
            let e = fused
                .entry((h.trace_id, h.span_id))
                .or_insert((0.0, None, None, None));
            e.0 += 1.0 / (rrf_k + (rank + 1) as f64);
            e.2 = Some(rank + 1);
            e.3 = Some(h.similarity);
        }

        let mut ranked: Vec<_> = fused.into_iter().collect();
        ranked.sort_by(|a, b| b.1 .0.total_cmp(&a.1 .0));
        ranked.truncate(limit);

        let mut out = Vec::with_capacity(ranked.len());
        for ((tid, sid), (rrf_score, bm25_rank, vector_rank, vector_similarity)) in ranked {
            let preview = if let Some(mut s) = load_trace_spans_inner(&db, &tid)?
                .into_iter()
                .find(|s| s.span_id == sid)
            {
                hydrate_span_inner(&mut s, &db.merkle)?;
                let snippet = if !s.status_message.is_empty() {
                    s.status_message.clone()
                } else if !s.output_text.is_empty() {
                    s.output_text.clone()
                } else if !s.tool_result.is_empty() {
                    s.tool_result.clone()
                } else {
                    s.name.clone()
                };
                format!(
                    "[{} {}] {}",
                    s.kind.as_str(),
                    s.tool_name,
                    snippet.chars().take(120).collect::<String>()
                )
            } else {
                String::new()
            };
            out.push(HybridSearchHit {
                trace_id: tid,
                span_id: sid,
                rrf_score,
                bm25_rank,
                vector_rank,
                vector_similarity,
                span_preview: preview,
            });
        }
        Ok(out)
    }

    pub fn cluster_failures(
        &self,
        k: usize,
        experiment_filter: Option<&str>,
    ) -> Result<Vec<FailureCluster>> {
        self.cluster_entities("failures", k, experiment_filter, None, None)
    }

    /// General-purpose, lock-free, strictly tenant-RLS-isolated semantic clustering across
    /// `failures` (ERROR spans), `spans`, `traces`, `users`, or `sessions`/`conversations`!
    ///
    /// - Enforces all `spans`/`*` RLS policies for `role` BEFORE clustering (zero cross-tenant leakage!).
    /// - Releases `DbInner::read()` BEFORE Merkle payload hydration & k-means++ CPU!
    /// - Groups spans by entity (`trace_id`, `user_id`, `conversation_id`) when clustering traces/users/sessions!
    pub fn cluster_entities(
        &self,
        entity: &str,
        k: usize,
        experiment_filter: Option<&str>,
        where_clause: Option<&crate::query::ast::Expr>,
        role: Option<&str>,
    ) -> Result<Vec<FailureCluster>> {
        self.sync_secondary_indexes();
        let ent = entity.trim().to_ascii_lowercase();
        let only_errors = ent.is_empty() || ent == "failures" || ent == "errors";

        let target_entity_table: Option<&'static str> = match ent.as_str() {
            "traces" | "trace" => Some("traces"),
            "users" | "user" | "end_users" => Some("users"),
            "sessions" | "session" | "conversations" | "conversation" => Some("conversations"),
            _ => None,
        };

        // 1. Resolve RBAC (`allowed_tables`) & BOTH span + entity RLS policies under brief lock!
        let (span_rls_policies, entity_rls_policies, merkle_handle, dim) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut span_pols = Vec::new();
            let mut ent_pols = Vec::new();
            if let Some(rn) = role {
                let Some(rdef) = db.eval_lsm.get_role(rn)? else {
                    return Err(DbError::PermissionDenied(format!(
                        "unknown role '{rn}'"
                    )));
                };
                if !rdef.is_superuser {
                    if !rdef.allowed_tables.is_empty() {
                        if !rdef.allowed_tables.contains("spans") {
                            return Err(DbError::PermissionDenied(format!(
                                "role '{}' lacks SELECT privilege on table 'spans'",
                                rdef.role_name
                            )));
                        }
                        if let Some(etbl) = target_entity_table {
                            let allowed_ent = if etbl == "conversations" {
                                rdef.allowed_tables.contains("conversations")
                                    || rdef.allowed_tables.contains("sessions")
                            } else {
                                rdef.allowed_tables.contains(etbl)
                            };
                            if !allowed_ent {
                                return Err(DbError::PermissionDenied(format!(
                                    "role '{}' lacks SELECT privilege on table '{etbl}'",
                                    rdef.role_name
                                )));
                            }
                        }
                    }
                    for p in db.eval_lsm.all_policies()? {
                        if p.role_name.eq_ignore_ascii_case(rn) {
                            if p.table_name == "spans" || p.table_name == "*" {
                                span_pols.push(p.clone());
                            }
                            if let Some(etbl) = target_entity_table
                                && (p.table_name == etbl
                                    || (etbl == "conversations" && p.table_name == "sessions"))
                            {
                                ent_pols.push(p);
                            }
                        }
                    }
                }
            }
            let mh = db.merkle.read_handle();
            let dim = db
                .indexes
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .vector
                .dim();
            (span_pols, ent_pols, mh, dim)
        };
        // `DbInner::read()` is DROPPED here — zero writer stalls during scan, Merkle I/O, or k-means!

        // Push span RLS (+ entity-key-invariant entity RLS) directly into `SpanScanFilter` so
        // foreign-tenant segments are Bloom-pruned AND foreign spans NEVER count toward the 50k cap!
        let mut scan_rls_policies = span_rls_policies.clone();
        for pol in &entity_rls_policies {
            let col = pol.filter_column.to_ascii_lowercase();
            let is_invariant_key = match target_entity_table {
                Some("traces") => col == "trace_id",
                Some("users") => col == "user_id",
                _ => false,
            };
            if is_invariant_key {
                scan_rls_policies.push(pol.clone());
            }
        }
        let has_deferred_entity_rls = !entity_rls_policies.is_empty()
            && scan_rls_policies.len() == span_rls_policies.len();

        let exp_set: Option<HashSet<String>> = experiment_filter.map(|ef| {
            let mut s = HashSet::new();
            s.insert(ef.to_string());
            s
        });
        let filter = SpanScanFilter {
            experiment_ids: exp_set.as_ref(),
            status: if only_errors {
                Some(SpanStatus::Error)
            } else {
                None
            },
            rls_policies: if scan_rls_policies.is_empty() {
                None
            } else {
                Some(scan_rls_policies.as_slice())
            },
            // Only cap at 50k AFTER span RLS filtering; if an unpushed entity-only RLS policy exists,
            // do not prematurely cap before entity-level RLS so another tenant's spans cannot starve!
            limit: if has_deferred_entity_rls {
                None
            } else {
                Some(50_000)
            },
            ..Default::default()
        };
        let raw_spans = self.scan_spans_bounded(&filter)?;

        let mut filtered: Vec<Span> = Vec::new();
        for mut s in raw_spans {
            if only_errors && s.status != SpanStatus::Error {
                continue;
            }
            if let Some(ef) = experiment_filter
                && s.experiment_id != ef
            {
                continue;
            }
            if !span_rls_policies.is_empty() && !span_matches_rls_policies(&s, &span_rls_policies) {
                continue;
            }
            // Hydrate Merkle payloads lock-free before WHERE / text sketch!
            let _ = hydrate_span_with_handle(&mut s, &merkle_handle);
            if let Some(wc) = where_clause
                && !crate::query::executor::eval_where_on_span(wc, &s)
            {
                continue;
            }
            filtered.push(s);
        }

        if filtered.is_empty() {
            return Ok(Vec::new());
        }

        let mut items: Vec<FailureItem> = Vec::new();
        match ent.as_str() {
            "traces" | "trace" => {
                let mut by_trace: BTreeMap<TraceId, Vec<Span>> = BTreeMap::new();
                for sp in filtered {
                    by_trace.entry(sp.trace_id).or_default().push(sp);
                }
                for (tid, sps) in by_trace {
                    let mut text = String::new();
                    let mut user_id = String::new();
                    let mut conv_id = String::new();
                    let mut agent_name = String::new();
                    let mut model = String::new();
                    let mut experiment_id = String::new();
                    let mut generation_id = String::new();
                    let mut root_name = String::new();
                    let mut root_start = u64::MAX;
                    let mut top_tool = String::new();
                    let mut min_start = u64::MAX;
                    let mut max_end = 0u64;
                    let mut cost = 0.0f64;
                    let mut has_err = false;
                    let first_sid = sps[0].span_id;
                    for s in &sps {
                        if user_id.is_empty() && !s.user_id.is_empty() {
                            user_id = s.user_id.clone();
                        }
                        if conv_id.is_empty() {
                            if !s.conversation_id.is_empty() {
                                conv_id = s.conversation_id.clone();
                            } else if !s.session_id.is_empty() {
                                conv_id = s.session_id.clone();
                            }
                        }
                        if agent_name.is_empty() && !s.agent_name.is_empty() {
                            agent_name = s.agent_name.clone();
                        }
                        if model.is_empty() && !s.model.is_empty() {
                            model = s.model.clone();
                        }
                        if experiment_id.is_empty() && !s.experiment_id.is_empty() {
                            experiment_id = s.experiment_id.clone();
                        }
                        if generation_id.is_empty() && !s.generation_id.is_empty() {
                            generation_id = s.generation_id.clone();
                        }
                        if s.start_ns < root_start && !s.name.is_empty() {
                            root_start = s.start_ns;
                            root_name = s.name.clone();
                        }
                        if top_tool.is_empty() && !s.tool_name.is_empty() {
                            top_tool = s.tool_name.clone();
                        }
                        min_start = min_start.min(s.start_ns);
                        max_end = max_end.max(s.end_ns);
                        cost += s.cost_usd;
                        if s.status == SpanStatus::Error {
                            has_err = true;
                        }
                        if text.len() < 1024 {
                            let piece = format!(
                                "{} {} {} {} ",
                                s.name, s.tool_name, s.status_message, s.output_text
                            );
                            text.push_str(&piece.chars().take(256).collect::<String>());
                        }
                    }
                    let tid_hex = tid.to_hex();
                    let status_s = if has_err { "ERROR" } else { "OK" };
                    if !entity_rls_policies.is_empty()
                        && !entity_matches_rls_policies(
                            &[
                                ("trace_id", tid_hex.as_str()),
                                ("name", root_name.as_str()),
                                ("user_id", user_id.as_str()),
                                ("conversation_id", conv_id.as_str()),
                                ("session_id", conv_id.as_str()),
                                ("agent_name", agent_name.as_str()),
                                ("model", model.as_str()),
                                ("experiment_id", experiment_id.as_str()),
                                ("generation_id", generation_id.as_str()),
                                ("status", status_s),
                            ],
                            &sps,
                            &entity_rls_policies,
                        )
                    {
                        continue;
                    }
                    let summary = text.trim().to_string();
                    let emb = embed_text_sketch(&summary, dim);
                    items.push(FailureItem {
                        trace_id: tid,
                        span_id: first_sid,
                        tool_name: top_tool,
                        summary_text: summary,
                        embedding: emb,
                        user_id,
                        start_ns: if min_start == u64::MAX { 0 } else { min_start },
                        duration_ms: max_end.saturating_sub(min_start.min(max_end)) as f64 / 1e6,
                        cost_usd: cost,
                        is_error: has_err,
                        entity_id: tid_hex,
                    });
                }
            }
            "users" | "user" | "end_users" => {
                let mut by_user: BTreeMap<String, Vec<Span>> = BTreeMap::new();
                for sp in filtered {
                    let uid = if sp.user_id.is_empty() {
                        "anonymous".to_string()
                    } else {
                        sp.user_id.clone()
                    };
                    by_user.entry(uid).or_default().push(sp);
                }
                for (uid, sps) in by_user {
                    if !entity_rls_policies.is_empty()
                        && !entity_matches_rls_policies(
                            &[("user_id", uid.as_str())],
                            &sps,
                            &entity_rls_policies,
                        )
                    {
                        continue;
                    }
                    let mut text = String::new();
                    let mut top_tool = String::new();
                    let mut min_start = u64::MAX;
                    let mut dur_sum = 0.0f64;
                    let mut cost = 0.0f64;
                    let mut has_err = false;
                    let first_tid = sps[0].trace_id;
                    let first_sid = sps[0].span_id;
                    for s in &sps {
                        if top_tool.is_empty() && !s.tool_name.is_empty() {
                            top_tool = s.tool_name.clone();
                        }
                        min_start = min_start.min(s.start_ns);
                        dur_sum += s.duration_ms();
                        cost += s.cost_usd;
                        if s.status == SpanStatus::Error {
                            has_err = true;
                        }
                        if text.len() < 1024 {
                            let piece = format!(
                                "{} {} {} {} ",
                                s.model, s.tool_name, s.status_message, s.output_text
                            );
                            text.push_str(&piece.chars().take(256).collect::<String>());
                        }
                    }
                    let summary = text.trim().to_string();
                    let emb = embed_text_sketch(&summary, dim);
                    items.push(FailureItem {
                        trace_id: first_tid,
                        span_id: first_sid,
                        tool_name: top_tool,
                        summary_text: summary,
                        embedding: emb,
                        user_id: uid.clone(),
                        start_ns: if min_start == u64::MAX { 0 } else { min_start },
                        duration_ms: dur_sum / sps.len().max(1) as f64,
                        cost_usd: cost,
                        is_error: has_err,
                        entity_id: uid,
                    });
                }
            }
            "sessions" | "session" | "conversations" | "conversation" => {
                let mut by_sess: BTreeMap<String, Vec<Span>> = BTreeMap::new();
                for sp in filtered {
                    let cid = if !sp.conversation_id.is_empty() {
                        sp.conversation_id.clone()
                    } else if !sp.session_id.is_empty() {
                        sp.session_id.clone()
                    } else {
                        sp.trace_id.to_hex()
                    };
                    by_sess.entry(cid).or_default().push(sp);
                }
                for (cid, sps) in by_sess {
                    let mut text = String::new();
                    let mut user_id = String::new();
                    let mut top_tool = String::new();
                    let mut min_start = u64::MAX;
                    let mut max_end = 0u64;
                    let mut cost = 0.0f64;
                    let mut has_err = false;
                    let first_tid = sps[0].trace_id;
                    let first_sid = sps[0].span_id;
                    for s in &sps {
                        if user_id.is_empty() && !s.user_id.is_empty() {
                            user_id = s.user_id.clone();
                        }
                        if top_tool.is_empty() && !s.tool_name.is_empty() {
                            top_tool = s.tool_name.clone();
                        }
                        min_start = min_start.min(s.start_ns);
                        max_end = max_end.max(s.end_ns);
                        cost += s.cost_usd;
                        if s.status == SpanStatus::Error {
                            has_err = true;
                        }
                        if text.len() < 1024 {
                            let piece = format!(
                                "{} {} {} {} ",
                                s.name, s.tool_name, s.status_message, s.output_text
                            );
                            text.push_str(&piece.chars().take(256).collect::<String>());
                        }
                    }
                    if !entity_rls_policies.is_empty()
                        && !entity_matches_rls_policies(
                            &[
                                ("conversation_id", cid.as_str()),
                                ("session_id", cid.as_str()),
                                ("user_id", user_id.as_str()),
                            ],
                            &sps,
                            &entity_rls_policies,
                        )
                    {
                        continue;
                    }
                    let summary = text.trim().to_string();
                    let emb = embed_text_sketch(&summary, dim);
                    items.push(FailureItem {
                        trace_id: first_tid,
                        span_id: first_sid,
                        tool_name: top_tool,
                        summary_text: summary,
                        embedding: emb,
                        user_id,
                        start_ns: if min_start == u64::MAX { 0 } else { min_start },
                        duration_ms: max_end.saturating_sub(min_start.min(max_end)) as f64 / 1e6,
                        cost_usd: cost,
                        is_error: has_err,
                        entity_id: cid,
                    });
                }
            }
            _ => {
                // Span-level clustering (`failures` or `spans`)
                for s in filtered {
                    let text = format!(
                        "{} {} {} {} {}",
                        s.tool_name, s.name, s.status_message, s.tool_result, s.output_text
                    );
                    let emb = embed_text_sketch(&text, dim);
                    let dur_ms = s.duration_ms();
                    let is_err = s.status == SpanStatus::Error;
                    let eid = s.span_id.to_hex();
                    items.push(FailureItem {
                        trace_id: s.trace_id,
                        span_id: s.span_id,
                        tool_name: s.tool_name,
                        summary_text: text.trim().to_string(),
                        embedding: emb,
                        user_id: s.user_id,
                        start_ns: s.start_ns,
                        duration_ms: dur_ms,
                        cost_usd: s.cost_usd,
                        is_error: is_err,
                        entity_id: eid,
                    });
                }
            }
        }

        if items.is_empty() {
            return Ok(Vec::new());
        }

        Ok(cluster_failures(&items, k))
    }

    /// Instant O(dict_len), strictly tenant-RLS-isolated distinct value autocomplete for any
    /// shredded/promoted attribute OR core string column (replaces full-table `SELECT DISTINCT`!).
    pub fn autocomplete_attribute_values(
        &self,
        key: &str,
        prefix: &str,
        limit: usize,
        role: Option<&str>,
    ) -> Result<Vec<String>> {
        let cap = limit.clamp(1, 500);
        let clean_key = key
            .trim()
            .trim_start_matches("attributes.")
            .trim_start_matches("attributes->")
            .trim_matches('\'')
            .trim_matches('"')
            .to_string();
        if clean_key.is_empty() {
            return Ok(Vec::new());
        }
        let pref_low = prefix.trim().to_lowercase();

        let (rls_policies, segments, memtable) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut pols = Vec::new();
            if let Some(rn) = role {
                let Some(rdef) = db.eval_lsm.get_role(rn)? else {
                    return Err(DbError::PermissionDenied(format!(
                        "unknown role '{rn}'"
                    )));
                };
                if !rdef.is_superuser {
                    if !rdef.allowed_tables.is_empty() && !rdef.allowed_tables.contains("spans") {
                        return Err(DbError::PermissionDenied(format!(
                            "role '{}' lacks SELECT privilege on table 'spans'",
                            rdef.role_name
                        )));
                    }
                    for p in db.eval_lsm.all_policies()? {
                        if p.role_name.eq_ignore_ascii_case(rn)
                            && (p.table_name == "spans" || p.table_name == "*")
                        {
                            pols.push(p);
                        }
                    }
                }
            }
            (pols, db.columnar.segments.clone(), db.snapshot_all_memtable())
        };

        let col_low = clean_key.to_ascii_lowercase();
        let is_core_str = matches!(
            col_low.as_str(),
            "model"
                | "provider"
                | "agent_name"
                | "tool_name"
                | "user_id"
                | "conversation_id"
                | "session_id"
                | "experiment_id"
                | "generation_id"
                | "name"
                | "kind"
                | "status"
        );
        let mut out: BTreeSet<String> = BTreeSet::new();

        // 1. Check in-memory memtable first (with strict tenant RLS across ALL core columns + attrs!)
        for sp in &memtable {
            if !rls_policies.is_empty() && !span_matches_rls_policies(sp, &rls_policies) {
                continue;
            }
            let cand: Option<String> = if is_core_str {
                let s = match col_low.as_str() {
                    "model" => sp.model.as_str(),
                    "provider" => sp.provider.as_str(),
                    "agent_name" => sp.agent_name.as_str(),
                    "tool_name" => sp.tool_name.as_str(),
                    "user_id" => sp.user_id.as_str(),
                    "conversation_id" => sp.conversation_id.as_str(),
                    "session_id" => sp.session_id.as_str(),
                    "experiment_id" => sp.experiment_id.as_str(),
                    "generation_id" => sp.generation_id.as_str(),
                    "name" => sp.name.as_str(),
                    "kind" => sp.kind.as_str(),
                    "status" => sp.status.as_str(),
                    _ => "",
                };
                if s.is_empty() {
                    None
                } else {
                    Some(s.to_string())
                }
            } else {
                sp.attributes
                    .get(&clean_key)
                    .cloned()
                    .or_else(|| {
                        JsonValue::Object(sp.attributes.clone())
                            .json_path(&clean_key)
                            .cloned()
                    })
                    .filter(|v| !matches!(v, JsonValue::Null))
                    .map(|v| match v {
                        JsonValue::String(s) => s,
                        other => other.to_canonical_string(),
                    })
            };
            if let Some(s) = cand
                && !s.is_empty()
                && (pref_low.is_empty() || s.to_lowercase().contains(&pref_low))
            {
                out.insert(s);
                if out.len() >= cap {
                    return Ok(out.into_iter().collect());
                }
            }
        }

        // 2. Scan pruned segments via O(dict_len) dictionary scan or RLS-masked single-column scan!
        use crate::codec::columnar::DecodedStringCol;
        use crate::storage::columnar_seg::ColMask;

        for seg in segments.iter().rev() {
            if out.len() >= cap {
                break;
            }
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            // Bloom-prune segments for tenant RLS before reading a single byte!
            let seg_ok = rls_policies.iter().all(|pol| {
                let c = pol.filter_column.to_ascii_lowercase();
                match c.as_str() {
                    "project_id" | "org_id" | "workspace_id" => {
                        seg.zonemap.may_match_project(&pol.filter_value)
                    }
                    "environment" => seg
                        .zonemap
                        .may_match_attr_value("environment", &pol.filter_value),
                    "user_id" => seg.zonemap.may_match_user(&pol.filter_value),
                    "conversation_id" | "session_id" => {
                        seg.zonemap.may_match_conversation(&pol.filter_value)
                    }
                    "experiment_id" => seg.zonemap.may_match_experiment(&pol.filter_value),
                    "tool_name" => seg.zonemap.may_match_tool(&pol.filter_value),
                    "model" => seg.zonemap.may_match_model(&pol.filter_value),
                    "trace_id" => TraceId::parse_flexible(&pol.filter_value)
                        .is_ok_and(|tid| seg.zonemap.may_match_trace(&tid)),
                    _ => true,
                }
            });
            if !seg_ok {
                continue;
            }
            if !is_core_str && seg.zonemap.unique_attr_keys == 0 {
                continue;
            }

            if rls_policies.is_empty() && seg.deleted_row_count() == 0 {
                if is_core_str {
                    if col_low == "kind" || col_low == "status" {
                        let mut cm = ColMask::default();
                        cm.add_col_name(&col_low);
                        let proj = seg.read_projected_columns(cm)?;
                        if col_low == "kind"
                            && let Some(ref ks) = proj.kinds
                        {
                            for &b in ks.iter() {
                                let s = SpanKind::from_u8(b).as_str();
                                if pref_low.is_empty() || s.to_lowercase().contains(&pref_low) {
                                    out.insert(s.to_string());
                                }
                            }
                        } else if let Some(ref ss) = proj.statuses {
                            for &b in ss.iter() {
                                let s = SpanStatus::from_u8(b).as_str();
                                if pref_low.is_empty() || s.to_lowercase().contains(&pref_low) {
                                    out.insert(s.to_string());
                                }
                            }
                        }
                    } else {
                        let mut cm = ColMask::default();
                        cm.add_col_name(&col_low);
                        let proj = seg.read_projected_columns(cm)?;
                        if let Some(scol) = proj.str_col(&col_low) {
                            match scol {
                                DecodedStringCol::Dict { dict, .. }
                                | DecodedStringCol::DictRle { dict, .. } => {
                                    for s in dict {
                                        if !s.is_empty()
                                            && (pref_low.is_empty()
                                                || s.to_lowercase().contains(&pref_low))
                                        {
                                            out.insert(s.clone());
                                            if out.len() >= cap {
                                                break;
                                            }
                                        }
                                    }
                                }
                                DecodedStringCol::Fsst(fcol) => {
                                    let mut scratch = Vec::with_capacity(256);
                                    for i in 0..fcol.len() {
                                        if fcol
                                            .table
                                            .decompress_into(
                                                fcol.compressed_slice(i),
                                                &mut scratch,
                                                256 * 1024 * 1024,
                                            )
                                            .is_ok()
                                            && let Ok(s) = std::str::from_utf8(&scratch)
                                            && !s.is_empty()
                                            && (pref_low.is_empty()
                                                || s.to_lowercase().contains(&pref_low))
                                        {
                                            out.insert(s.to_string());
                                            if out.len() >= cap {
                                                break;
                                            }
                                        }
                                    }
                                }
                                DecodedStringCol::Direct(vals) => {
                                    for s in vals {
                                        if !s.is_empty()
                                            && (pref_low.is_empty()
                                                || s.to_lowercase().contains(&pref_low))
                                        {
                                            out.insert(s.clone());
                                            if out.len() >= cap {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let cols = seg.read_shredded_attributes_cached(std::slice::from_ref(&clean_key))?;
                    if let Some(col) = cols.get(&clean_key) {
                        col.collect_distinct_str_values(&pref_low, &mut out, cap);
                    }
                }
            } else {
                // Tenant-RLS-scoped autocomplete: build RLS bitmask and collect ONLY authorized rows!
                let mut cm = ColMask::default();
                let mut need_attrs: Vec<String> = Vec::new();
                if is_core_str {
                    cm.add_col_name(&col_low);
                } else {
                    need_attrs.push(clean_key.clone());
                }
                for pol in &rls_policies {
                    let c = pol.filter_column.to_ascii_lowercase();
                    if matches!(
                        c.as_str(),
                        "trace_id"
                            | "span_id"
                            | "model"
                            | "provider"
                            | "agent_name"
                            | "tool_name"
                            | "user_id"
                            | "conversation_id"
                            | "session_id"
                            | "experiment_id"
                            | "generation_id"
                            | "name"
                            | "kind"
                            | "status"
                    ) {
                        cm.add_col_name(&c);
                    } else {
                        if !need_attrs.contains(&pol.filter_column) {
                            need_attrs.push(pol.filter_column.clone());
                        }
                        if c != pol.filter_column && !need_attrs.contains(&c) {
                            need_attrs.push(c);
                        }
                    }
                }
                let proj = seg.read_projected_columns(cm)?;
                let shredded = if need_attrs.is_empty() {
                    HashMap::new()
                } else {
                    seg.read_shredded_attributes_cached(&need_attrs)?
                };
                let words = crate::query::simd::bitmask_words(n);
                let mut rls_mask = crate::query::simd::bitmask_all_ones(n);
                if seg.deleted_row_count() > 0 {
                    seg.mask_live_rows(0, n, &mut rls_mask);
                }
                for pol in &rls_policies {
                    let c = pol.filter_column.to_ascii_lowercase();
                    let mut m = vec![0u64; words];
                    match c.as_str() {
                        "trace_id" => {
                            if let Ok(target_tid) = TraceId::parse_flexible(&pol.filter_value)
                                && let Some(ref tids) = proj.trace_ids
                            {
                                for (i, tid) in tids.iter().enumerate().take(n) {
                                    if *tid == target_tid {
                                        m[i >> 6] |= 1u64 << (i & 63);
                                    }
                                }
                            }
                        }
                        "span_id" => {
                            if let Ok(target_sid) = SpanId::parse_flexible(&pol.filter_value)
                                && let Some(ref sids) = proj.span_ids
                            {
                                for (i, sid) in sids.iter().enumerate().take(n) {
                                    if *sid == target_sid {
                                        m[i >> 6] |= 1u64 << (i & 63);
                                    }
                                }
                            }
                        }
                        "kind" => {
                            if let Some(target_u8) = (0u8..=11)
                                .find(|&b| SpanKind::from_u8(b).as_str() == pol.filter_value)
                                && let Some(ref kinds) = proj.kinds
                            {
                                for (i, &k) in kinds.iter().enumerate().take(n) {
                                    if k == target_u8 {
                                        m[i >> 6] |= 1u64 << (i & 63);
                                    }
                                }
                            }
                        }
                        "status" => {
                            if let Some(target_u8) = (0u8..=2)
                                .find(|&b| SpanStatus::from_u8(b).as_str() == pol.filter_value)
                                && let Some(ref statuses) = proj.statuses
                            {
                                for (i, &st) in statuses.iter().enumerate().take(n) {
                                    if st == target_u8 {
                                        m[i >> 6] |= 1u64 << (i & 63);
                                    }
                                }
                            }
                        }
                        _ => {
                            if let Some(scol) = proj.str_col(&c) {
                                scol.eval_eq_mask(&pol.filter_value, true, &mut m);
                            } else if let Some(acol) =
                                shredded.get(&pol.filter_column).or_else(|| shredded.get(&c))
                            {
                                acol.eval_str_cmp_mask(&pol.filter_value, true, n, &mut m);
                            }
                        }
                    }
                    crate::query::simd::simd_bitmask_and(&mut rls_mask, &m);
                }
                if crate::query::simd::simd_bitmask_popcnt(&rls_mask) == 0 {
                    continue;
                }
                for (wi, &word) in rls_mask.iter().enumerate() {
                    let mut w = word;
                    let base = wi * 64;
                    while w != 0 {
                        let i = base + w.trailing_zeros() as usize;
                        w &= w - 1;
                        if i >= n {
                            break;
                        }
                        let cand: Option<String> = if is_core_str {
                            if col_low == "kind" {
                                proj.kinds.as_ref().map(|v| SpanKind::from_u8(v[i]).as_str().into())
                            } else if col_low == "status" {
                                proj.statuses
                                    .as_ref()
                                    .map(|v| SpanStatus::from_u8(v[i]).as_str().into())
                            } else {
                                proj.str_col(&col_low).map(|sc| sc.get(i).to_string())
                            }
                        } else {
                            shredded
                                .get(&clean_key)
                                .and_then(|c| c.get_row(i as u32))
                                .filter(|v| !matches!(v, JsonValue::Null))
                                .map(|v| match v {
                                    JsonValue::String(s) => s,
                                    other => other.to_canonical_string(),
                                })
                        };
                        if let Some(s) = cand
                            && !s.is_empty()
                            && (pref_low.is_empty() || s.to_lowercase().contains(&pref_low))
                        {
                            out.insert(s);
                            if out.len() >= cap {
                                return Ok(out.into_iter().collect());
                            }
                        }
                    }
                }
            }
        }

        Ok(out.into_iter().collect())
    }

    /// Enforce strict RBAC table grants + exclusive-tenant RLS isolation before writing a human
    /// annotation on `(trace_id, span_id)`. Fails closed with `DbError::PermissionDenied` if the
    /// role lacks table privileges or if the target trace is invisible / mixed-tenant!
    pub fn authorize_annotation_write(
        &self,
        trace_id: TraceId,
        span_id: Option<SpanId>,
        role: Option<&str>,
    ) -> Result<()> {
        let Some(rn) = role else {
            return Ok(());
        };
        let (span_rls, trace_rls, score_rls, segs, mem_spans) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let Some(rdef) = db.eval_lsm.get_role(rn)? else {
                return Err(DbError::PermissionDenied(format!(
                    "unknown role '{rn}'"
                )));
            };
            if rdef.is_superuser {
                return Ok(());
            }
            if !rdef.can_write {
                return Err(DbError::PermissionDenied(format!(
                    "role '{}' lacks write privileges",
                    rdef.role_name
                )));
            }
            let mut s_rls = Vec::new();
            let mut t_rls = Vec::new();
            let mut sc_rls = Vec::new();
            for p in db.eval_lsm.all_policies()? {
                if p.role_name.eq_ignore_ascii_case(rn) {
                    if p.table_name == "spans" || p.table_name == "*" {
                        s_rls.push(p.clone());
                    }
                    if p.table_name == "traces" {
                        t_rls.push(p.clone());
                    }
                    if p.table_name == "scores" || p.table_name == "annotations" {
                        sc_rls.push(p);
                    }
                }
            }
            let any_rls = !s_rls.is_empty() || !t_rls.is_empty() || !sc_rls.is_empty();
            if !rdef.allowed_tables.is_empty() {
                if !rdef.allowed_tables.contains("scores") {
                    return Err(DbError::PermissionDenied(format!(
                        "role '{}' lacks privilege on table 'scores'",
                        rdef.role_name
                    )));
                }
                if any_rls && !rdef.allowed_tables.contains("spans") {
                    return Err(DbError::PermissionDenied(format!(
                        "role '{}' lacks privilege on table 'spans' required for RLS-scoped annotation write",
                        rdef.role_name
                    )));
                }
            }
            if s_rls.is_empty() && t_rls.is_empty() && sc_rls.is_empty() {
                return Ok(());
            }
            let segs: Vec<Arc<crate::storage::columnar_seg::ColumnarSegment>> = if !s_rls.is_empty()
                || !t_rls.is_empty()
            {
                db.columnar
                    .segments
                    .iter()
                    .filter(|seg| seg.zonemap.may_match_trace(&trace_id))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let mem_spans: Vec<Span> = if !s_rls.is_empty() || !t_rls.is_empty() {
                db.span_memtable
                    .spans_for_trace(&trace_id)
                    .into_iter()
                    .map(|sp| (*sp).clone())
                    .collect()
            } else {
                Vec::new()
            };
            (s_rls, t_rls, sc_rls, segs, mem_spans)
        };

        let tid_hex = trace_id.to_hex();
        for pol in &score_rls {
            let col = pol.filter_column.to_ascii_lowercase();
            if col == "trace_id" && pol.filter_value != tid_hex {
                return Err(DbError::PermissionDenied(
                    "annotation trace_id violates scores RLS policy".into(),
                ));
            }
            if col == "span_id"
                && span_id.map(|s| s.to_hex()).as_deref() != Some(pol.filter_value.as_str())
            {
                return Err(DbError::PermissionDenied(
                    "annotation span_id violates scores RLS policy".into(),
                ));
            }
        }

        if !span_rls.is_empty() || !trace_rls.is_empty() {
            let mut by_span_id: HashMap<SpanId, Span> = HashMap::new();
            for seg in &segs {
                seg.for_each_row_group(None, None, |batch| {
                    for sp in batch {
                        if sp.trace_id == trace_id {
                            by_span_id.insert(sp.span_id, sp);
                        }
                    }
                    Ok(true)
                })?;
            }
            for sp in mem_spans {
                by_span_id.insert(sp.span_id, sp);
            }
            let trace_spans: Vec<Span> = by_span_id.into_values().collect();
            if trace_spans.is_empty() {
                return Err(DbError::PermissionDenied(
                    "cannot annotate unknown or invisible trace under active RLS policy".into(),
                ));
            }
            let mut visible_count = 0usize;
            let mut foreign_count = 0usize;
            let mut target_span_visible = false;
            for sp in &trace_spans {
                if span_rls.is_empty() || span_matches_rls_policies(sp, &span_rls) {
                    visible_count += 1;
                    if span_id == Some(sp.span_id) {
                        target_span_visible = true;
                    }
                } else {
                    foreign_count += 1;
                }
            }
            if visible_count == 0 || foreign_count > 0 {
                return Err(DbError::PermissionDenied(
                    "cannot annotate trace outside tenant RLS scope or mixed-tenant trace".into(),
                ));
            }
            if span_id.is_some() && !target_span_visible {
                return Err(DbError::PermissionDenied(
                    "cannot annotate span outside tenant RLS scope".into(),
                ));
            }
            if !trace_rls.is_empty() {
                let mut user_id = String::new();
                let mut conv_id = String::new();
                let mut agent_name = String::new();
                let mut model = String::new();
                let mut experiment_id = String::new();
                let mut generation_id = String::new();
                let mut root_name = String::new();
                let mut root_start = u64::MAX;
                let mut has_err = false;
                for s in &trace_spans {
                    if user_id.is_empty() && !s.user_id.is_empty() {
                        user_id = s.user_id.clone();
                    }
                    if conv_id.is_empty() {
                        if !s.conversation_id.is_empty() {
                            conv_id = s.conversation_id.clone();
                        } else if !s.session_id.is_empty() {
                            conv_id = s.session_id.clone();
                        }
                    }
                    if agent_name.is_empty() && !s.agent_name.is_empty() {
                        agent_name = s.agent_name.clone();
                    }
                    if model.is_empty() && !s.model.is_empty() {
                        model = s.model.clone();
                    }
                    if experiment_id.is_empty() && !s.experiment_id.is_empty() {
                        experiment_id = s.experiment_id.clone();
                    }
                    if generation_id.is_empty() && !s.generation_id.is_empty() {
                        generation_id = s.generation_id.clone();
                    }
                    if s.start_ns < root_start && !s.name.is_empty() {
                        root_start = s.start_ns;
                        root_name = s.name.clone();
                    }
                    if s.status == SpanStatus::Error {
                        has_err = true;
                    }
                }
                let status_s = if has_err { "ERROR" } else { "OK" };
                if !entity_matches_rls_policies(
                    &[
                        ("trace_id", tid_hex.as_str()),
                        ("name", root_name.as_str()),
                        ("user_id", user_id.as_str()),
                        ("conversation_id", conv_id.as_str()),
                        ("session_id", conv_id.as_str()),
                        ("agent_name", agent_name.as_str()),
                        ("model", model.as_str()),
                        ("experiment_id", experiment_id.as_str()),
                        ("generation_id", generation_id.as_str()),
                        ("status", status_s),
                    ],
                    &trace_spans,
                    &trace_rls,
                ) {
                    return Err(DbError::PermissionDenied(
                        "annotation target trace violates traces RLS policy".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Persist a WAL-durable human annotation on a trace or span (queryable via `FROM annotations` / `FROM scores`).
    #[allow(clippy::too_many_arguments)]
    pub fn add_annotation(
        &self,
        trace_id: TraceId,
        span_id: Option<SpanId>,
        name: &str,
        label: Option<String>,
        score: Option<f64>,
        comment: &str,
        annotator: &str,
    ) -> Result<EvalScore> {
        let now = now_unix_nanos();
        let ev = EvalScore {
            score_id: format!("ann_{}_{}", trace_id.to_hex(), SpanId::new_random().to_hex()),
            trace_id,
            span_id,
            name: if name.trim().is_empty() {
                "annotation".to_string()
            } else {
                name.trim().to_string()
            },
            value_num: score,
            value_bool: label.as_deref().and_then(|l| match l.to_ascii_lowercase().as_str() {
                "pass" | "good" | "thumbs_up" | "true" | "positive" => Some(true),
                "fail" | "bad" | "thumbs_down" | "false" | "negative" => Some(false),
                _ => None,
            }),
            value_cat: label,
            source: crate::model::eval::ScoreSource::Human,
            evaluator_version: if annotator.trim().is_empty() {
                "human".to_string()
            } else {
                annotator.trim().to_string()
            },
            rationale: comment.to_string(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        };
        self.put_score(ev.clone())?;
        Ok(ev)
    }

    /// List human annotations with optional trace/annotator filter and strict tenant RLS!
    pub fn list_annotations(
        &self,
        trace_id: Option<TraceId>,
        annotator: Option<&str>,
        limit: usize,
        role: Option<&str>,
    ) -> Result<Vec<EvalScore>> {
        let cap = limit.clamp(1, 2000);
        let mut clauses = vec!["source = 'HUMAN'".to_string()];
        if let Some(tid) = trace_id {
            clauses.push(format!("trace_id = '{}'", tid.to_hex()));
        }
        if let Some(ann) = annotator {
            let safe = ann.replace('\'', "''");
            clauses.push(format!("annotator = '{safe}'"));
        }
        let sql = format!(
            "SELECT score_id FROM annotations WHERE {} ORDER BY created_ns DESC LIMIT {cap}",
            clauses.join(" AND ")
        );
        let qr = self.query_as_role(&sql, role)?;
        let allowed_ids: HashSet<String> = qr
            .rows
            .into_iter()
            .filter_map(|r| r.first().and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect();
        if allowed_ids.is_empty() {
            return Ok(Vec::new());
        }
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<EvalScore> = db
            .eval_lsm
            .all_scores()?
            .into_iter()
            .filter(|s| allowed_ids.contains(&s.score_id))
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_ns));
        out.truncate(cap);
        Ok(out)
    }

    pub fn match_trajectory_pattern(&self, pattern_str: &str) -> Result<Vec<TraceId>> {
        let pat = TrajectoryPattern::parse(pattern_str)?;
        let spans = self.scan_spans_bounded(&SpanScanFilter::default())?;
        let mut by_trace: BTreeMap<TraceId, Vec<Span>> = BTreeMap::new();
        for s in spans {
            by_trace.entry(s.trace_id).or_default().push(s);
        }
        let mut matched = Vec::new();
        for (tid, t_spans) in by_trace {
            if pat.matches(&t_spans) {
                matched.push(tid);
            }
        }
        Ok(matched)
    }

    /// Construct a `QueryExecutionContext` inheriting `max_query_ms` and `max_query_memory_bytes`
    /// from `DbConfig` plus an optional external cancellation flag (e.g., PGwire `CancelRequest`).
    pub fn default_query_ctx(&self, cancel: Option<Arc<AtomicBool>>) -> QueryExecutionContext {
        if let Ok(db) = self.inner.read() {
            let mut qctx = QueryExecutionContext::new(
                db.config.max_query_ms,
                db.config.max_query_memory_bytes,
                cancel,
            );
            if let Some(thresh) = db.config.query_spill_threshold_bytes {
                qctx = qctx
                    .with_spill(db.config.data_dir.clone(), thresh)
                    .with_spill_key_ring(db.config.resolved_key_ring());
            }
            qctx
        } else {
            QueryExecutionContext::new(None, 256 * 1024 * 1024, cancel)
        }
    }

    pub fn query(&self, sql: &str) -> Result<QueryResult> {
        self.query_inner_with_cancel(sql, None, DEFAULT_TX_SESSION, None, true, true)
    }

    /// Execute a SQL/ATQL query with an external cooperative cancellation flag (used by PGwire
    /// `CancelRequest` and HTTP disconnect cancellation) enforcing live deadline & memory budgets!
    pub fn query_with_cancel(
        &self,
        sql: &str,
        explicit_role: Option<&str>,
        session_id: &str,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<QueryResult> {
        self.query_inner_with_cancel(sql, explicit_role, session_id, cancel, true, true)
    }

    fn query_inner_with_cancel(
        &self,
        sql: &str,
        explicit_role: Option<&str>,
        session_id: &str,
        cancel: Option<Arc<AtomicBool>>,
        allow_thread_local_role: bool,
        use_query_cache: bool,
    ) -> Result<QueryResult> {
        let q_start = Instant::now();
        let trimmed = sql.trim();
        let effective_role = explicit_role
            .map(|r| r.to_ascii_lowercase())
            .or_else(|| {
                if allow_thread_local_role {
                    self.active_thread_role()
                } else {
                    None
                }
            });
        let (
            cache_enabled,
            cache_cap,
            gen_now,
            start_quiescent,
            max_query_ms,
            max_query_memory_bytes,
            session_has_tx,
        ) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.queries_total.fetch_add(1, Ordering::Relaxed);
            // Read `data_generation` strictly BEFORE checking `in_flight_inserts == 0` to pair
            // with writers' `in_flight += 1 -> data_generation += 1 -> stripes -> data_generation += 1 -> in_flight -= 1`.
            let g = db.data_generation.load(Ordering::SeqCst);
            let q = self.span_memtable.in_flight_inserts() == 0;
            (
                db.config.enable_query_cache,
                db.config.query_cache_capacity,
                g,
                q,
                db.config.max_query_ms,
                db.config.max_query_memory_bytes,
                db.active_txs.contains_key(session_id),
            )
        };
        let is_cacheable_select = use_query_cache
            && cache_enabled
            && start_quiescent
            && self.stateless_s3.is_none()
            && !session_has_tx
            && trimmed.len() >= 6
            && trimmed[..6].eq_ignore_ascii_case("SELECT")
            && !trimmed.to_ascii_lowercase().contains("query_log")
            && !trimmed.to_ascii_lowercase().contains("now()");
        let cache_key = if is_cacheable_select {
            let role_tag = effective_role.as_deref().unwrap_or("");
            Some(format!("{role_tag}\0{trimmed}"))
        } else {
            None
        };

        if let Some(ref ck) = cache_key {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if self.span_memtable.in_flight_inserts() == 0
                && db.data_generation.load(Ordering::SeqCst) == gen_now
                && let Ok(cache) = db.query_cache.lock()
                && let Some((cached_gen, cached_res)) = cache.get(ck)
                && *cached_gen == gen_now
            {
                db.query_cache_hits.fetch_add(1, Ordering::Relaxed);
                let mut out = cached_res.clone();
                out.elapsed_ms = q_start.elapsed().as_secs_f64() * 1000.0;
                if let Ok(mut log) = db.query_log.lock() {
                    if log.len() >= 256 {
                        log.pop_front();
                    }
                    log.push_back(QueryLogEntry {
                        timestamp_ns: now_unix_nanos(),
                        sql: redact_sql_secrets(trimmed).chars().take(256).collect(),
                        elapsed_ms: out.elapsed_ms,
                        row_count: out.rows.len(),
                        segments_scanned: 0,
                        segments_pruned: out.segments_pruned,
                        fast_path: true,
                        cache_hit: true,
                    });
                }
                return Ok(out);
            }
        }

        let cancel_flag = cancel.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let qctx = QueryExecutionContext::new(
            max_query_ms,
            max_query_memory_bytes,
            Some(cancel_flag.clone()),
        );
        let stmt = parse_query(trimmed)?;
        // Derive query_log text strictly from the parsed AST (including through EXPLAIN / EXPLAIN ANALYZE
        // wrappers!) for credential-bearing statements so NO lexer syntax can leak secrets into `query_log`.
        let logged_sql = format_safe_query_log(&stmt, trimmed);
        let query_id = format!(
            "q-{}-{}",
            self.instance_id,
            NEXT_ACTIVE_QUERY_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        if let Ok(mut active) = self.active_queries.lock() {
            active.insert(
                query_id.clone(),
                ActiveQueryEntry {
                    query_id: query_id.clone(),
                    user: effective_role
                        .clone()
                        .unwrap_or_else(|| "default".to_string()),
                    role: effective_role.clone(),
                    query: logged_sql.clone(),
                    started_ns: now_unix_nanos(),
                    started_at: q_start,
                    cancel: cancel_flag,
                },
            );
        }
        let _active_guard = ActiveQueryGuard {
            map: self.active_queries.clone(),
            query_id,
        };
        let _audit_actor = AuditActorGuard::enter(effective_role.as_deref().unwrap_or("admin"));
        let is_non_select_mutation = !is_pure_select_stmt(&stmt);
        let res = execute_statement_with_ctx(self, stmt, effective_role.as_deref(), session_id, &qctx)?;
        if is_non_select_mutation && self.stateless_s3.is_some() {
            let _ = self.sync_stateless_catalog_state();
        }
        let elapsed_ms = q_start.elapsed().as_secs_f64() * 1000.0;

        if let Some(limit_ms) = max_query_ms
            && elapsed_ms > limit_ms as f64 {
                return Err(DbError::QueryExec(format!(
                    "query exceeded max_query_ms budget ({elapsed_ms:.1}ms > {limit_ms}ms)"
                )));
            }

        if let Ok(db) = self.inner.read() {
            if let Some(ck) = cache_key
                && cache_cap > 0
                && self.span_memtable.in_flight_inserts() == 0
                && db.data_generation.load(Ordering::SeqCst) == gen_now
                && let Ok(mut cache) = db.query_cache.lock()
            {
                if cache.len() >= cache_cap {
                    cache.clear();
                }
                cache.insert(ck, (gen_now, res.clone()));
            }
            if let Ok(mut log) = db.query_log.lock() {
                if log.len() >= 256 {
                    log.pop_front();
                }
                log.push_back(QueryLogEntry {
                    timestamp_ns: now_unix_nanos(),
                    sql: logged_sql,
                    elapsed_ms,
                    row_count: res.rows.len(),
                    segments_scanned: res.segments_scanned,
                    segments_pruned: res.segments_pruned,
                    fast_path: res.segments_scanned > 0,
                    cache_hit: false,
                });
            }
        }

        Ok(res)
    }

    pub fn verify_integrity(&self) -> Result<ScrubReport> {
        self.flush()?;
        let (data_dir, keyring, remote_ctx) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let rctx = if db.config.object_store_primary {
                db.cold_store
                    .clone()
                    .map(|s| (s, db.config.object_store_prefix.clone()))
            } else {
                None
            };
            (
                db.config.data_dir.clone(),
                db.config.resolved_key_ring(),
                rctx,
            )
        };
        let mut rep = scrub_directory_with_keyring(&data_dir, keyring.clone());
        // Verify AEAD-encrypted secondary indexes (`fulltext.tidx`, `vectors.thnsw`) under the
        // active KMS KeyRing so `verify_integrity()` authenticates ciphertext + inner CRC32C!
        if let Some(kr) = keyring.as_ref().filter(|k| k.has_master_key()) {
            let tidx = data_dir.join("indexes").join("fulltext.tidx");
            if tidx.exists()
                && fs::read(&tidx)
                    .ok()
                    .is_some_and(|b| crate::crypto::aead::is_aead_envelope(&b))
            {
                rep.corruptions_found
                    .retain(|m| !m.starts_with("fulltext.tidx: "));
                if let Err(err) = load_secondary_fulltext_index(&tidx, Some(kr)) {
                    rep.corruptions_found.push(format!("fulltext.tidx: {err}"));
                }
            }
            let thnsw = data_dir.join("indexes").join("vectors.thnsw");
            if thnsw.exists()
                && fs::read(&thnsw)
                    .ok()
                    .is_some_and(|b| crate::crypto::aead::is_aead_envelope(&b))
            {
                rep.corruptions_found
                    .retain(|m| !m.starts_with("vectors.thnsw: "));
                if let Err(err) = load_secondary_vector_index(&thnsw, Some(kr)) {
                    rep.corruptions_found.push(format!("vectors.thnsw: {err}"));
                }
            }
        }
        // In S3-primary mode, ALSO verify remote manifest & segment footer integrity (lock-free!)
        if let Some((store, prefix)) = remote_ctx {
            let catalog = crate::storage::compactor::ManifestCatalog::new(store.clone(), &prefix);
            match catalog.load_latest() {
                Ok(Some(manifest)) => {
                    match manifest.all_segments(store.as_ref()) {
                        Ok(segs) => {
                            for entry in segs {
                                rep.segments_checked += 1;
                                if let Err(e) =
                                    crate::storage::columnar_seg::ColumnarSegment::open_remote_with_keyring(
                                        data_dir.join("segments").join(&entry.filename),
                                        entry.object_key.clone(),
                                        entry.file_size_bytes,
                                        store.clone(),
                                        keyring.clone(),
                                    )
                                {
                                    rep.corruptions_found.push(format!(
                                        "remote segment '{}': {e}",
                                        entry.object_key
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            rep.corruptions_found.push(format!(
                                "remote manifest partition list '{prefix}': {e}"
                            ));
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    rep.corruptions_found
                        .push(format!("remote manifest '{prefix}': {e}"));
                }
            }
        }
        if let Ok(db) = self.inner.read() {
            db.scrub_corrupted_objects
                .store(rep.corruptions_found.len() as u64, Ordering::Relaxed);
        }
        Ok(rep)
    }

    /// Spawn a background bit-rot integrity scrubber daemon that periodically verifies local
    /// `.tseg`/`.tsst`/`.pak`/`.log` CRC32C/BLAKE3 checksums AND S3-primary remote segment footers,
    /// feeding `trajectdb_scrub_corrupted_objects` Prometheus alerting automatically!
    pub fn spawn_background_scrubber(
        &self,
        interval: std::time::Duration,
        shutdown: Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let db = self.clone();
        let interval = interval.max(std::time::Duration::from_secs(5));
        std::thread::Builder::new()
            .name("trajectdb-scrubber".into())
            .spawn(move || {
                let mut elapsed = std::time::Duration::ZERO;
                let step = std::time::Duration::from_millis(500);
                while !shutdown.load(Ordering::Acquire) {
                    std::thread::sleep(step);
                    elapsed += step;
                    if elapsed >= interval {
                        elapsed = std::time::Duration::ZERO;
                        if let Ok(rep) = db.verify_integrity()
                            && !rep.corruptions_found.is_empty()
                        {
                            eprintln!(
                                "[trajectdb-scrubber] CRITICAL: {} corruption(s) detected: {:?}",
                                rep.corruptions_found.len(),
                                rep.corruptions_found
                            );
                        }
                    }
                }
            })
            .expect("spawn background scrubber thread")
    }

    /// Crash-safe 3-phase flush:
    /// - Phase 1 (brief lock): flush memtable/LSM/indexes to immutable local files, stage off-lock S3 upload plan, release DB lock IMMEDIATELY!
    /// - Phase 2 (ZERO DB lock held!): upload Merkle `.tpak`/`.tidx`, Eval `.tsst`, and Columnar `.tseg`/`.tidx` in parallel + commit S3 CAS manifest!
    /// - Phase 3 (brief lock): atomically record remote state, unlink retired local files, and checkpoint/prune WAL!
    pub fn flush(&self) -> Result<()> {
        self.flush_with_mode(true)
    }

    fn flush_with_mode(&self, include_secondary_indexes: bool) -> Result<()> {
        if let Some(ref s3_eng) = self.stateless_s3 {
            s3_eng.flush()?;
            self.sync_catalog_to_stateless_s3()?;
            self.sync_stateless_rbac_state()?;
            self.sync_stateless_scores_state()?;
            self.sync_stateless_kms_state()?;
            return Ok(());
        }
        let _s3_guard = self
            .s3_publish_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Sync any buffered Materialized View WALs BEFORE acquiring `self.inner` (leaf-lock order)
        // so subsequent WAL pruning never discards spans whose MV state hasn't hit stable storage!
        let has_mvs_before_flush = self.mv_catalog.has_spans_mvs();
        if has_mvs_before_flush {
            self.wait_bg_flush_done()?;
            self.mv_catalog.sync_all_wals()?;
        }

        // Phase 1 (brief write lock — local NVMe ONLY, ZERO S3 HTTP PUTs!)
        struct OffLockUploadCtx {
            store: Arc<dyn ObjectStore>,
            prefix: String,
            writer_id: String,
            target_lsn: u64,
            lsm_flushed: bool,
            merkle_batch: Option<crate::storage::merkle_dag::PendingRemoteMerkleBatch>,
            columnar_plan: crate::storage::columnar_seg::OffLockColumnarPublishPlan,
            local_sst_uploads: Vec<(u64, u8, String, PathBuf)>,
        }

        let offlock_ctx: Option<OffLockUploadCtx> = {
            let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            let (target_lsn, lsm_flushed) =
                match flush_local_data_inner(&mut db, include_secondary_indexes) {
                    Ok(v) => v,
                    Err(e) => {
                        db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                };

            if db.config.object_store_primary
                && let Some(store) = db.cold_store.clone()
            {
                let prefix = db.config.object_store_prefix.clone();
                let writer_id = db.config.node_id.clone();
                let merkle_batch = match db.merkle.take_pending_remote_batch() {
                    Ok(b) => b,
                    Err(e) => {
                        db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                let columnar_plan = match db
                    .columnar
                    .prepare_offlock_publish(store.clone(), &prefix)
                {
                    Ok(p) => p,
                    Err(e) => {
                        if let Some(mb) = merkle_batch {
                            db.merkle.restore_failed_remote_batch(mb);
                        }
                        db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                let local_sst_uploads = collect_local_eval_sst_uploads(&db.config.data_dir);
                Some(OffLockUploadCtx {
                    store,
                    prefix,
                    writer_id,
                    target_lsn,
                    lsm_flushed,
                    merkle_batch,
                    columnar_plan,
                    local_sst_uploads,
                })
            } else {
                // Non-S3-primary local mode: checkpoint WAL immediately while holding lock!
                if target_lsn > 0 && (db.columnar.flushed_lsn > 0 || lsm_flushed) {
                    if has_mvs_before_flush {
                        let _ = fs::write(&self.mv_watermark_path, target_lsn.to_string());
                    }
                    let _ = db
                        .wal
                        .checkpoint_and_prune(target_lsn)
                        .inspect_err(|_| {
                            db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                        })?;
                } else {
                    db.wal.sync().inspect_err(|_| {
                        db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                    })?;
                    if has_mvs_before_flush && target_lsn > 0 {
                        let _ = fs::write(&self.mv_watermark_path, target_lsn.to_string());
                    }
                }
                None
            }
        };

        let Some(ctx) = offlock_ctx else {
            return Ok(());
        };

        // Phase 2 (**ZERO `self.inner` LOCK HELD!**):
        // 2a. Upload batched 64 MiB Merkle `.tpak` + `.tidx` packfiles FIRST so remote readers
        //     NEVER observe a `.tseg` pointing to an absent Merkle chunk!
        let uploaded_merkle = if let Some(mb) = ctx.merkle_batch {
            match mb.upload() {
                Ok(u) => Some(u),
                Err(boxed) => {
                    let (e, failed_batch) = *boxed;
                    ctx.columnar_plan.cleanup_materialized();
                    if let Ok(mut db) = self.inner.write() {
                        db.merkle.restore_failed_remote_batch(failed_batch);
                        db.s3_errors_total.fetch_add(1, Ordering::Relaxed);
                        db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(e);
                }
            }
        } else {
            None
        };

        // 2b. Upload local Eval LSM `.tsst` files completely off-lock!
        let uploaded_ssts = match upload_eval_ssts_offlock(
            &ctx.store,
            &ctx.prefix,
            &ctx.local_sst_uploads,
        ) {
            Ok(v) => v,
            Err(e) => {
                ctx.columnar_plan.cleanup_materialized();
                if let Ok(mut db) = self.inner.write() {
                    if let Some(um) = uploaded_merkle {
                        db.merkle.record_uploaded_remote_batch(um);
                    }
                    db.s3_errors_total.fetch_add(1, Ordering::Relaxed);
                    db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                }
                return Err(e);
            }
        };
        let sst_entries: Vec<crate::storage::compactor::ManifestEvalSstEntry> =
            uploaded_ssts.iter().map(|(e, _)| e.clone()).collect();

        // 2c. Upload local `.tseg` + `.tidx` in parallel & commit S3 CAS manifest off-lock!
        let uploaded_columnar = match ctx
            .columnar_plan
            .upload_and_commit_cas(&ctx.writer_id, &sst_entries)
        {
            Ok(u) => u,
            Err(e) => {
                if let Ok(mut db) = self.inner.write() {
                    if let Some(um) = uploaded_merkle {
                        db.merkle.record_uploaded_remote_batch(um);
                    }
                    db.s3_errors_total.fetch_add(1, Ordering::Relaxed);
                    db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
                }
                return Err(e);
            }
        };

        // Phase 3 (brief write lock — ZERO S3 HTTP calls!): record uploaded state & prune WAL!
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(um) = uploaded_merkle {
            db.merkle.record_uploaded_remote_batch(um);
        }
        if let Err(e) = db.columnar.commit_offlock_publish(uploaded_columnar) {
            db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        if let Err(e) = db.eval_lsm.mark_ssts_published(&uploaded_ssts, ctx.store) {
            db.flush_errors_total.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        if ctx.target_lsn > 0 && (db.columnar.flushed_lsn > 0 || ctx.lsm_flushed) {
            let _ = db
                .wal
                .checkpoint_and_prune(ctx.target_lsn)
                .inspect_err(|_| {
                    db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
                })?;
        } else {
            db.wal.sync().inspect_err(|_| {
                db.wal_errors_total.fetch_add(1, Ordering::Relaxed);
            })?;
        }
        Ok(())
    }

    pub fn compact_eval_lsm(&self) -> Result<usize> {
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let ssts_compacted = db.eval_lsm.compact_all()?;
        if ssts_compacted > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok(ssts_compacted)
    }

    pub fn compact(&self) -> Result<(usize, usize)> {
        self.flush()?;
        if self.merges_paused() {
            return Ok((0, 0));
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if self.merges_paused() {
            return Ok((0, 0));
        }
        let no_pinned_before = self.branches.pinned_segment_refcounts().is_empty();
        let mut segs_compacted = if no_pinned_before {
            db.columnar.compact_all()?
        } else {
            let merkle_handle = db.merkle.read_handle();
            compact_local_unpinned_segments(&mut db.columnar, Some(&merkle_handle), |seg_id| {
                self.branches.is_segment_pinned(seg_id)
            })?
        };
        segs_compacted += reclaim_tdv_segments_matching(&mut db, |s| {
            !self.branches.is_segment_pinned(s.zonemap.segment_id)
        })?;
        if segs_compacted > 0 {
            let _ = db.tier_manager.save();
        }
        if no_pinned_before
            && self.branches.pinned_segment_refcounts().is_empty()
            && segs_compacted > 0
            && db.span_memtable.is_empty()
            && !db.columnar.has_pending_cold()
            && db.columnar.segments.iter().all(|s| !s.is_cold_remote())
        {
            db.lww_read_dedup_needed.store(false, Ordering::Release);
            let _ = fs::remove_file(&db.lww_unreconciled_path);
        }
        let ssts_compacted = db.eval_lsm.compact_all()?;
        if segs_compacted > 0 || ssts_compacted > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok((segs_compacted, ssts_compacted))
    }

    /// Bounded-RAM **Tenant-Partitioned Compaction**: reorganizes all local hot `.tseg` segments
    /// into tenant-pure `.tseg` segments (dedicated segments per large `project_id`, 4-level tenant
    /// sort key, `sa02_dir`, `granule_marks`, `exact_projects`, and `.tidx`) AND compacts `eval_lsm`
    /// into disjoint L1 `.tsst` files carrying `0xB4` `SCOL` columnar score granules!
    pub fn compact_tenant_partitioned(&self, target_rows: usize) -> Result<(usize, usize)> {
        self.flush()?;
        if self.merges_paused() {
            return Ok((0, 0));
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if self.merges_paused() {
            return Ok((0, 0));
        }
        let no_pinned_before = self.branches.pinned_segment_refcounts().is_empty();
        let segs_compacted = if no_pinned_before {
            db.columnar.compact_tenant_partitioned(target_rows)?
        } else {
            let merkle_handle = db.merkle.read_handle();
            compact_local_tenant_partitioned_unpinned(
                &mut db.columnar,
                Some(&merkle_handle),
                target_rows,
                |seg_id| self.branches.is_segment_pinned(seg_id),
            )?
        };
        if no_pinned_before
            && self.branches.pinned_segment_refcounts().is_empty()
            && segs_compacted > 0
            && db.span_memtable.is_empty()
            && !db.columnar.has_pending_cold()
            && db.columnar.segments.iter().all(|s| !s.is_cold_remote())
        {
            db.lww_read_dedup_needed.store(false, Ordering::Release);
            let _ = fs::remove_file(&db.lww_unreconciled_path);
        }
        let ssts_compacted = db.eval_lsm.compact_all()?;
        if segs_compacted > 0 || ssts_compacted > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok((segs_compacted, ssts_compacted))
    }

    /// Compact ONLY the `eval_lsm` score store into disjoint L1 `.tsst` files carrying
    /// up-to-date `0xB4 SCOL` columnar score projection granules (leaving span `.tseg` untouched).
    pub fn compact_scores_only(&self) -> Result<usize> {
        if self.merges_paused() {
            return Ok(0);
        }
        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if self.merges_paused() {
            return Ok(0);
        }
        let ssts_compacted = db.eval_lsm.compact_all()?;
        if ssts_compacted > 0 {
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }
        Ok(ssts_compacted)
    }

    /// Rebuild `.tidx` FST inverted index sidecars in parallel across all local flushed `.tseg`
    /// segments using the current per-span text/token budgets (`256 KiB` / `8,192` words & trigrams)
    /// and pack-locality-ordered Merkle payload reads, persisting each `.tidx` atomically
    /// (`.tidx.tmp -> fsync -> rename`) and hot-swapping live segment handles!
    pub fn rebuild_fst_indexes(&self) -> Result<FstRebuildReport> {
        self.rebuild_fst_indexes_with_workers(None)
    }

    /// Parallel `.tidx` FST sidecar rebuild with an optional explicit total worker ceiling.
    pub fn rebuild_fst_indexes_with_workers(
        &self,
        max_workers: Option<usize>,
    ) -> Result<FstRebuildReport> {
        let t0 = Instant::now();
        self.flush()?;

        // Phase 1 (brief read lock): snapshot local `.tseg` handles, Merkle handle & keyring, then release lock!
        let (segs, merkle_handle, key_ring, overflow_rows_before) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut local_segs: Vec<Arc<ColumnarSegment>> = Vec::new();
            let mut ov_before = 0u64;
            for seg in &db.columnar.segments {
                if seg.path.exists() {
                    ov_before = ov_before.saturating_add(
                        seg.fst_index
                            .as_ref()
                            .map_or(0, |fi| fi.overflow_row_count()),
                    );
                    local_segs.push(Arc::clone(seg));
                }
            }
            (
                local_segs,
                db.merkle.read_handle(),
                db.columnar.key_ring_clone(),
                ov_before,
            )
        };

        if segs.is_empty() {
            return Ok(FstRebuildReport {
                elapsed_secs: t0.elapsed().as_secs_f64(),
                ..Default::default()
            });
        }

        // Phase 2 (ZERO DB lock held): bound concurrent segments in flight to <=4 (preserving low RAM)
        // while saturating CPU cores via intra-segment pack-locality-sorted parallel `TidxBuilder`!
        let total_cpus = max_workers
            .filter(|&w| w > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
            })
            .clamp(1, 64);
        let seg_workers = segs.len().min((total_cpus / 4).clamp(1, 4));
        let inner_workers = (total_cpus / seg_workers).clamp(1, 16);

        type SegRebuildRow = (
            u64,
            Arc<crate::storage::fst_index::SegmentFstIndex>,
            u64,
            u64,
            u64,
            u64,
            u64,
        );

        let rebuild_one = |seg: &Arc<ColumnarSegment>| -> Result<SegRebuildRow> {
            // Read ALL physical rows (`0..row_count`) with `deletion_vec = None` so `.tidx` row IDs
            // remain 1:1 aligned with `.tseg` physical rows AND `.tdv` deletion bitmaps!
            let mut raw_seg = (**seg).clone();
            raw_seg.deletion_vec = None;
            let spans = raw_seg.read_all_spans()?;
            let expected = seg.zonemap.row_count as usize;
            if spans.len() != expected {
                return Err(DbError::Corruption(format!(
                    "segment {} decoded {} physical spans != zonemap row_count {}",
                    seg.zonemap.segment_id,
                    spans.len(),
                    expected
                )));
            }
            let refs: Vec<&Span> = spans.iter().collect();
            let tidx_path = crate::storage::fst_index::tidx_path_for_segment(&seg.path);
            let new_idx =
                crate::storage::fst_index::SegmentFstIndex::build_and_save_with_keyring_handle_workers(
                    &tidx_path,
                    seg.zonemap.segment_id,
                    &refs,
                    Some(&merkle_handle),
                    key_ring.as_ref(),
                    inner_workers,
                )?;
            let file_bytes = fs::metadata(&tidx_path)
                .map(|m| m.len())
                .unwrap_or_else(|_| new_idx.file_size_bytes());
            let ov_after = new_idx.overflow_row_count();
            let core_ov = new_idx.core_overflow_rows().cardinality();
            let attr_ov = new_idx.attr_overflow_rows().cardinality();
            Ok((
                seg.zonemap.segment_id,
                Arc::new(new_idx),
                spans.len() as u64,
                ov_after,
                core_ov,
                attr_ov,
                file_bytes,
            ))
        };

        let results: Vec<SegRebuildRow> = if seg_workers <= 1 {
            let mut out = Vec::with_capacity(segs.len());
            for seg in &segs {
                out.push(rebuild_one(seg)?);
            }
            out
        } else {
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let per_worker: Vec<Result<Vec<SegRebuildRow>>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(seg_workers);
                for _ in 0..seg_workers {
                    let segs_ref = &segs;
                    let next_ref = &next_idx;
                    let f_ref = &rebuild_one;
                    handles.push(scope.spawn(move || -> Result<Vec<SegRebuildRow>> {
                        let mut local = Vec::new();
                        loop {
                            let i = next_ref.fetch_add(1, Ordering::Relaxed);
                            if i >= segs_ref.len() {
                                break;
                            }
                            local.push(f_ref(&segs_ref[i])?);
                        }
                        Ok(local)
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().map_err(|_| {
                            DbError::QueryExec("parallel rebuild-fst worker panicked".into())
                        })?
                    })
                    .collect()
            });
            let mut out = Vec::with_capacity(segs.len());
            for batch in per_worker {
                out.extend(batch?);
            }
            out
        };

        let mut spans_indexed = 0u64;
        let mut overflow_rows_after = 0u64;
        let mut core_overflow_rows_after = 0u64;
        let mut attr_overflow_rows_after = 0u64;
        let mut tidx_total_bytes = 0u64;
        let mut rebuilt_map: HashMap<u64, Arc<crate::storage::fst_index::SegmentFstIndex>> =
            HashMap::with_capacity(results.len());
        for (seg_id, idx, span_cnt, ov_a, core_ov, attr_ov, bytes) in results {
            spans_indexed = spans_indexed.saturating_add(span_cnt);
            overflow_rows_after = overflow_rows_after.saturating_add(ov_a);
            core_overflow_rows_after = core_overflow_rows_after.saturating_add(core_ov);
            attr_overflow_rows_after = attr_overflow_rows_after.saturating_add(attr_ov);
            tidx_total_bytes = tidx_total_bytes.saturating_add(bytes);
            rebuilt_map.insert(seg_id, idx);
        }

        // Phase 3 (brief write lock): hot-swap rebuilt `.tidx` sidecars onto live segment handles!
        {
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            for seg_arc in &mut db.columnar.segments {
                if let Some(new_idx) = rebuilt_map.get(&seg_arc.zonemap.segment_id) {
                    let mut updated = (**seg_arc).clone();
                    updated.fst_index = Some(Arc::clone(new_idx));
                    *seg_arc = Arc::new(updated);
                }
            }
            db.data_generation.fetch_add(1, Ordering::Relaxed);
        }

        Ok(FstRebuildReport {
            segments_rebuilt: rebuilt_map.len(),
            spans_indexed,
            overflow_rows_before,
            overflow_rows_after,
            core_overflow_rows_after,
            attr_overflow_rows_after,
            tidx_total_bytes,
            elapsed_secs: t0.elapsed().as_secs_f64(),
        })
    }

    /// Replicate immutable segments, sealed/active packfiles, and manifests to an external `ObjectStore`
    /// OFF the global database lock! Skips already-uploaded immutable `.tseg`, `.tsst`, and sealed
    /// older `.pak` files (only re-uploading the active mutable `.pak` and updated manifests/indexes).
    pub fn sync_to_object_store(&self, store: &dyn ObjectStore) -> Result<usize> {
        self.flush()?;
        // Phase 1 (brief read lock): snapshot file paths to upload, then release `self.inner` IMMEDIATELY!
        let data_dir = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.config.data_dir.clone()
        };
        let mut data_files: Vec<(String, PathBuf, bool)> = Vec::new();
        let mut manifest_files: Vec<(String, PathBuf)> = Vec::new();

        for sub in ["chunks", "segments", "eval_lsm", "indexes"] {
            let dir = data_dir.join(sub);
            if !dir.exists() {
                continue;
            }
            let mut entries: Vec<(String, PathBuf)> = Vec::new();
            for entry in fs::read_dir(&dir)? {
                let p = entry?.path();
                if !p.is_file() {
                    continue;
                }
                let fname = p.file_name().unwrap().to_string_lossy().to_string();
                if fname.contains(".tmp") {
                    continue;
                }
                entries.push((fname, p));
            }
            let active_pak: Option<String> = if sub == "chunks" {
                entries
                    .iter()
                    .filter(|(f, _)| f.ends_with(".pak"))
                    .map(|(f, _)| f.clone())
                    .max()
            } else {
                None
            };
            for (fname, p) in entries {
                let key = format!("{sub}/{fname}");
                if fname.contains("MANIFEST") || fname.ends_with(".log") || fname == "watermark.lsn" {
                    manifest_files.push((key, p));
                    continue;
                }
                let is_mutable_active = active_pak.as_deref() == Some(fname.as_str())
                    || fname.ends_with(".tidx")
                    || fname.ends_with(".thnsw");
                data_files.push((key, p, is_mutable_active));
            }
        }

        // Phase 2 (ZERO DB lock held!): upload to ObjectStore!
        let mut uploaded = 0usize;
        for (key, p, is_mutable_active) in data_files {
            if is_mutable_active || !store.exists(&key)? {
                let bytes = fs::read(&p)?;
                store.put(&key, &bytes)?;
                uploaded += 1;
            }
        }
        for (key, p) in manifest_files {
            let bytes = fs::read(&p)?;
            store.put(&key, &bytes)?;
            uploaded += 1;
        }
        Ok(uploaded)
    }

    pub fn stats(&self) -> Result<DbStats> {
        self.sync_secondary_indexes();
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let (
            scores_cnt,
            datasets_cnt,
            experiments_cnt,
            checkpoints_cnt,
            generations_cnt,
            rl_signals_cnt,
            memories_cnt,
            sensor_frames_cnt,
            plans_cnt,
            media_assets_cnt,
            computer_actions_cnt,
            voice_sessions_cnt,
            voice_turns_cnt,
            media_tracks_cnt,
            media_track_chunks_count,
            mat_views_cnt,
        ) = if db.eval_lsm.sst_count() <= 8 {
            let media_tracks = db.eval_lsm.all_media_tracks()?;
            let chunks_cnt: usize = media_tracks.iter().map(|t| t.chunks.len()).sum();
            (
                db.eval_lsm.all_scores()?.len(),
                db.eval_lsm.all_datasets()?.len(),
                db.eval_lsm.all_experiments()?.len(),
                db.eval_lsm.all_checkpoints()?.len(),
                db.eval_lsm.all_generations()?.len(),
                db.eval_lsm.all_rl_signals()?.len(),
                db.eval_lsm.all_memories()?.len(),
                db.eval_lsm.all_sensor_frames()?.len(),
                db.eval_lsm.all_plans()?.len(),
                db.eval_lsm.all_media_assets()?.len(),
                db.eval_lsm.all_computer_actions()?.len(),
                db.eval_lsm.all_voice_sessions()?.len(),
                db.eval_lsm.all_voice_turns()?.len(),
                media_tracks.len(),
                chunks_cnt,
                db.eval_lsm.all_materialized_views()?.len(),
            )
        } else {
            // O(1) fast path at massive Eval LSM scale (>8 SSTs): never stall `/metrics` or `stats()`
            // by scanning gigabytes of SST payloads under `DbInner::read()`!
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        };

        let mut unique_traces = HashSet::new();
        let mut unique_users = HashSet::new();
        let mut unique_convs = HashSet::new();
        let mut total_spans = 0usize;
        let mut max_shredded = 0u32;

        let decode_hot_cardinality = db.columnar.segments.len() <= 16;
        for seg in &db.columnar.segments {
            max_shredded = max_shredded.max(seg.zonemap.shredded_attr_keys);
            if seg.is_cold_remote() || !decode_hot_cardinality {
                // O(1) metadata-only stats accounting for `.tdv` soft-deleted rows!
                total_spans += seg.live_row_count() as usize;
                continue;
            }
            if seg.live_row_count() == 0 {
                continue;
            }
            let proj = seg.read_analytical_projection()?;
            let has_del = seg.deleted_row_count() > 0;
            for (i, tid) in proj.trace_ids.into_iter().enumerate() {
                if has_del && seg.is_row_deleted(i) {
                    continue;
                }
                total_spans += 1;
                unique_traces.insert(tid);
                if let Some(u) = proj.user_ids.get(i)
                    && !u.is_empty()
                {
                    unique_users.insert(u.clone());
                }
                if let Some(c) = proj.conversation_ids.get(i)
                    && !c.is_empty()
                {
                    unique_convs.insert(c.clone());
                }
            }
        }
        for s in db.snapshot_all_memtable() {
            total_spans += 1;
            unique_traces.insert(s.trace_id);
            if !s.user_id.is_empty() {
                unique_users.insert(s.user_id.clone());
            }
            let c = if !s.conversation_id.is_empty() {
                &s.conversation_id
            } else {
                &s.session_id
            };
            if !c.is_empty() {
                unique_convs.insert(c.clone());
            }
        }

        let cold_segments_count = db
            .tier_manager
            .records
            .values()
            .filter(|r| r.tier == StorageTier::Cold)
            .count();
        let tape_segments_count = db
            .tier_manager
            .records
            .values()
            .filter(|r| r.tier == StorageTier::ArchiveTape)
            .count();

        let (fulltext_docs, fulltext_terms, vector_nodes, vector_raw_bytes, vector_compressed_bytes) =
            db.indexes
                .read()
                .map(|i| {
                    let (vr, vc) = i.vector.lossless_vector_stats();
                    (
                        i.fulltext.doc_count(),
                        i.fulltext.term_count(),
                        i.vector.len(),
                        vr,
                        vc,
                    )
                })
                .unwrap_or((0, 0, 0, 0, 0));

        Ok(DbStats {
            total_spans,
            memtable_spans: db.total_memtable_len(),
            columnar_segments: db.columnar.segments.len(),
            columnar_disk_bytes: db.columnar.total_disk_bytes(),
            total_traces: unique_traces.len(),
            unique_users: unique_users.len(),
            unique_conversations: unique_convs.len(),
            shredded_attr_keys_max: max_shredded,
            eval_scores_count: scores_cnt,
            eval_lsm_ssts: db.eval_lsm.sst_count(),
            datasets_count: datasets_cnt,
            experiments_count: experiments_cnt,
            checkpoints_count: checkpoints_cnt,
            rl_generations_count: generations_cnt,
            rl_signals_count: rl_signals_cnt,
            memories_count: memories_cnt,
            sensor_frames_count: sensor_frames_cnt,
            plans_count: plans_cnt,
            media_assets_count: media_assets_cnt,
            computer_actions_count: computer_actions_cnt,
            voice_sessions_count: voice_sessions_cnt,
            voice_turns_count: voice_turns_cnt,
            media_tracks_count: media_tracks_cnt,
            media_track_chunks_count,
            materialized_views_count: mat_views_cnt,
            cold_segments_count,
            tape_segments_count,
            query_cache_hits: db.query_cache_hits.load(Ordering::Relaxed),
            fulltext_docs,
            fulltext_terms,
            vector_nodes,
            vector_raw_bytes,
            vector_compressed_bytes,
            compression_profile: db.config.compression_profile,
            supported_codecs: SUPPORTED_LOSSLESS_CODECS.to_vec(),
            merkle: db.merkle.stats.clone(),
            pii_redactions_total: db.pii_redactions_total,
            last_lsn: db.wal.last_lsn(),
            flushed_lsn: db.columnar.flushed_lsn,
            recovery: db.recovery_report.clone(),
        })
    }

    /// Render Prometheus-compatible `/metrics` exposition text.
    pub fn prometheus_metrics(&self) -> Result<String> {
        let st = self.stats()?;
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let queries = db.queries_total.load(Ordering::Relaxed);
        let ingests = db.ingests_total.load(Ordering::Relaxed);
        let wal_errs = db.wal_errors_total.load(Ordering::Relaxed);
        let flush_errs = db.flush_errors_total.load(Ordering::Relaxed);
        let s3_errs = db.s3_errors_total.load(Ordering::Relaxed);
        let scrub_corrupted = db.scrub_corrupted_objects.load(Ordering::Relaxed);
        let (gc_batches, gc_writers) = self.group_commit_stats();
        let kcaps = crate::storage::kernel_io::KernelIoCapabilities::detect();
        let (cc_hits, cc_misses, cc_bytes) = crate::storage::columnar_seg::column_cache_stats();
        Ok(format!(
            "# HELP trajectdb_spans_total Total stored AI agent spans\n\
             # TYPE trajectdb_spans_total gauge\n\
             trajectdb_spans_total {}\n\
             # TYPE trajectdb_traces_total gauge\n\
             trajectdb_traces_total {}\n\
             # TYPE trajectdb_users_total gauge\n\
             trajectdb_users_total {}\n\
             # TYPE trajectdb_conversations_total gauge\n\
             trajectdb_conversations_total {}\n\
             # TYPE trajectdb_columnar_segments gauge\n\
             trajectdb_columnar_segments {}\n\
             # TYPE trajectdb_columnar_disk_bytes gauge\n\
             trajectdb_columnar_disk_bytes {}\n\
             # TYPE trajectdb_merkle_dedup_ratio gauge\n\
             trajectdb_merkle_dedup_ratio {:.4}\n\
             # TYPE trajectdb_eval_scores_total gauge\n\
             trajectdb_eval_scores_total {}\n\
             # TYPE trajectdb_memories_total gauge\n\
             trajectdb_memories_total {}\n\
             # TYPE trajectdb_sensor_frames_total gauge\n\
             trajectdb_sensor_frames_total {}\n\
             # TYPE trajectdb_media_assets_total gauge\n\
             trajectdb_media_assets_total {}\n\
             # TYPE trajectdb_computer_actions_total gauge\n\
             trajectdb_computer_actions_total {}\n\
             # TYPE trajectdb_materialized_views_total gauge\n\
             trajectdb_materialized_views_total {}\n\
             # TYPE trajectdb_tape_segments_total gauge\n\
             trajectdb_tape_segments_total {}\n\
             # TYPE trajectdb_query_cache_hits_total counter\n\
             trajectdb_query_cache_hits_total {}\n\
             # TYPE trajectdb_ingests_total counter\n\
             trajectdb_ingests_total {}\n\
             # TYPE trajectdb_queries_total counter\n\
             trajectdb_queries_total {}\n\
             # TYPE trajectdb_wal_last_lsn gauge\n\
             trajectdb_wal_last_lsn {}\n\
             # TYPE trajectdb_wal_errors_total counter\n\
             trajectdb_wal_errors_total {}\n\
             # TYPE trajectdb_flush_errors_total counter\n\
             trajectdb_flush_errors_total {}\n\
             # TYPE trajectdb_s3_errors_total counter\n\
             trajectdb_s3_errors_total {}\n\
             # TYPE trajectdb_scrub_corrupted_objects gauge\n\
             trajectdb_scrub_corrupted_objects {}\n\
             # TYPE trajectdb_group_commit_batches_total counter\n\
             trajectdb_group_commit_batches_total {}\n\
             # TYPE trajectdb_group_commit_writers_coalesced_total counter\n\
             trajectdb_group_commit_writers_coalesced_total {}\n\
             # TYPE trajectdb_kernel_hw_crc32c gauge\n\
             trajectdb_kernel_hw_crc32c {}\n\
             # TYPE trajectdb_kernel_mmap_active_segments gauge\n\
             trajectdb_kernel_mmap_active_segments {}\n\
             # TYPE trajectdb_kernel_mmap_read_hits_total counter\n\
             trajectdb_kernel_mmap_read_hits_total {}\n\
             # TYPE trajectdb_kernel_io_uring_available gauge\n\
             trajectdb_kernel_io_uring_available {}\n\
             # TYPE trajectdb_column_cache_hits_total counter\n\
             trajectdb_column_cache_hits_total {}\n\
             # TYPE trajectdb_column_cache_misses_total counter\n\
             trajectdb_column_cache_misses_total {}\n\
             # TYPE trajectdb_column_cache_bytes gauge\n\
             trajectdb_column_cache_bytes {}\n",
            st.total_spans,
            st.total_traces,
            st.unique_users,
            st.unique_conversations,
            st.columnar_segments,
            st.columnar_disk_bytes,
            st.merkle.dedup_savings_ratio(),
            st.eval_scores_count,
            st.memories_count,
            st.sensor_frames_count,
            st.media_assets_count,
            st.computer_actions_count,
            st.materialized_views_count,
            st.tape_segments_count,
            st.query_cache_hits,
            ingests,
            queries,
            st.last_lsn,
            wal_errs,
            flush_errs,
            s3_errs,
            scrub_corrupted,
            gc_batches,
            gc_writers,
            u8::from(kcaps.hw_crc32c),
            kcaps.mmap_active_segments,
            kcaps.mmap_read_hits,
            u8::from(kcaps.io_uring_available),
            cc_hits,
            cc_misses,
            cc_bytes,
        ))
    }

    /// Bump the shared write-generation counter so SQL query caches observe external state-machine
    /// mutations (e.g., Multi-Raft snapshot install of custom tables).
    pub(crate) fn bump_data_generation(&self) {
        self.data_generation.fetch_add(1, Ordering::Relaxed);
    }

    /// Paginated hydrated span export for live online shard rebalancing (`O(page_size)` I/O!).
    /// Legacy callers share the `"default"` snapshot key; concurrent exporters should pass a distinct
    /// `export_key` via [`Self::export_hydrated_spans_page_for_key`] (or [`Self::export_hydrated_spans_page_for`])
    /// so concurrent exports NEVER stomp each other!
    pub fn export_hydrated_spans_page(&self, offset: usize, limit: usize) -> Result<Vec<Span>> {
        self.export_hydrated_spans_page_for_key("default", offset, limit)
    }

    /// Concurrent-safe paginated hydrated span export isolated under `export_key`.
    pub fn export_hydrated_spans_page_for_key(
        &self,
        export_key: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Span>> {
        self.export_hydrated_spans_page_for(export_key, offset, limit)
    }

    /// Release a pinned export snapshot early (e.g. if a caller aborts mid-pagination).
    pub fn release_export_snapshot(&self, export_id: &str) {
        if let Ok(mut snaps) = self.rebalance_export_snaps.lock() {
            snaps.entries.remove(export_id);
        }
    }

    /// Concurrent-safe paginated hydrated span export keyed by caller-provided `export_id`.
    /// Pins an isolated MVCC `Arc<ColumnarSegment>` + `Arc<Span>` snapshot per `export_id` on
    /// `offset == 0` (bounded to `MAX_EXPORT_SNAPSHOTS = 64` with automatic 120s TTL cleanup
    /// and immediate release on EOF) so concurrent exports NEVER stomp or corrupt each other's pages!
    pub fn export_hydrated_spans_page_for(
        &self,
        export_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Span>> {
        let limit = limit.clamp(1, 2_000);
        let key = if export_id.is_empty() {
            "default"
        } else {
            export_id
        };
        let (segments, memtable_snap) = {
            let mut snaps = self
                .rebalance_export_snaps
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            snaps.evict_expired();
            let need_refresh = offset == 0 || !snaps.entries.contains_key(key);
            if need_refresh {
                let (segs, mem) = {
                    let db = self
                        .inner
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    (db.columnar.segments.clone(), db.snapshot_all_memtable())
                };
                if !snaps.entries.contains_key(key) {
                    snaps.enforce_cap();
                }
                let now = Instant::now();
                snaps.entries.insert(
                    key.to_string(),
                    ExportSnapshotEntry {
                        created_at: now,
                        last_used_at: now,
                        segments: segs,
                        memtable: mem,
                    },
                );
            }
            let entry = snaps.entries.get_mut(key).unwrap();
            entry.last_used_at = Instant::now();
            (entry.segments.clone(), entry.memtable.clone())
        };
        let merkle_handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };

        let mut page = Vec::with_capacity(limit.min(512));
        let mut cursor = 0usize; // cumulative LIVE rows across segments + memtable
        let end_target = offset.saturating_add(limit);

        for seg in &segments {
            let seg_live = seg.live_row_count() as usize;
            if seg_live == 0 {
                continue;
            }
            let seg_end = cursor.saturating_add(seg_live);
            if seg_end <= offset {
                cursor = seg_end;
                continue;
            }
            if cursor >= end_target {
                break;
            }
            let live_start = offset.saturating_sub(cursor);
            let live_end = end_target.saturating_sub(cursor).min(seg_live);
            if live_start < live_end {
                let (phys_start, phys_end) = if seg.deleted_row_count() == 0 {
                    (live_start, live_end)
                } else {
                    // Map live row slice `[live_start..live_end)` onto exact minimal physical row
                    // bounds `[phys_start..phys_end)`; `read_span_range` skips `.tdv`-deleted rows.
                    let total_phys = seg.zonemap.row_count as usize;
                    let mut live_seen = 0usize;
                    let mut p_start = total_phys;
                    let mut p_end = total_phys;
                    for phys in 0..total_phys {
                        if seg.is_row_deleted(phys) {
                            continue;
                        }
                        if live_seen == live_start {
                            p_start = phys;
                        }
                        live_seen += 1;
                        if live_seen == live_end {
                            p_end = phys + 1;
                            break;
                        }
                    }
                    (p_start, p_end)
                };
                if phys_start < phys_end {
                    let mut slice = seg.read_span_range(phys_start, phys_end)?;
                    for sp in &mut slice {
                        hydrate_span_with_handle(sp, &merkle_handle)?;
                    }
                    page.extend(slice);
                }
            }
            cursor = seg_end;
        }

        if cursor < end_target && !memtable_snap.is_empty() {
            let m_start = offset.saturating_sub(cursor);
            let m_end = end_target.saturating_sub(cursor).min(memtable_snap.len());
            if m_start < m_end {
                for sp in &memtable_snap[m_start..m_end] {
                    let mut owned = (**sp).clone();
                    hydrate_span_with_handle(&mut owned, &merkle_handle)?;
                    page.push(owned);
                }
            }
        }
        // True EOF: we returned fewer than `limit` live rows across ALL segments + memtable
        if page.len() < limit
            && let Ok(mut snaps) = self.rebalance_export_snaps.lock()
        {
            snaps.entries.remove(key);
        }
        Ok(page)
    }

    /// Version-aware Last-Write-Wins (LWW) span ingest for ClickHouse `ReplacingMergeTree` /
    /// PeerDB / Multi-Raft replication:
    /// - Resolves duplicate `(trace_id, span_id)` within the incoming batch AND against existing
    ///   memtable + `.tseg` storage by keeping the highest `_version` / `_peerdb_version`
    ///   (at equal version, `is_deleted` / `_peerdb_is_deleted` dominates live rows; identical
    ///   live replays are skipped idempotently).
    /// - Writes winning live updates durably BEFORE pruning older versions (zero data loss on crash!).
    /// - Applies winning `is_deleted` / `_peerdb_is_deleted` tombstones via memtable flush +
    ///   O(1) `.tdv` Roaring Deletion Vectors (dropping 100%-deleted segments) so deleted rows
    ///   NEVER resurrect on restart.
    /// - Avoids O(N²) segment rescans by checking Split-Block Bloom filters per segment and
    ///   reading projected `(trace_id, span_id)` + `read_spans_at_rows` AT MOST ONCE per
    ///   matching segment completely outside `self.inner` locks!
    ///
    /// Returns the total number of applied LWW mutations (live inserts/updates + applied tombstones).
    pub fn ingest_spans_lww(&self, spans: Vec<Span>) -> Result<usize> {
        let (live_ids, deleted_applied) = self.ingest_spans_lww_inner(spans)?;
        Ok(live_ids.len() + deleted_applied)
    }

    /// Version-aware idempotent span import for live online shard rebalancing & HTTP `?dedup_span_id=1`.
    /// Shares the exact LWW engine with [`TrajectDb::ingest_spans_lww`] (preserving newer `_version` /
    /// `_peerdb_version` updates & `is_deleted` / `_peerdb_is_deleted` tombstones while skipping
    /// identical/stale replays) and returns the inserted/updated live `(TraceId, SpanId)` list.
    pub fn ingest_spans_dedup(&self, spans: Vec<Span>) -> Result<Vec<(TraceId, SpanId)>> {
        let (live_ids, _) = self.ingest_spans_lww_inner(spans)?;
        Ok(live_ids)
    }

    fn ingest_spans_lww_inner(
        &self,
        spans: Vec<Span>,
    ) -> Result<(Vec<(TraceId, SpanId)>, usize)> {
        use crate::storage::columnar_seg::ColMask;

        if spans.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let _guard = self
            .dedup_import_lock
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;

        // Phase 1: Collapse duplicate `SpanLwwKey` (tenant_scope + trace_id + span_id + raw_span_id)
        // within the incoming batch in O(|batch|).
        // Highest `_version`/`_peerdb_version` wins; at equal version a delete tombstone dominates live,
        // and later live beats earlier live.
        let mut always_insert: Vec<Span> = Vec::new();
        let mut batch_order: Vec<Option<Span>> = Vec::with_capacity(spans.len());
        let mut batch_winners: HashMap<SpanLwwKey, (u64, bool, usize)> =
            HashMap::with_capacity(spans.len());

        for sp in spans {
            let ver = span_lww_version(&sp);
            let del = span_is_deleted(&sp);
            if sp.span_id.is_zero() {
                if !del {
                    always_insert.push(sp);
                }
                continue;
            }
            let key = sp.lww_key();
            if let Some(&(prev_ver, prev_del, prev_slot)) = batch_winners.get(&key) {
                let incoming_wins =
                    ver > prev_ver || (ver == prev_ver && (del || !prev_del));
                if incoming_wins {
                    batch_order[prev_slot] = None;
                    let slot = batch_order.len();
                    batch_order.push(Some(sp));
                    batch_winners.insert(key, (ver, del, slot));
                }
            } else {
                let slot = batch_order.len();
                batch_order.push(Some(sp));
                batch_winners.insert(key, (ver, del, slot));
            }
        }

        if batch_winners.is_empty() {
            if always_insert.is_empty() {
                return Ok((Vec::new(), 0));
            }
            return Ok((self.ingest_spans(always_insert)?, 0));
        }

        // True Stateless S3 Server Mode: bypass local WAL and local disk memtable completely!
        // Persist BOTH live spans AND `is_deleted` tombstones into S3 micro-segments so deletes
        // propagate durably across ALL stateless pods and survive restarts!
        if let Some(ref s3_eng) = self.stateless_s3 {
            let mut spans_to_commit: Vec<Span> = always_insert;
            let mut live_ids: Vec<(TraceId, SpanId)> = Vec::new();
            let mut tombstones_to_record: Vec<(SpanLwwKey, u64)> = Vec::new();
            let existing_tombstones: HashMap<SpanLwwKey, u64> = self
                .inner
                .read()
                .map(|db| {
                    batch_winners
                        .keys()
                        .filter_map(|k| db.lww_tombstones.get(k).map(|&v| (k.clone(), v)))
                        .collect()
                })
                .unwrap_or_default();
            for sp in spans_to_commit.iter_mut() {
                if sp.trace_id.is_zero() {
                    sp.trace_id = TraceId::new_random();
                }
                if sp.span_id.is_zero() {
                    sp.span_id = SpanId::new_random();
                }
                if sp.start_ns == 0 {
                    sp.start_ns = now_unix_nanos();
                }
                if sp.end_ns < sp.start_ns {
                    sp.end_ns = sp.start_ns;
                }
                live_ids.push((sp.trace_id, sp.span_id));
            }
            let mut live_for_mv: Vec<Span> = spans_to_commit.clone();
            for sp_opt in batch_order {
                let Some(mut sp) = sp_opt else {
                    continue;
                };
                let key = sp.lww_key();
                let &(in_ver, in_del, _) = batch_winners.get(&key).unwrap();
                if sp.start_ns == 0 {
                    sp.start_ns = now_unix_nanos();
                }
                if sp.end_ns < sp.start_ns {
                    sp.end_ns = sp.start_ns;
                }
                if in_del {
                    if existing_tombstones
                        .get(&key)
                        .is_none_or(|&t_ver| in_ver >= t_ver)
                    {
                        tombstones_to_record.push((key, in_ver));
                        // Commit the tombstone row durably into S3 `.tseg`!
                        spans_to_commit.push(sp);
                    }
                } else if existing_tombstones
                    .get(&key)
                    .is_none_or(|&t_ver| in_ver > t_ver)
                {
                    live_ids.push((sp.trace_id, sp.span_id));
                    live_for_mv.push(sp.clone());
                    spans_to_commit.push(sp);
                }
            }
            if !spans_to_commit.is_empty() {
                for sp in &mut spans_to_commit {
                    if !sp.output_text.is_empty() && !sp.attributes.contains_key("output_text") {
                        sp.attributes.insert(
                            "output_text".into(),
                            JsonValue::String(sp.output_text.clone()),
                        );
                    }
                    if !sp.tool_args.is_empty() && !sp.attributes.contains_key("tool_args") {
                        sp.attributes.insert(
                            "tool_args".into(),
                            JsonValue::String(sp.tool_args.clone()),
                        );
                    }
                    if !sp.tool_result.is_empty() && !sp.attributes.contains_key("tool_result") {
                        sp.attributes.insert(
                            "tool_result".into(),
                            JsonValue::String(sp.tool_result.clone()),
                        );
                    }
                }
                s3_eng.ingest(spans_to_commit)?;
                if !live_for_mv.is_empty() {
                    self.mv_catalog.on_spans_ingested(&live_for_mv)?;
                    if self
                        .mv_catalog
                        .list_mvs()
                        .map(|mvs| !mvs.is_empty())
                        .unwrap_or(false)
                    {
                        self.sync_stateless_catalog_state()?;
                    }
                }
                if let Ok(db) = self.inner.read() {
                    db.ingests_total
                        .fetch_add(live_ids.len() as u64, Ordering::Relaxed);
                    db.data_generation.fetch_add(1, Ordering::Relaxed);
                }
                if self.streaming_alerts.has_active_rules() && !live_for_mv.is_empty() {
                    for sp in &live_for_mv {
                        let ev = StreamingEvent::from_span(span_tenant_id(sp), sp);
                        let _ = self.streaming_alerts.evaluate_event(&ev);
                    }
                }
            }
            let applied_tombstones = tombstones_to_record.len();
            if !tombstones_to_record.is_empty()
                && let Ok(mut db) = self.inner.write()
            {
                for (k, v) in tombstones_to_record {
                    db.lww_tombstones
                        .entry(k)
                        .and_modify(|cur| *cur = (*cur).max(v))
                        .or_insert(v);
                }
            }
            return Ok((live_ids, applied_tombstones));
        }

        struct ExistingSpanState {
            max_ver: u64,
            is_tombstoned_only: bool,
            in_memtable: bool,
            local_seg_rows: Vec<(u64, u32)>,
            cold_seg_ids: HashSet<u64>,
        }

        // Fast `(TraceId, SpanId)` index for Bloom & columnar projected-ID pre-filtering.
        let batch_id_pairs: HashSet<(TraceId, SpanId)> = batch_winners
            .keys()
            .map(|k| (k.trace_id, k.span_id))
            .collect();

        // Phase 2: Brief read-lock snapshot of striped memtable, LWW tombstones, and segment Arcs.
        // Uses O(1/16) per-stripe `id_set` probing (skips untouched stripes and non-matching stripes!).
        let mut existing_state: HashMap<SpanLwwKey, ExistingSpanState> = HashMap::new();
        let (segments_snap, snap_seg_ids): (Vec<Arc<ColumnarSegment>>, HashSet<u64>) = loop {
            let needs_wait_flushing = {
                let db = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                db.span_memtable
                    .flushing_contains_any_id_pair(&batch_id_pairs)
            };
            if needs_wait_flushing {
                self.wait_bg_flush_done()?;
                continue;
            }
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if db
                .span_memtable
                .flushing_contains_any_id_pair(&batch_id_pairs)
            {
                drop(db);
                self.wait_bg_flush_done()?;
                continue;
            }
            for key in batch_winners.keys() {
                if let Some(&t_ver) = db.lww_tombstones.get(key) {
                    existing_state.insert(
                        key.clone(),
                        ExistingSpanState {
                            max_ver: t_ver,
                            is_tombstoned_only: true,
                            in_memtable: false,
                            local_seg_rows: Vec::new(),
                            cold_seg_ids: HashSet::new(),
                        },
                    );
                }
            }
            let matched_mem_spans = db.span_memtable.active_matching_id_pairs(&batch_id_pairs);
            for sp in &matched_mem_spans {
                let key = sp.lww_key();
                if batch_winners.contains_key(&key) {
                    let e_ver = span_lww_version(sp);
                    let e_del = span_is_deleted(sp);
                    let entry = existing_state.entry(key).or_insert_with(|| ExistingSpanState {
                        max_ver: 0,
                        is_tombstoned_only: e_del,
                        in_memtable: false,
                        local_seg_rows: Vec::new(),
                        cold_seg_ids: HashSet::new(),
                    });
                    entry.in_memtable = true;
                    if e_ver > entry.max_ver {
                        entry.max_ver = e_ver;
                        entry.is_tombstoned_only = e_del;
                    } else if e_ver == entry.max_ver && !e_del {
                        entry.is_tombstoned_only = false;
                    }
                }
            }
            let segs = db.columnar.segments.clone();
            let ids: HashSet<u64> = segs.iter().map(|s| s.zonemap.segment_id).collect();
            break (segs, ids);
        };

        // Phase 3: Off-lock single-pass segment probe (ZERO DB lock held, ZERO O(N²) rescans!).
        // For each segment: Bloom pre-filter across batch IDs -> read projected `(trace_id, span_id)`
        // ONCE -> `read_spans_at_rows` ONCE -> match strictly on tenant-isolated `sp.lww_key()`!
        let mut id_mask = ColMask::default();
        id_mask.add(ColMask::TRACE_ID);
        id_mask.add(ColMask::SPAN_ID);

        for seg in &segments_snap {
            let n = seg.zonemap.row_count as usize;
            if n == 0 || seg.live_row_count() == 0 {
                continue;
            }
            let any_bloom_hit = batch_id_pairs.iter().any(|(tid, sid)| {
                seg.zonemap.may_match_trace(tid) && seg.zonemap.may_match_span(sid)
            });
            if !any_bloom_hit {
                continue;
            }
            let proj = seg.read_projected_columns(id_mask)?;
            let (Some(tids), Some(sids)) = (proj.trace_ids.as_ref(), proj.span_ids.as_ref()) else {
                continue;
            };
            let limit = n.min(tids.len()).min(sids.len());
            let mut matched_rows: Vec<u32> = Vec::new();
            for i in 0..limit {
                if seg.is_row_deleted(i) {
                    continue;
                }
                if batch_id_pairs.contains(&(tids[i], sids[i])) {
                    matched_rows.push(i as u32);
                }
            }
            if matched_rows.is_empty() {
                continue;
            }
            let paired: Vec<(u32, Span)> = {
                let spans_at = seg.read_spans_at_rows(&matched_rows)?;
                if spans_at.len() == matched_rows.len() {
                    matched_rows.into_iter().zip(spans_at).collect()
                } else {
                    let mut fallback = Vec::with_capacity(spans_at.len());
                    for r in matched_rows {
                        if let Some(sp) = seg.read_span_at(r as usize)? {
                            fallback.push((r, sp));
                        }
                    }
                    fallback
                }
            };
            let seg_id = seg.zonemap.segment_id;
            let is_cold = seg.is_cold_remote();
            for (row_idx, sp) in paired {
                let key = sp.lww_key();
                if !batch_winners.contains_key(&key) {
                    continue;
                }
                let e_ver = span_lww_version(&sp);
                let e_del = span_is_deleted(&sp);
                let entry = existing_state.entry(key).or_insert_with(|| ExistingSpanState {
                    max_ver: 0,
                    is_tombstoned_only: e_del,
                    in_memtable: false,
                    local_seg_rows: Vec::new(),
                    cold_seg_ids: HashSet::new(),
                });
                if e_ver > entry.max_ver {
                    entry.max_ver = e_ver;
                    entry.is_tombstoned_only = e_del;
                } else if e_ver == entry.max_ver && !e_del {
                    entry.is_tombstoned_only = false;
                }
                if is_cold {
                    entry.cold_seg_ids.insert(seg_id);
                } else {
                    entry.local_seg_rows.push((seg_id, row_idx));
                }
            }
        }

        // Phase 4: Classify every winning incoming span into live insert/update, tombstone, or skip.
        let mut live_to_insert: Vec<Span> = always_insert;
        let mut live_updates_to_prune: HashMap<SpanLwwKey, u64> = HashMap::new();
        let mut tombstones_to_apply: HashMap<SpanLwwKey, u64> = HashMap::new();
        let mut local_tdv_deletes: HashMap<u64, Vec<u32>> = HashMap::new();
        let mut cold_delete_keys: HashMap<u64, HashSet<SpanLwwKey>> = HashMap::new();
        let mut memtable_live_update_keys: HashMap<SpanLwwKey, u64> = HashMap::new();
        let mut memtable_tombstone_keys: HashMap<SpanLwwKey, u64> = HashMap::new();
        let mut applied_tombstone_count = 0usize;

        for sp_opt in batch_order {
            let Some(sp) = sp_opt else {
                continue;
            };
            let key = sp.lww_key();
            let &(in_ver, in_del, _) = batch_winners.get(&key).unwrap();
            match existing_state.get(&key) {
                None => {
                    if in_del {
                        // Out-of-order tombstone: record watermark so future stale `<= in_ver` rows are rejected.
                        tombstones_to_apply.insert(key, in_ver);
                        applied_tombstone_count += 1;
                    } else {
                        live_to_insert.push(sp);
                    }
                }
                Some(ex) => {
                    if in_del {
                        if in_ver < ex.max_ver {
                            // Stale tombstone behind a newer live or deleted version -> ignore.
                            continue;
                        }
                        if ex.is_tombstoned_only && in_ver == ex.max_ver {
                            // Idempotent duplicate tombstone -> skip.
                            continue;
                        }
                        applied_tombstone_count += 1;
                        tombstones_to_apply.insert(key.clone(), in_ver);
                        if ex.in_memtable {
                            memtable_tombstone_keys.insert(key.clone(), in_ver);
                        }
                        for &(seg_id, row_idx) in &ex.local_seg_rows {
                            local_tdv_deletes.entry(seg_id).or_default().push(row_idx);
                        }
                        for &seg_id in &ex.cold_seg_ids {
                            cold_delete_keys.entry(seg_id).or_default().insert(key.clone());
                        }
                    } else if in_ver > ex.max_ver {
                        // Strictly newer live update (or resurrection over an older tombstone).
                        live_to_insert.push(sp);
                        live_updates_to_prune.insert(key.clone(), in_ver);
                        if ex.in_memtable {
                            memtable_live_update_keys.insert(key.clone(), in_ver);
                        }
                        for &(seg_id, row_idx) in &ex.local_seg_rows {
                            local_tdv_deletes.entry(seg_id).or_default().push(row_idx);
                        }
                        for &seg_id in &ex.cold_seg_ids {
                            cold_delete_keys.entry(seg_id).or_default().insert(key.clone());
                        }
                    }
                    // Otherwise (`in_ver <= ex.max_ver` and `!in_del`): idempotent duplicate or stale update -> skip!
                }
            }
        }

        // Phase 5a: Evict superseded `(trace_id, span_id)` entries from secondary indexes in O(k)
        // strictly BEFORE ingesting winning live updates so FIFO ordering is `Remove(old) -> Batch(new)`,
        // then write winning live inserts/updates durably FIRST (zero data loss on crash!).
        if !live_updates_to_prune.is_empty() {
            let superseded_ids: Vec<(TraceId, SpanId)> = live_updates_to_prune
                .keys()
                .map(|k| (k.trace_id, k.span_id))
                .collect();
            if self.ingest_flags.async_secondary_indexing {
                self.indexer.enqueue_remove(superseded_ids);
            } else if let Ok(db) = self.inner.read()
                && let Ok(mut idx) = db.indexes.write()
            {
                apply_remove_index_ids(&mut idx, &superseded_ids);
                db.indexer.fulltext_full.store(
                    idx.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                    Ordering::Relaxed,
                );
                db.indexer.vector_full.store(
                    idx.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                    Ordering::Relaxed,
                );
            }
        }
        let inserted_ids = if live_to_insert.is_empty() {
            Vec::new()
        } else {
            self.ingest_spans_internal(live_to_insert, true)?
        };

        // Phase 5b: Apply tombstones and prune superseded older copies under a single write lock.
        let need_cleanup = !live_updates_to_prune.is_empty()
            || !tombstones_to_apply.is_empty()
            || !local_tdv_deletes.is_empty()
            || !cold_delete_keys.is_empty();
        if need_cleanup {
            let (_flush_write_guard, mut db) = self.quiesce_bg_flush_and_lock_write()?;

            // Update bounded in-memory LWW tombstone watermark table.
            for key in live_updates_to_prune.keys() {
                db.lww_tombstones.remove(key);
            }
            for (key, &ver) in &tombstones_to_apply {
                if db.lww_tombstones.len() >= 100_000 && !db.lww_tombstones.contains_key(key) {
                    // Evict an arbitrary slice of entries to keep watermark table strictly bounded.
                    let drop_keys: Vec<SpanLwwKey> =
                        db.lww_tombstones.keys().take(10_000).cloned().collect();
                    for dk in drop_keys {
                        db.lww_tombstones.remove(&dk);
                    }
                }
                db.lww_tombstones
                    .entry(key.clone())
                    .and_modify(|cur| *cur = (*cur).max(ver))
                    .or_insert(ver);
            }

            let mut removed_any = false;

            // Crash-safe memtable tombstone handling: if ANY tombstoned key currently resides in
            // `span_memtable`, flush memtable FIRST so `flushed_lsn` advances past the old WAL
            // record and the deleted row can NEVER resurrect on restart!
            let mem_has_tombstone_hit = if !memtable_tombstone_keys.is_empty()
                && !db.span_memtable.active_is_empty()
            {
                let tomb_pairs: HashSet<(TraceId, SpanId)> = memtable_tombstone_keys
                    .keys()
                    .map(|k| (k.trace_id, k.span_id))
                    .collect();
                db.span_memtable
                    .active_matching_id_pairs(&tomb_pairs)
                    .iter()
                    .any(|sp| {
                        memtable_tombstone_keys
                            .get(&sp.lww_key())
                            .is_some_and(|&del_ver| span_lww_version(sp) <= del_ver)
                    })
            } else {
                false
            };
            if mem_has_tombstone_hit {
                flush_local_data_inner(&mut db, false)?;
            }

            // Prune strictly older versions from `span_memtable` for live updates (leaving the
            // newly ingested winning version intact!) — touches ONLY the updated traces' stripes!
            if !memtable_live_update_keys.is_empty() && !db.span_memtable.active_is_empty() {
                let live_tids: HashSet<TraceId> = memtable_live_update_keys
                    .keys()
                    .map(|k| k.trace_id)
                    .collect();
                let pruned = db.span_memtable.retain_active_for_traces(&live_tids, |sp| {
                    match memtable_live_update_keys.get(&sp.lww_key()) {
                        Some(&new_ver) => span_lww_version(sp) >= new_ver,
                        None => true,
                    }
                });
                if pruned > 0 {
                    removed_any = true;
                }
            }

            // Build unified `(threshold_ver, include_equal)` map for any newly flushed/compacted
            // segments not present in `snap_seg_ids` (handles both Step 5b flush AND any
            // concurrent flush/compaction that occurred between Phase 2 and Phase 5b!).
            let mut prune_threshold: HashMap<SpanLwwKey, (u64, bool)> =
                HashMap::with_capacity(live_updates_to_prune.len() + tombstones_to_apply.len());
            for (k, &v) in &live_updates_to_prune {
                prune_threshold.insert(k.clone(), (v, false));
            }
            for (k, &v) in &tombstones_to_apply {
                prune_threshold.insert(k.clone(), (v, true));
            }

            if !prune_threshold.is_empty() {
                let prune_id_pairs: HashSet<(TraceId, SpanId)> = prune_threshold
                    .keys()
                    .map(|k| (k.trace_id, k.span_id))
                    .collect();
                for seg in &db.columnar.segments {
                    let seg_id = seg.zonemap.segment_id;
                    if snap_seg_ids.contains(&seg_id) {
                        continue;
                    }
                    let n = seg.zonemap.row_count as usize;
                    if n == 0 || seg.live_row_count() == 0 {
                        continue;
                    }
                    let hit = prune_id_pairs.iter().any(|(tid, sid)| {
                        seg.zonemap.may_match_trace(tid) && seg.zonemap.may_match_span(sid)
                    });
                    if !hit {
                        continue;
                    }
                    let proj = seg.read_projected_columns(id_mask)?;
                    let (Some(tids), Some(sids)) =
                        (proj.trace_ids.as_ref(), proj.span_ids.as_ref())
                    else {
                        continue;
                    };
                    let limit = n.min(tids.len()).min(sids.len());
                    let mut cand_rows: Vec<u32> = Vec::new();
                    for i in 0..limit {
                        if !seg.is_row_deleted(i) && prune_id_pairs.contains(&(tids[i], sids[i])) {
                            cand_rows.push(i as u32);
                        }
                    }
                    if cand_rows.is_empty() {
                        continue;
                    }
                    let spans_at = seg.read_spans_at_rows(&cand_rows)?;
                    if spans_at.len() == cand_rows.len() {
                        for (row_idx, sp) in cand_rows.into_iter().zip(spans_at) {
                            let lww_k = sp.lww_key();
                            if let Some(&(thr, inc_eq)) = prune_threshold.get(&lww_k) {
                                let rver = span_lww_version(&sp);
                                if (inc_eq && rver <= thr) || (!inc_eq && rver < thr) {
                                    if seg.is_cold_remote() {
                                        cold_delete_keys
                                            .entry(seg_id)
                                            .or_default()
                                            .insert(lww_k);
                                    } else {
                                        local_tdv_deletes
                                            .entry(seg_id)
                                            .or_default()
                                            .push(row_idx);
                                    }
                                }
                            }
                        }
                    } else {
                        for row_idx in cand_rows {
                            if let Some(sp) = seg.read_span_at(row_idx as usize)? {
                                let lww_k = sp.lww_key();
                                if let Some(&(thr, inc_eq)) = prune_threshold.get(&lww_k) {
                                    let rver = span_lww_version(&sp);
                                    if (inc_eq && rver <= thr) || (!inc_eq && rver < thr) {
                                        if seg.is_cold_remote() {
                                            cold_delete_keys
                                                .entry(seg_id)
                                                .or_default()
                                                .insert(lww_k);
                                        } else {
                                            local_tdv_deletes
                                                .entry(seg_id)
                                                .or_default()
                                                .push(row_idx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Apply O(1) `.tdv` Roaring Deletion Vectors to local segments (dropping 100%-deleted segments!).
            for (seg_id, mut rows) in local_tdv_deletes {
                rows.sort_unstable();
                rows.dedup();
                let seg_info = db
                    .columnar
                    .segments
                    .iter()
                    .find(|s| s.zonemap.segment_id == seg_id && !s.is_cold_remote())
                    .map(|s| {
                        let live_hits = rows
                            .iter()
                            .filter(|&&r| !s.is_row_deleted(r as usize))
                            .count() as u64;
                        (live_hits, s.live_row_count())
                    });
                let Some((live_hits, live_before)) = seg_info else {
                    continue;
                };
                if live_hits == 0 {
                    continue;
                }
                if live_hits >= live_before && !self.branches.is_segment_pinned(seg_id) {
                    db.columnar.remove_segment_by_id(seg_id)?;
                    db.tier_manager.records.remove(&seg_id);
                    removed_any = true;
                } else {
                    let newly = db.columnar.soft_delete_rows_in_segment(seg_id, &rows)?;
                    if newly > 0 {
                        removed_any = true;
                    }
                }
            }

            // Purge superseded/tombstoned rows from cold remote segments if attached.
            if !cold_delete_keys.is_empty() && !db.columnar.has_pending_cold() {
                let (_, cold_removed) = db.columnar.purge_matching_pruned(
                    |zm| cold_delete_keys.contains_key(&zm.segment_id),
                    |sp| {
                        let k = sp.lww_key();
                        if let Some(&(thr, inc_eq)) = prune_threshold.get(&k) {
                            let rver = span_lww_version(sp);
                            (inc_eq && rver <= thr) || (!inc_eq && rver < thr)
                        } else {
                            false
                        }
                    },
                )?;
                if cold_removed > 0 {
                    removed_any = true;
                }
            }

            let mut need_indexer_sync = false;
            if removed_any {
                // O(k) targeted tombstone removal from secondary indexes instead of O(N) full-DB rebuild!
                // Superseded live updates were already evicted before Phase 5a so their newer version stays indexed.
                if !tombstones_to_apply.is_empty() {
                    let tomb_ids: Vec<(TraceId, SpanId)> = tombstones_to_apply
                        .keys()
                        .map(|k| (k.trace_id, k.span_id))
                        .collect();
                    if db.config.async_secondary_indexing {
                        db.indexer.enqueue_remove(tomb_ids);
                        need_indexer_sync = true;
                    } else if let Ok(mut idx) = db.indexes.write() {
                        apply_remove_index_ids(&mut idx, &tomb_ids);
                        db.indexer.fulltext_full.store(
                            idx.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                            Ordering::Relaxed,
                        );
                        db.indexer.vector_full.store(
                            idx.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                            Ordering::Relaxed,
                        );
                    }
                }
                db.data_generation.fetch_add(1, Ordering::Relaxed);
            }
            drop(db);
            if removed_any {
                self.mv_catalog.invalidate_span_coverage();
            }
            if need_indexer_sync {
                self.indexer.sync_barrier();
            }
        }

        Ok((inserted_ids, applied_tombstone_count))
    }

    /// Export query results directly to an **Apache Iceberg Format v2** Zero-ETL lakehouse snapshot
    /// (local directory or attached S3/GCS `ObjectStore` when `use_object_store = true`).
    pub fn export_iceberg_v2(
        &self,
        table_dir_or_prefix: &str,
        table_name: &str,
        sql: &str,
        use_object_store: bool,
        role: Option<&str>,
    ) -> Result<crate::storage::iceberg::IcebergSnapshotReport> {
        let parsed = parse_query(sql)?;
        if !is_pure_select_stmt(&parsed) {
            return Err(DbError::InvalidArgument(
                "Apache Iceberg v2 export strictly permits read-only SELECT queries".into(),
            ));
        }
        let res = self.query_as_role(sql, role)?;
        if use_object_store {
            let store = {
                let db = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                db.cold_store.clone().ok_or_else(|| {
                    DbError::InvalidArgument(
                        "object-store Iceberg export requires a configured S3/GCS ObjectStore".into(),
                    )
                })?
            };
            crate::storage::iceberg::export_iceberg_v2_object_store(
                &store,
                table_dir_or_prefix,
                table_name,
                &res.columns,
                &res.rows,
            )
        } else {
            let validated_dir = self.validate_local_admin_path(table_dir_or_prefix, true)?;
            crate::storage::iceberg::export_iceberg_v2_local(
                validated_dir.to_string_lossy().as_ref(),
                table_name,
                &res.columns,
                &res.rows,
            )
        }
    }

    pub fn read_analytical_projections(&self) -> Result<(Vec<AnalyticalProjection>, Vec<Span>)> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut projs = Vec::with_capacity(db.columnar.segments.len());
        for seg in &db.columnar.segments {
            if seg.live_row_count() == 0 {
                continue;
            }
            let mut proj = seg.read_analytical_projection()?;
            if seg.deleted_row_count() > 0 {
                let n = proj.trace_ids.len();
                let mut live_mask = crate::query::simd::bitmask_all_ones(n);
                seg.mask_live_rows(0, n, &mut live_mask);
                filter_analytical_projection_by_mask(&mut proj, &live_mask);
            }
            projs.push(proj);
        }
        Ok((
            projs,
            db.snapshot_all_memtable()
                .into_iter()
                .map(|s| (*s).clone())
                .collect(),
        ))
    }
}

const REPLICATED_HYDRATED_SPAN_MAGIC: &[u8; 8] = b"TDBHSPAN";
const REPLICATED_LSN_FILE: &str = "REPLICATED_LSN";

fn load_replicated_lsn(wal_dir: &Path) -> u64 {
    fs::read_to_string(wal_dir.join(REPLICATED_LSN_FILE))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn persist_replicated_lsn(wal_dir: &Path, lsn: u64) -> Result<()> {
    use std::io::Write;
    fs::create_dir_all(wal_dir)?;
    let tmp = wal_dir.join(format!("{REPLICATED_LSN_FILE}.tmp"));
    let dst = wal_dir.join(REPLICATED_LSN_FILE);
    {
        let mut f = fs::File::create(&tmp)?;
        writeln!(f, "{lsn}")?;
        f.sync_data()?;
    }
    fs::rename(&tmp, &dst)?;
    fs::File::open(wal_dir)?.sync_all()?;
    Ok(())
}

fn canonicalize_best_effort(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return c;
    }
    let mut cur = p.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent.to_path_buf();
    }
    let mut base = fs::canonicalize(&cur).unwrap_or(cur);
    for part in suffix.into_iter().rev() {
        base.push(part);
    }
    base
}

fn validate_local_admin_path_with_bounds(
    raw_path: &str,
    allowed_dir: Option<&Path>,
    forbidden_root: Option<&Path>,
) -> Result<PathBuf> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(DbError::InvalidArgument(
            "local admin path cannot be empty".into(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(DbError::InvalidArgument(
            "local admin path cannot contain NUL bytes".into(),
        ));
    }
    let path = Path::new(trimmed);
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(DbError::InvalidArgument(format!(
                "local admin path '{trimmed}' cannot contain '..' traversal"
            )));
        }
    }
    let resolved = if let Some(allowed) = allowed_dir {
        crate::security::validate_copy_path(path, allowed)?
    } else {
        path.to_path_buf()
    };
    if let Some(froot) = forbidden_root {
        let canon_target = canonicalize_best_effort(&resolved);
        let canon_root = canonicalize_best_effort(froot);
        if canon_target.parent().is_none()
            || canon_target == canon_root
            || canon_root.starts_with(&canon_target)
        {
            return Err(DbError::InvalidArgument(format!(
                "refusing destructive admin path '{}' matching or enclosing storage root '{}'",
                resolved.display(),
                froot.display()
            )));
        }
    }
    Ok(resolved)
}

fn validate_pitr_paths(src: &Path, dst: &Path) -> Result<(PathBuf, PathBuf)> {
    let src_s = src.to_string_lossy();
    let dst_s = dst.to_string_lossy();
    let src_valid = validate_local_admin_path_with_bounds(&src_s, None, None)?;
    let dst_valid = validate_local_admin_path_with_bounds(&dst_s, None, Some(&src_valid))?;
    let canon_src = canonicalize_best_effort(&src_valid);
    let canon_dst = canonicalize_best_effort(&dst_valid);
    if canon_dst.starts_with(&canon_src) {
        return Err(DbError::InvalidArgument(format!(
            "refusing PITR target '{}' inside source directory '{}'",
            dst_valid.display(),
            src_valid.display()
        )));
    }
    if dst_valid.join(crate::storage::backup::DATA_DIR_LOCK_FILE).exists() {
        let _probe = DataDirLock::acquire_existing_dir(&dst_valid).map_err(|_| {
            DbError::InvalidArgument(format!(
                "refusing PITR restore into active locked database directory '{}'",
                dst_valid.display()
            ))
        })?;
    }
    Ok((src_valid, dst_valid))
}

/// Collect unpublished local `.tsst` files from `<data_dir>/eval_lsm/LSM_MANIFEST` for off-lock S3 upload.
fn collect_local_eval_sst_uploads(data_dir: &Path) -> Vec<(u64, u8, String, PathBuf)> {
    let lsm_dir = data_dir.join("eval_lsm");
    let manifest_path = lsm_dir.join("LSM_MANIFEST");
    let Ok(text) = fs::read_to_string(&manifest_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("sst=") {
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() == 3
                && let (Ok(id), Ok(level)) = (parts[0].parse::<u64>(), parts[1].parse::<u8>())
            {
                let path = lsm_dir.join(parts[2]);
                if path.exists() {
                    out.push((id, level, parts[2].to_string(), path));
                }
            }
        }
    }
    out
}

/// Phase 2 off-lock upload of local `.tsst` files to `ObjectStore` (ZERO DB lock held!).
fn upload_eval_ssts_offlock(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    local_ssts: &[(u64, u8, String, PathBuf)],
) -> Result<Vec<(crate::storage::compactor::ManifestEvalSstEntry, PathBuf)>> {
    let clean_prefix = prefix.trim_matches('/');
    let mut uploaded = Vec::with_capacity(local_ssts.len());
    for (id, level, fname, path) in local_ssts {
        if !path.exists() {
            continue;
        }
        let raw = fs::read(path)?;
        let nonce = SpanId::new_random().to_hex();
        let object_key = format!("{clean_prefix}/eval_lsm/L{level}_{id:08}_{nonce}.tsst");
        store.put(&object_key, &raw)?;
        uploaded.push((
            crate::storage::compactor::ManifestEvalSstEntry {
                sst_id: *id,
                level: *level,
                filename: fname.clone(),
                object_key,
                file_size_bytes: raw.len() as u64,
            },
            path.clone(),
        ));
    }
    Ok(uploaded)
}

/// Single-thread zero-spawn Merkle FastCDC + BLAKE3 + Solid-Block Zstd + `encode_bin()` prep
/// used when multiple concurrent streaming writers are already saturating CPU cores (eliminating
/// nested OS thread-spawn oversubscription while producing byte-for-byte identical Merkle blocks).
fn prepare_spans_merkle_inline(
    spans: &mut [Span],
    read_handle: &crate::storage::merkle_dag::MerkleReadHandle,
    zstd_level: i32,
    key_ring: Option<&KeyRing>,
    attr_intern_min_bytes: usize,
    attr_cdc_str_prefix: &str,
    attr_cdc_json_prefix: &str,
) -> Result<crate::storage::merkle_dag::PreparedMerkleBatch> {
    use crate::codec::compress::detect_media_format;
    use crate::codec::media::fastcdc_split;
    use crate::crypto::blake3::Blake3Hasher;
    use crate::model::pricing::approx_tokens;
    use crate::storage::merkle_dag::{
        build_precompressed_solid_block, DagNode, PreparedMerkleBatch, FASTCDC_MANIFEST_MAGIC,
        SOLID_BLOCK_MAX_RATIO_TARGET_BYTES, SOLID_BLOCK_TARGET_BYTES,
    };

    const FASTCDC_LARGE_MIN_CHUNK: usize = 16_384;
    const FASTCDC_LARGE_AVG_CHUNK: usize = 65_536;
    const FASTCDC_LARGE_MAX_CHUNK: usize = 262_144;

    let solid_target_bytes = if zstd_level >= 4 {
        SOLID_BLOCK_MAX_RATIO_TARGET_BYTES
    } else {
        SOLID_BLOCK_TARGET_BYTES
    };

    let mut seen_chunks: HashSet<Hash256> = HashSet::new();
    let mut seen_nodes: HashSet<Hash256> = HashSet::new();
    let mut solid_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut passthrough_chunks: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut dag_nodes: Vec<DagNode> = Vec::new();
    let mut encoded_bins: Vec<Vec<u8>> = Vec::with_capacity(spans.len());
    let mut logical_bytes_delta = 0u64;
    let mut msg_refs_delta = 0u64;
    let mut deduped_msg_refs_delta = 0u64;

    for sp in spans.iter_mut() {
        if !sp.input_messages.is_empty() {
            let mut parent: Option<Hash256> = None;
            for (idx, msg) in sp.input_messages.iter().enumerate() {
                let bytes = msg.canonical_bytes();
                let tokens = approx_tokens(&msg.content) as u32 + 4;
                let mut ch = Blake3Hasher::new();
                ch.update(&[0x00]);
                ch.update(&bytes);
                let chunk_hash = Hash256(ch.finalize());

                msg_refs_delta += 1;
                logical_bytes_delta += bytes.len() as u64;
                if seen_chunks.contains(&chunk_hash)
                    || read_handle.contains_chunk_fast(&chunk_hash)?
                {
                    deduped_msg_refs_delta += 1;
                } else {
                    seen_chunks.insert(chunk_hash);
                    if detect_media_format(&bytes).is_already_compressed() {
                        passthrough_chunks.push((chunk_hash, bytes));
                    } else {
                        solid_chunks.push((chunk_hash, bytes));
                    }
                }

                let mut nh = Blake3Hasher::new();
                nh.update(&[0x01]);
                nh.update(&parent.unwrap_or(Hash256::ZERO).0);
                nh.update(&chunk_hash.0);
                let node_hash = Hash256(nh.finalize());
                if !seen_nodes.contains(&node_hash)
                    && read_handle.get_dag_node(node_hash)?.is_none()
                {
                    seen_nodes.insert(node_hash);
                    dag_nodes.push(DagNode {
                        node_hash,
                        parent_hash: parent,
                        chunk_hash,
                        depth: (idx + 1) as u32,
                        approx_tokens: tokens,
                    });
                }
                parent = Some(node_hash);
            }
            sp.context_dag_head = parent;
            sp.context_depth = sp.input_messages.len() as u32;
        }

        let mut intern_field = |text: &mut String| -> Result<Option<Hash256>> {
            if text.is_empty() {
                return Ok(None);
            }
            let raw_vec = std::mem::take(text).into_bytes();
            let mut h = Blake3Hasher::new();
            h.update(&[0x00]);
            h.update(&raw_vec);
            let hash = Hash256(h.finalize());
            logical_bytes_delta += raw_vec.len() as u64;
            if !seen_chunks.contains(&hash) && !read_handle.contains_chunk_fast(&hash)? {
                seen_chunks.insert(hash);
                if detect_media_format(&raw_vec).is_already_compressed()
                    || raw_vec.len() >= solid_target_bytes
                {
                    passthrough_chunks.push((hash, raw_vec));
                } else {
                    solid_chunks.push((hash, raw_vec));
                }
            }
            Ok(Some(hash))
        };

        if !sp.output_text.is_empty() {
            sp.output_blob_ref = intern_field(&mut sp.output_text)?;
        }
        if !sp.tool_args.is_empty() {
            sp.tool_args_ref = intern_field(&mut sp.tool_args)?;
        }
        if !sp.tool_result.is_empty() {
            sp.tool_result_ref = intern_field(&mut sp.tool_result)?;
        }

        for (ak, av) in sp.attributes.iter_mut() {
            if ak.starts_with("__tdb_") {
                continue;
            }
            let (raw_bytes, prefix): (Option<Vec<u8>>, &str) = match av {
                JsonValue::String(s)
                    if s.len() >= attr_intern_min_bytes
                        && !s.starts_with(attr_cdc_str_prefix)
                        && !s.starts_with(attr_cdc_json_prefix) =>
                {
                    (Some(std::mem::take(s).into_bytes()), attr_cdc_str_prefix)
                }
                JsonValue::Object(_) | JsonValue::Array(_) => {
                    let raw = av.to_canonical_string();
                    if raw.len() >= attr_intern_min_bytes {
                        (Some(raw.into_bytes()), attr_cdc_json_prefix)
                    } else {
                        (None, "")
                    }
                }
                _ => (None, ""),
            };
            let Some(data) = raw_bytes else {
                continue;
            };
            let mut bh = Blake3Hasher::new();
            bh.update(&[0x02]);
            bh.update(&data);
            let blob_hash = Hash256(bh.finalize());

            if seen_chunks.contains(&blob_hash) || read_handle.contains_chunk_fast(&blob_hash)? {
                logical_bytes_delta += data.len() as u64;
            } else {
                let media_fmt = detect_media_format(&data);
                let ranges: Vec<(usize, usize)> = if data.is_empty() {
                    Vec::new()
                } else if data.len() <= FASTCDC_LARGE_AVG_CHUNK {
                    vec![(0, data.len())]
                } else {
                    fastcdc_split(
                        &data,
                        FASTCDC_LARGE_MIN_CHUNK,
                        FASTCDC_LARGE_AVG_CHUNK,
                        FASTCDC_LARGE_MAX_CHUNK,
                    )
                };
                let mut chunk_hashes = Vec::with_capacity(ranges.len());
                for (off, len) in ranges {
                    let slice = &data[off..off + len];
                    let mut ch = Blake3Hasher::new();
                    ch.update(&[0x00]);
                    ch.update(slice);
                    let chunk_hash = Hash256(ch.finalize());
                    logical_bytes_delta += len as u64;
                    if !seen_chunks.contains(&chunk_hash)
                        && !read_handle.contains_chunk_fast(&chunk_hash)?
                    {
                        seen_chunks.insert(chunk_hash);
                        if media_fmt.is_already_compressed() {
                            passthrough_chunks.push((chunk_hash, slice.to_vec()));
                        } else {
                            solid_chunks.push((chunk_hash, slice.to_vec()));
                        }
                    }
                    chunk_hashes.push(chunk_hash);
                }
                let mut manifest = Vec::with_capacity(16 + chunk_hashes.len() * 32);
                manifest.extend_from_slice(FASTCDC_MANIFEST_MAGIC);
                manifest.extend_from_slice(&(data.len() as u64).to_le_bytes());
                let chunk_count_u32 = u32::try_from(chunk_hashes.len()).map_err(|_| {
                    DbError::PayloadTooLarge("FastCDC chunk count exceeds u32::MAX".into())
                })?;
                manifest.extend_from_slice(&chunk_count_u32.to_le_bytes());
                for ch in &chunk_hashes {
                    manifest.extend_from_slice(&ch.0);
                }
                seen_chunks.insert(blob_hash);
                solid_chunks.push((blob_hash, manifest));
            }
            *av = JsonValue::String(format!("{prefix}{}", blob_hash.to_hex()));
        }

        sp.input_messages.clear();
        sp.output_text.clear();
        sp.tool_args.clear();
        sp.tool_result.clear();
        encoded_bins.push(sp.encode_bin());
    }

    if solid_chunks.len() > 1 {
        solid_chunks.sort_unstable_by(|a, b| {
            let ba = a.1.as_slice();
            let bb = b.1.as_slice();
            let pa = &ba[..ba.len().min(64)];
            let pb = &bb[..bb.len().min(64)];
            pa.cmp(pb).then_with(|| ba.len().cmp(&bb.len()))
        });
    }

    let mut solid_blocks = Vec::new();
    let mut cur_bucket: Vec<(Hash256, Vec<u8>)> = Vec::new();
    let mut cur_bucket_bytes = 0usize;
    for (h, raw) in solid_chunks {
        let rlen = raw.len();
        if !cur_bucket.is_empty() && cur_bucket_bytes.saturating_add(rlen) > solid_target_bytes {
            solid_blocks.push(build_precompressed_solid_block(
                &cur_bucket,
                zstd_level,
                key_ring,
            )?);
            cur_bucket.clear();
            cur_bucket_bytes = 0;
        }
        cur_bucket_bytes = cur_bucket_bytes.saturating_add(rlen);
        cur_bucket.push((h, raw));
        if cur_bucket_bytes >= solid_target_bytes {
            solid_blocks.push(build_precompressed_solid_block(
                &cur_bucket,
                zstd_level,
                key_ring,
            )?);
            cur_bucket.clear();
            cur_bucket_bytes = 0;
        }
    }
    if !cur_bucket.is_empty() {
        solid_blocks.push(build_precompressed_solid_block(
            &cur_bucket,
            zstd_level,
            key_ring,
        )?);
    }

    Ok(PreparedMerkleBatch {
        solid_blocks,
        passthrough_chunks,
        dag_nodes,
        encoded_bins,
        logical_bytes_delta,
        msg_refs_delta,
        deduped_msg_refs_delta,
    })
}

/// Phase 1 local-only flush (ZERO S3 HTTP calls!): flushes Merkle packfile/dag_log locally,
/// flushes `span_memtable` into local `.tseg` + `.tidx`, flushes `eval_lsm` into local `.tsst`,
/// and optionally persists secondary indexes `.tidx`/`.thnsw`.
/// Returns `(target_lsn, lsm_flushed)`.
pub(crate) fn flush_local_data_inner(
    db: &mut DbInner,
    include_secondary_indexes: bool,
) -> Result<(u64, bool)> {
    if include_secondary_indexes {
        db.indexer.sync_barrier();
    }
    db.merkle.sync_local_only()?;
    let target_lsn = db.wal.last_lsn();

    if !db.span_memtable.active_is_empty() {
        let (min_lsn, max_lsn) = db.span_memtable.active_lsn_bounds();
        let active_spans = db.span_memtable.snapshot_active();

        // Multi-Tenant Affinity Partitioning (solves 100k customers × 100 unique custom attributes):
        let mut distinct_projects: HashSet<&str> = HashSet::new();
        let mut sample_attr_keys: HashSet<&str> = HashSet::new();
        for sp in &active_spans {
            if let Some(JsonValue::String(pid)) = sp.attributes.get("project_id")
                && !pid.is_empty()
            {
                distinct_projects.insert(pid.as_str());
            }
            if sample_attr_keys.len() < 2_048 {
                for k in sp.attributes.keys() {
                    sample_attr_keys.insert(k.as_str());
                }
            }
        }
        let target_buckets = if active_spans.len() >= 1_024
            && distinct_projects.len() >= 32
            && sample_attr_keys.len() >= 2_048
        {
            (active_spans.len() / 512)
                .clamp(2, 16)
                .min(distinct_projects.len())
        } else {
            1
        };

        let flushed_segs: Vec<Arc<crate::storage::columnar_seg::ColumnarSegment>> =
            if target_buckets == 1 {
                let owned_spans: Vec<Span> =
                    active_spans.iter().map(|s| (**s).clone()).collect();
                let merkle_ref = &db.merkle;
                vec![Arc::new(
                    db.columnar
                        .flush_spans_with_merkle(&owned_spans, min_lsn, max_lsn, Some(merkle_ref))?
                        .clone(),
                )]
            } else {
                let mut buckets: Vec<Vec<Span>> = (0..target_buckets).map(|_| Vec::new()).collect();
                for sp in &active_spans {
                    let bidx = match sp.attributes.get("project_id") {
                        Some(JsonValue::String(pid)) if !pid.is_empty() => {
                            let h = crate::crypto::blake3::hash(pid.as_bytes());
                            (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize) % target_buckets
                        }
                        _ => 0,
                    };
                    buckets[bidx].push((**sp).clone());
                }
                let merkle_ref = &db.merkle;
                db.columnar
                    .flush_span_buckets_with_merkle(&buckets, min_lsn, max_lsn, Some(merkle_ref))?
            };

        for seg in flushed_segs {
            if let Some(fname) = seg.path.file_name().and_then(|n| n.to_str()) {
                db.tier_manager.register_hot_segment(
                    seg.zonemap.segment_id,
                    fname.to_string(),
                    seg.zonemap.min_start_ns,
                    seg.zonemap.max_start_ns,
                    seg.file_size_bytes,
                    seg.zonemap.row_count,
                );
            }
        }
        db.tier_manager.save()?;
        db.span_memtable.clear_active();
    }

    let lsm_flushed = db.eval_lsm.flush()?;

    if include_secondary_indexes
        && let Ok(mut idx) = db.indexes.write()
        && idx.dirty
    {
        let idx_dir = db.config.data_dir.join("indexes");
        let kr = db.config.resolved_key_ring();
        save_secondary_fulltext_index(&idx.fulltext, &idx_dir.join("fulltext.tidx"), kr.as_ref())?;
        save_secondary_vector_index(&idx.vector, &idx_dir.join("vectors.thnsw"), kr.as_ref())?;
        let wm_tmp = idx_dir.join("watermark.lsn.tmp");
        let wm_final = idx_dir.join("watermark.lsn");
        let _ = fs::write(
            &wm_tmp,
            format!("{}\n", db.columnar.flushed_lsn.max(target_lsn)),
        );
        let _ = fs::rename(&wm_tmp, &wm_final);
        idx.dirty = false;
    }

    Ok((target_lsn, lsm_flushed))
}

const SECONDARY_FULLTEXT_AAD: &[u8] = b"trajectdb:idx:fulltext";
const SECONDARY_HNSW_AAD: &[u8] = b"trajectdb:idx:hnsw";

fn save_secondary_fulltext_index(
    ft: &FullTextIndex,
    path: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<()> {
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    let Some(kr) = active_kr else {
        return ft.save(path);
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut plain = ft.to_bytes()?;
    let sealed_res = kr.encrypt(SECONDARY_FULLTEXT_AAD, &plain);
    crate::crypto::aead::zeroize_bytes(&mut plain);
    let sealed = sealed_res?;
    let tmp = path.with_extension("tidx.enc.tmp");
    let write_res: Result<()> = (|| {
        {
            let mut f = fs::File::create(&tmp)?;
            std::io::Write::write_all(&mut f, &sealed)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(p) = path.parent()
        && let Ok(df) = fs::File::open(p)
    {
        let _ = df.sync_all();
    }
    Ok(())
}

fn load_secondary_fulltext_index(
    path: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<FullTextIndex> {
    let raw = fs::read(path)?;
    let is_env = crate::crypto::aead::is_aead_envelope(&raw);
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    if is_env {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                "indexes/fulltext.tidx is AEAD-encrypted but no KMS KeyRing is configured".into(),
            )
        })?;
        let mut plain = kr.decrypt(SECONDARY_FULLTEXT_AAD, &raw)?;
        let res = FullTextIndex::from_bytes(&plain);
        crate::crypto::aead::zeroize_bytes(&mut plain);
        res
    } else if active_kr.is_some() {
        Err(DbError::Corruption(
            "plaintext or tampered indexes/fulltext.tidx rejected while KMS KeyRing is configured"
                .into(),
        ))
    } else {
        FullTextIndex::from_bytes(&raw)
    }
}

fn save_secondary_vector_index(
    vec_idx: &HnswIndex,
    path: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<()> {
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    let Some(kr) = active_kr else {
        return vec_idx.save(path);
    };
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut plain = vec_idx.to_bytes()?;
    let sealed_res = kr.encrypt(SECONDARY_HNSW_AAD, &plain);
    crate::crypto::aead::zeroize_bytes(&mut plain);
    let sealed = sealed_res?;
    let tmp = path.with_extension("thnsw.enc.tmp");
    let write_res: Result<()> = (|| {
        {
            let mut f = fs::File::create(&tmp)?;
            std::io::Write::write_all(&mut f, &sealed)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Some(p) = path.parent()
        && let Ok(df) = fs::File::open(p)
    {
        let _ = df.sync_all();
    }
    Ok(())
}

fn load_secondary_vector_index(path: &Path, key_ring: Option<&KeyRing>) -> Result<HnswIndex> {
    let raw = fs::read(path)?;
    let is_env = crate::crypto::aead::is_aead_envelope(&raw);
    let active_kr = key_ring.filter(|kr| kr.has_master_key());
    if is_env {
        let kr = active_kr.ok_or_else(|| {
            DbError::Corruption(
                "indexes/vectors.thnsw is AEAD-encrypted but no KMS KeyRing is configured".into(),
            )
        })?;
        let mut plain = kr.decrypt(SECONDARY_HNSW_AAD, &raw)?;
        let res = HnswIndex::from_bytes(&plain);
        crate::crypto::aead::zeroize_bytes(&mut plain);
        res
    } else if active_kr.is_some() {
        Err(DbError::Corruption(
            "plaintext or tampered indexes/vectors.thnsw rejected while KMS KeyRing is configured"
                .into(),
        ))
    } else {
        HnswIndex::from_bytes(&raw)
    }
}

/// Extract an already-set (non-empty, non-null) tenant scope column value from `span` for write-scope validation.
fn extract_span_write_scope_value(sp: &Span, raw_col: &str, col_low: &str) -> Option<String> {
    let non_empty = |s: &str| {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    match col_low {
        "user_id" => non_empty(&sp.user_id),
        "conversation_id" => non_empty(&sp.conversation_id),
        "session_id" => non_empty(&sp.session_id),
        "generation_id" => non_empty(&sp.generation_id),
        "name" => non_empty(&sp.name),
        "model" => non_empty(&sp.model),
        "provider" => non_empty(&sp.provider),
        "agent_name" => non_empty(&sp.agent_name),
        "tool_name" => non_empty(&sp.tool_name),
        "experiment_id" => non_empty(&sp.experiment_id),
        "trace_id" => {
            if sp.trace_id.is_zero() {
                None
            } else {
                Some(sp.trace_id.to_hex())
            }
        }
        _ => {
            // Check exact key, lowercased key, AND case-insensitive match to defeat casing spoof bypasses!
            let val_opt = sp
                .attributes
                .get(raw_col)
                .or_else(|| sp.attributes.get(col_low))
                .or_else(|| {
                    sp.attributes
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(col_low))
                        .map(|(_, v)| v)
                });
            match val_opt {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => non_empty(s),
                Some(other) => Some(other.to_canonical_string()),
            }
        }
    }
}

/// Auto-stamp an omitted/empty tenant scope column on `span` with `expected` (called only after Pass 1 verified no conflict!).
fn stamp_span_write_scope_value(
    sp: &mut Span,
    raw_col: &str,
    col_low: &str,
    expected: &str,
) -> Result<()> {
    match col_low {
        "user_id" => {
            if sp.user_id.is_empty() {
                sp.user_id = expected.to_string();
            }
        }
        "conversation_id" => {
            if sp.conversation_id.is_empty() {
                sp.conversation_id = expected.to_string();
            }
        }
        "session_id" => {
            if sp.session_id.is_empty() {
                sp.session_id = expected.to_string();
            }
        }
        "generation_id" => {
            if sp.generation_id.is_empty() {
                sp.generation_id = expected.to_string();
            }
        }
        "name" => {
            if sp.name.is_empty() {
                sp.name = expected.to_string();
            }
        }
        "model" => {
            if sp.model.is_empty() {
                sp.model = expected.to_string();
            }
        }
        "provider" => {
            if sp.provider.is_empty() {
                sp.provider = expected.to_string();
            }
        }
        "agent_name" => {
            if sp.agent_name.is_empty() {
                sp.agent_name = expected.to_string();
            }
        }
        "tool_name" => {
            if sp.tool_name.is_empty() {
                sp.tool_name = expected.to_string();
            }
        }
        "experiment_id" => {
            if sp.experiment_id.is_empty() {
                sp.experiment_id = expected.to_string();
            }
        }
        "trace_id" => {
            if sp.trace_id.is_zero() {
                let (tid, raw_tid) = TraceId::parse_lossless(expected);
                if tid.is_zero() {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant span write rejected: invalid trace_id policy '{expected}'"
                    )));
                }
                sp.trace_id = tid;
                if let Some(raw) = raw_tid {
                    sp.set_raw_ids(None, Some(&raw), None);
                }
            }
        }
        _ => {
            if extract_span_write_scope_value(sp, raw_col, col_low).is_none() {
                sp.attributes
                    .insert(raw_col.to_string(), JsonValue::String(expected.to_string()));
            }
        }
    }
    Ok(())
}

/// Extract ClickHouse ReplacingMergeTree / PeerDB LWW version (`_version` or `_peerdb_version`).
#[inline]
pub(crate) fn span_lww_version(sp: &Span) -> u64 {
    let parse_u64 = |v: &JsonValue| -> Option<u64> {
        match v {
            JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
            JsonValue::Float(f) if f.is_finite() && *f >= 0.0 => Some(*f as u64),
            JsonValue::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    };
    sp.attributes
        .get("_version")
        .and_then(parse_u64)
        .or_else(|| sp.attributes.get("_peerdb_version").and_then(parse_u64))
        .unwrap_or(0)
}

/// Return `true` when a span carries a truthy ClickHouse / PeerDB delete flag
/// (`is_deleted` or `_peerdb_is_deleted`).
#[inline]
pub(crate) fn span_is_deleted(sp: &Span) -> bool {
    let val = sp
        .attributes
        .get("is_deleted")
        .filter(|v| !matches!(v, JsonValue::Null))
        .or_else(|| {
            sp.attributes
                .get("_peerdb_is_deleted")
                .filter(|v| !matches!(v, JsonValue::Null))
        });
    match val {
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::Int(i)) => *i != 0,
        Some(JsonValue::Float(f)) => f.is_finite() && *f != 0.0,
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            t.eq_ignore_ascii_case("true") || t == "1" || t.eq_ignore_ascii_case("yes")
        }
        _ => false,
    }
}

/// Parse an embedded JSON metadata object from `EvalScore::rationale` (either a pure JSON object
/// `{...}` or a trailing `\n__meta__:{...}` suffix), if present.
fn parse_score_rationale_meta(rationale: &str) -> Option<JsonValue> {
    let trimmed = rationale.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.starts_with('{') && trimmed.ends_with('}') {
        trimmed
    } else if let Some((_, tail)) = trimmed.rsplit_once("\n__meta__:") {
        let t = tail.trim();
        if t.starts_with('{') && t.ends_with('}') {
            t
        } else {
            return None;
        }
    } else {
        return None;
    };
    match crate::codec::json::parse(candidate) {
        Ok(v @ JsonValue::Object(_)) => Some(v),
        _ => None,
    }
}

/// Return `true` when an `EvalScore` carries a truthy `is_deleted` / `_peerdb_is_deleted` marker
/// in embedded JSON metadata (e.g. from `extract_futureagi_score_metadata`).
pub fn eval_score_is_deleted(score: &EvalScore) -> bool {
    parse_score_rationale_meta(&score.rationale)
        .as_ref()
        .is_some_and(crate::model::eval::is_deleted_score_json)
}

#[inline]
fn is_direct_score_column(col_low: &str) -> bool {
    matches!(
        col_low,
        "experiment_id"
            | "dataset_item_id"
            | "name"
            | "score_name"
            | "evaluator_version"
            | "annotator"
            | "source"
            | "score_id"
            | "value_cat"
            | "label"
            | "rationale"
            | "comment"
            | "trace_id"
            | "span_id"
    )
}

fn extract_score_write_scope_value(sc: &EvalScore, col_low: &str) -> Option<String> {
    let non_empty = |s: &str| {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    match col_low {
        "experiment_id" => non_empty(&sc.experiment_id),
        "dataset_item_id" => non_empty(&sc.dataset_item_id),
        "name" | "score_name" => non_empty(&sc.name),
        "evaluator_version" | "annotator" => non_empty(&sc.evaluator_version),
        "source" => non_empty(sc.source.as_str()),
        "score_id" => non_empty(&sc.score_id),
        "value_cat" | "label" => sc.value_cat.as_deref().and_then(non_empty),
        "rationale" | "comment" => non_empty(&sc.rationale),
        "trace_id" => {
            if sc.trace_id.is_zero() {
                None
            } else {
                Some(sc.trace_id.to_hex())
            }
        }
        "span_id" => sc
            .span_id
            .filter(|s| !s.is_zero())
            .map(|s| s.to_hex()),
        _ => None,
    }
}

fn stamp_score_write_scope_value(
    sc: &mut EvalScore,
    col_low: &str,
    expected: &str,
) -> Result<()> {
    match col_low {
        "experiment_id" => {
            if sc.experiment_id.is_empty() {
                sc.experiment_id = expected.to_string();
            }
        }
        "dataset_item_id" => {
            if sc.dataset_item_id.is_empty() {
                sc.dataset_item_id = expected.to_string();
            }
        }
        "name" | "score_name" => {
            if sc.name.is_empty() {
                sc.name = expected.to_string();
            }
        }
        "evaluator_version" | "annotator" => {
            if sc.evaluator_version.is_empty() {
                sc.evaluator_version = expected.to_string();
            }
        }
        "score_id" => {
            if sc.score_id.is_empty() {
                sc.score_id = expected.to_string();
            }
        }
        "value_cat" | "label" => {
            if sc.value_cat.as_deref().is_none_or(str::is_empty) {
                sc.value_cat = Some(expected.to_string());
            }
        }
        "rationale" | "comment" => {
            if sc.rationale.is_empty() {
                sc.rationale = expected.to_string();
            }
        }
        "trace_id" => {
            if sc.trace_id.is_zero() {
                let (tid, raw_tid) = TraceId::parse_lossless(expected);
                if tid.is_zero() {
                    return Err(DbError::PermissionDenied(format!(
                        "cross-tenant score write rejected: invalid trace_id policy '{expected}'"
                    )));
                }
                sc.trace_id = tid;
                if let Some(raw) = raw_tid {
                    sc.set_raw_ids(Some(&raw), None);
                }
            }
        }
        "span_id" if sc.span_id.as_ref().is_none_or(SpanId::is_zero) => {
            let (sid, raw_sid) = SpanId::parse_lossless(expected);
            if sid.is_zero() {
                return Err(DbError::PermissionDenied(format!(
                    "cross-tenant score write rejected: invalid span_id policy '{expected}'"
                )));
            }
            sc.span_id = Some(sid);
            if let Some(raw) = raw_sid {
                sc.set_raw_ids(None, Some(&raw));
            }
        }
        _ => {}
    }
    Ok(())
}

fn json_obj_lookup_scope_value(
    obj: &std::collections::BTreeMap<String, JsonValue>,
    raw_col: &str,
    col_low: &str,
) -> Option<String> {
    let aliases: &[&str] = match col_low {
        "project_id" => &["project_id", "tracer_project_id"],
        "org_id" => &["org_id", "organization_id"],
        "session_id" => &["session_id", "trace_session_id"],
        "experiment_id" => &["experiment_id", "dataset_run_id"],
        "dataset_item_id" => &["dataset_item_id", "dataset_row_id"],
        "evaluator_version" | "annotator" => &["evaluator_version", "annotator_id", "annotator"],
        _ => &[],
    };
    let val_opt = obj
        .get(raw_col)
        .or_else(|| obj.get(col_low))
        .or_else(|| aliases.iter().find_map(|a| obj.get(*a)))
        .or_else(|| {
            obj.iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case(col_low)
                        || aliases.iter().any(|a| k.eq_ignore_ascii_case(a))
                })
                .map(|(_, v)| v)
        });
    match val_opt {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Some(other) => Some(other.to_canonical_string()),
    }
}

fn extract_score_rationale_meta_value(
    rationale: &str,
    raw_col: &str,
    col_low: &str,
) -> Option<String> {
    let val = parse_score_rationale_meta(rationale)?;
    let obj = val.as_object()?;
    json_obj_lookup_scope_value(obj, raw_col, col_low)
}

fn extract_json_score_scope_value(
    row: &JsonValue,
    raw_col: &str,
    col_low: &str,
) -> Option<String> {
    let obj = row.as_object()?;
    if let Some(v) = json_obj_lookup_scope_value(obj, raw_col, col_low) {
        return Some(v);
    }
    for nested_key in ["metadata", "attributes"] {
        if let Some(nested) = obj.get(nested_key).and_then(|v| v.as_object())
            && let Some(v) = json_obj_lookup_scope_value(nested, raw_col, col_low)
        {
            return Some(v);
        }
    }
    None
}

fn encode_gdpr_wal_payload(ver: u64, target: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 8 + target.len());
    out.extend_from_slice(b"V2\0");
    out.extend_from_slice(&ver.to_le_bytes());
    out.extend_from_slice(target.as_bytes());
    out
}

fn decode_gdpr_wal_payload(payload: &[u8]) -> Option<(u64, &str)> {
    if payload.len() >= 11 && &payload[0..3] == b"V2\0" {
        let ver = u64::from_le_bytes(payload[3..11].try_into().ok()?);
        let target = std::str::from_utf8(&payload[11..]).ok()?;
        Some((ver, target))
    } else {
        let target = std::str::from_utf8(payload).ok()?;
        Some((now_unix_nanos(), target))
    }
}

pub(crate) fn load_effective_table_in(
    db: &DbInner,
    session_id: &str,
    key: &str,
) -> Result<Option<UserTable>> {
    if let Some(tx) = db.active_txs.get(session_id)
        && let Some(staged) = tx.staged_tables.get(key) {
            return Ok(staged.clone());
        }
    db.eval_lsm.get_user_table(key)
}

fn save_effective_table_in(
    db: &mut DbInner,
    session_id: &str,
    key: String,
    tbl: UserTable,
) -> Result<()> {
    if let Some(tx) = db.active_txs.get_mut(session_id) {
        tx.staged_tables.insert(key, Some(tbl));
    } else {
        db.wal.append(WalRecordType::UserTablePut, &tbl.encode_bin())?;
        db.eval_lsm.put_user_table(&tbl)?;
    }
    Ok(())
}

fn rebuild_secondary_indexes_inner(db: &mut DbInner) -> Result<()> {
    let dim = db.config.vector_dim;
    let auto_sketch = db.config.auto_sketch_embeddings;
    let mut new_ft = FullTextIndex::new();
    let mut new_vec = HnswIndex::new(dim, DistanceMetric::Cosine);
    new_vec.set_compression_profile(db.config.compression_profile);

    for sp in db.span_memtable.snapshot_all_rev() {
        if new_ft.doc_count() >= MAX_INMEM_FULLTEXT_DOCS
            && new_vec.len() >= MAX_AUTO_SKETCH_HNSW_NODES
        {
            break;
        }
        index_span_into_secondary(&sp, &db.merkle, &mut new_ft, &mut new_vec, auto_sketch);
    }
    for seg in db.columnar.segments.iter().rev() {
        if seg.is_cold_remote() {
            continue;
        }
        if new_ft.doc_count() >= MAX_INMEM_FULLTEXT_DOCS
            && new_vec.len() >= MAX_AUTO_SKETCH_HNSW_NODES
        {
            break;
        }
        for sp in seg.read_all_spans()? {
            if new_ft.doc_count() >= MAX_INMEM_FULLTEXT_DOCS
                && new_vec.len() >= MAX_AUTO_SKETCH_HNSW_NODES
                && sp.embedding.is_none()
            {
                continue;
            }
            index_span_into_secondary(&sp, &db.merkle, &mut new_ft, &mut new_vec, auto_sketch);
        }
    }
    for asset in db.eval_lsm.all_media_assets()? {
        let txt = asset.searchable_text();
        if !txt.trim().is_empty() {
            let sid = asset.span_id.unwrap_or_else(SpanId::new_random);
            let mut jpaths = Vec::new();
            for (k, v) in asset.attributes.iter().take(32) {
                v.flatten_paths(k, &mut jpaths);
            }
            new_ft.append_to_document(asset.trace_id, sid, &[txt.as_str()], &jpaths);
            if auto_sketch {
                let emb = embed_text_sketch(&txt, dim);
                new_vec.insert(asset.trace_id, sid, &emb);
            }
        }
    }
    for act in db.eval_lsm.all_computer_actions()? {
        let txt = act.searchable_text();
        if !txt.trim().is_empty() {
            let sid = act.span_id.unwrap_or_else(SpanId::new_random);
            let mut jpaths = Vec::new();
            for (k, v) in act.attributes.iter().take(32) {
                v.flatten_paths(k, &mut jpaths);
            }
            new_ft.append_to_document(act.trace_id, sid, &[txt.as_str()], &jpaths);
            if auto_sketch {
                let emb = embed_text_sketch(&txt, dim);
                new_vec.insert(act.trace_id, sid, &emb);
            }
        }
    }
    for vt in db.eval_lsm.all_voice_turns()? {
        let txt = vt.searchable_text();
        let sid = vt.span_id.unwrap_or_else(SpanId::new_random);
        if !txt.trim().is_empty() {
            let mut jpaths = Vec::new();
            for (k, v) in vt.attributes.iter().take(32) {
                v.flatten_paths(k, &mut jpaths);
            }
            new_ft.append_to_document(vt.trace_id, sid, &[txt.as_str()], &jpaths);
        }
        if let Some(ref emb) = vt.embedding {
            if emb.len() == dim {
                new_vec.insert(vt.trace_id, sid, emb);
            }
        } else if auto_sketch && !txt.trim().is_empty() {
            let emb = embed_text_sketch(&txt, dim);
            new_vec.insert(vt.trace_id, sid, &emb);
        }
    }
    if let Ok(mut idx) = db.indexes.write() {
        db.indexer.fulltext_full.store(
            new_ft.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
            Ordering::Relaxed,
        );
        db.indexer.vector_full.store(
            new_vec.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
            Ordering::Relaxed,
        );
        idx.fulltext = new_ft;
        idx.vector = new_vec;
        idx.dirty = true;
    }
    Ok(())
}

pub(crate) fn restore_stateless_inline_payloads(sp: &mut Span) {
    if sp.output_text.is_empty()
        && let Some(s) = sp.attributes.get("output_text").and_then(|v| v.as_str())
    {
        sp.output_text = s.to_string();
    }
    if sp.tool_args.is_empty()
        && let Some(s) = sp.attributes.get("tool_args").and_then(|v| v.as_str())
    {
        sp.tool_args = s.to_string();
    }
    if sp.tool_result.is_empty()
        && let Some(s) = sp.attributes.get("tool_result").and_then(|v| v.as_str())
    {
        sp.tool_result = s.to_string();
    }
}

fn collect_stateless_bundle_files(
    root: &Path,
    rel_prefix: &str,
    out: &mut BTreeMap<String, JsonValue>,
) {
    let dir = root.join(rel_prefix);
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.starts_with('.') || fname.ends_with(".tmp") || fname.ends_with(".lock") {
            continue;
        }
        let key = format!("{rel_prefix}/{fname}");
        if path.is_dir() {
            collect_stateless_bundle_files(root, &key, out);
        } else if path.is_file()
            && let Ok(bytes) = fs::read(&path)
        {
            out.insert(
                key,
                JsonValue::String(crate::codec::base64::base64_encode(&bytes)),
            );
        }
    }
}

fn persist_stateless_catalog_bundle(
    s3_eng: &StatelessS3ServerEngine,
    storage_root: &Path,
) -> Result<()> {
    let mut files = BTreeMap::new();
    let mv_cat = storage_root.join("mv_catalog.json");
    if mv_cat.is_file()
        && let Ok(bytes) = fs::read(&mv_cat)
    {
        files.insert(
            "mv_catalog.json".into(),
            JsonValue::String(crate::codec::base64::base64_encode(&bytes)),
        );
    }
    let ext_file = storage_root.join(BUILTIN_SCHEMA_EXTENSIONS_FILE);
    if ext_file.is_file()
        && let Ok(bytes) = fs::read(&ext_file)
    {
        files.insert(
            BUILTIN_SCHEMA_EXTENSIONS_FILE.into(),
            JsonValue::String(crate::codec::base64::base64_encode(&bytes)),
        );
    }
    let db_file = storage_root.join(DATABASES_FILE);
    if db_file.is_file()
        && let Ok(bytes) = fs::read(&db_file)
    {
        files.insert(
            DATABASES_FILE.into(),
            JsonValue::String(crate::codec::base64::base64_encode(&bytes)),
        );
    }
    let mig_file = storage_root.join("schema_migrations.json");
    if mig_file.is_file()
        && let Ok(bytes) = fs::read(&mig_file)
    {
        files.insert(
            "schema_migrations.json".into(),
            JsonValue::String(crate::codec::base64::base64_encode(&bytes)),
        );
    }
    collect_stateless_bundle_files(storage_root, "mv_states", &mut files);
    collect_stateless_bundle_files(storage_root, "dictionaries", &mut files);
    collect_stateless_bundle_files(storage_root, "custom_tables", &mut files);
    let mut root_obj = BTreeMap::new();
    root_obj.insert("files".into(), JsonValue::Object(files));
    let bytes = JsonValue::Object(root_obj).to_canonical_string().into_bytes();
    s3_eng.put_state_object("catalog_bundle.json", &bytes)
}

fn restore_stateless_catalog_bundle(
    s3_eng: &StatelessS3ServerEngine,
    storage_root: &Path,
) -> Result<()> {
    let Some(bytes) = s3_eng.get_state_object("catalog_bundle.json")? else {
        return Ok(());
    };
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| DbError::Corruption("non-utf8 stateless catalog_bundle.json".into()))?;
    let parsed = crate::codec::json::parse(s)?;
    let Some(files) = parsed.get("files").and_then(|v| v.as_object()) else {
        return Ok(());
    };
    for (rel, b64_val) in files {
        if rel.is_empty() || rel.contains("..") || rel.starts_with('/') {
            continue;
        }
        let Some(b64) = b64_val.as_str() else {
            continue;
        };
        let raw = crate::codec::base64::base64_decode(b64)?;
        let dest = storage_root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dest, raw)?;
    }
    Ok(())
}

fn restore_stateless_rbac_and_scores(
    s3_eng: &StatelessS3ServerEngine,
    eval_lsm: &mut EvalLsmStore,
) -> Result<()> {
    if let Some(bytes) = s3_eng.get_state_object("rbac_state.json")?
        && let Ok(s) = std::str::from_utf8(&bytes)
        && let Ok(parsed) = crate::codec::json::parse(s)
    {
        if let Some(arr) = parsed.get("roles").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(b64) = item.as_str()
                    && let Ok(raw) = crate::codec::base64::base64_decode(b64)
                    && let Ok(role) = RoleDef::decode_bin(&raw)
                {
                    let _ = eval_lsm.put_role(&role);
                }
            }
        }
        if let Some(arr) = parsed.get("policies").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(b64) = item.as_str()
                    && let Ok(raw) = crate::codec::base64::base64_decode(b64)
                    && let Ok(pol) = RlsPolicy::decode_bin(&raw)
                {
                    let _ = eval_lsm.put_policy(&pol);
                }
            }
        }
    }
    if let Some(bytes) = s3_eng.get_state_object("scores_state.json")?
        && let Ok(s) = std::str::from_utf8(&bytes)
        && let Ok(parsed) = crate::codec::json::parse(s)
        && let Some(arr) = parsed.get("scores").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(b64) = item.as_str()
                && let Ok(raw) = crate::codec::base64::base64_decode(b64)
                && let Ok(sc) = EvalScore::decode_bin(&raw)
            {
                let _ = eval_lsm.put_score(&sc);
            }
        }
    }
    if let Some(bytes) = s3_eng.get_state_object("legacy_mvs_state.json")?
        && let Ok(s) = std::str::from_utf8(&bytes)
        && let Ok(parsed) = crate::codec::json::parse(s)
        && let Some(arr) = parsed.get("views").and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(b64) = item.as_str()
                && let Ok(raw) = crate::codec::base64::base64_decode(b64)
                && let Ok(mv) = MaterializedView::decode_bin(&raw)
            {
                let _ = eval_lsm.put_materialized_view(&mv);
            }
        }
    }
    Ok(())
}

pub(crate) fn load_trace_spans_inner(db: &DbInner, trace_id: &TraceId) -> Result<Vec<Span>> {
    let mut map: HashMap<SpanLwwKey, (u64, bool, usize, Span)> = HashMap::new();
    let mut rank = 0usize;
    let mut consider = |sp: Span| {
        rank += 1;
        let key = sp.lww_key();
        let in_ver = span_lww_version(&sp);
        let in_del = span_is_deleted(&sp);
        match map.get(&key) {
            Some(&(ex_ver, ex_del, ex_rank, _)) => {
                if crate::model::span::lww_winner_replaces(
                    ex_ver, ex_del, ex_rank, in_ver, in_del, rank,
                ) {
                    map.insert(key, (in_ver, in_del, rank, sp));
                }
            }
            None => {
                map.insert(key, (in_ver, in_del, rank, sp));
            }
        }
    };
    for seg in &db.columnar.segments {
        for sp in seg.read_trace_spans(trace_id)? {
            consider(sp);
        }
    }
    for sp in db.span_memtable.spans_for_trace(trace_id) {
        consider((*sp).clone());
    }
    let mut out: Vec<Span> = map
        .into_iter()
        .filter(|(k, (ver, del, _, _))| {
            !*del && db.lww_tombstones.get(k).is_none_or(|&tv| *ver > tv)
        })
        .map(|(_, (_, _, _, sp))| sp)
        .collect();
    out.sort_by_key(|a| (a.start_ns, a.step_index));
    Ok(out)
}

pub(crate) fn check_contamination_on_views_inner(
    db: &DbInner,
    views: &[TraceRlView],
    benchmark_dataset_name: &str,
    threshold: f64,
    canaries: &[String],
) -> Result<Vec<ContaminationMatch>> {
    let ds = db
        .eval_lsm
        .get_dataset(benchmark_dataset_name, None)?
        .ok_or_else(|| {
            DbError::NotFound(format!("benchmark dataset '{benchmark_dataset_name}'"))
        })?;

    let mut idx = ContaminationIndex::new(5);
    for c in canaries {
        idx.add_canary(c.clone());
    }
    let mut benchmark_traces: HashMap<TraceId, String> = HashMap::new();
    for item in &ds.items {
        if let Some(tid) = item.source_trace_id {
            benchmark_traces.insert(tid, item.item_id.clone());
        }
        let mut text = item
            .input
            .as_ref()
            .map(|j| j.to_canonical_string())
            .unwrap_or_default();
        if let Some(ref exp) = item.expected {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&exp.to_canonical_string());
        }
        idx.add_benchmark_item(&item.item_id, &text);
    }

    let mut hits = Vec::new();
    for v in views {
        // Source traces promoted into a held-out benchmark ARE maximally contaminated — ALWAYS flag them!
        if let Some(item_id) = benchmark_traces.get(&v.trace_id) {
            hits.push(ContaminationMatch {
                candidate_id: v.trace_id.to_hex(),
                matched_benchmark_item: item_id.clone(),
                ngram_overlap: 1.0,
                minhash_jaccard: 1.0,
                canary_hit: Some("BENCHMARK_SOURCE_TRACE".into()),
            });
            continue;
        }
        if let Some(m) = idx.check_candidate(
            &v.trace_id.to_hex(),
            &v.full_trajectory_text,
            threshold,
        ) {
            hits.push(m);
        }
    }
    Ok(hits)
}

/// Pruned, streaming row-group span scan filter (replaces the old unbounded full-DB loader!).
fn span_matches_rls_policies(sp: &Span, policies: &[RlsPolicy]) -> bool {
    policies.iter().all(|pol| {
        let col = pol.filter_column.to_ascii_lowercase();
        let actual: Option<String> = match col.as_str() {
            "trace_id" => Some(sp.trace_id.to_hex()),
            "span_id" => Some(sp.span_id.to_hex()),
            "user_id" => Some(sp.user_id.clone()),
            "conversation_id" => Some(sp.conversation_id.clone()),
            "session_id" => Some(sp.session_id.clone()),
            "generation_id" => Some(sp.generation_id.clone()),
            "name" => Some(sp.name.clone()),
            "kind" => Some(sp.kind.as_str().to_string()),
            "status" => Some(sp.status.as_str().to_string()),
            "model" => Some(sp.model.clone()),
            "provider" => Some(sp.provider.clone()),
            "agent_name" => Some(sp.agent_name.clone()),
            "tool_name" => Some(sp.tool_name.clone()),
            "experiment_id" => Some(sp.experiment_id.clone()),
            _ => sp
                .attributes
                .get(&pol.filter_column)
                .or_else(|| sp.attributes.get(&col))
                .cloned()
                .or_else(|| {
                    JsonValue::Object(sp.attributes.clone())
                        .json_path(&pol.filter_column)
                        .cloned()
                })
                .filter(|v| !matches!(v, JsonValue::Null))
                .map(|v| match v {
                    JsonValue::String(s) => s,
                    other => other.to_canonical_string(),
                }),
        };
        actual.as_deref() == Some(pol.filter_value.as_str())
    })
}

fn entity_matches_rls_policies(
    entity_fields: &[(&str, &str)],
    sps: &[Span],
    policies: &[RlsPolicy],
) -> bool {
    policies.iter().all(|pol| {
        let col = pol.filter_column.to_ascii_lowercase();
        if let Some((_, val)) = entity_fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&col))
        {
            return *val == pol.filter_value;
        }
        // Latest non-null attribute value across entity spans (matching `try_vectorized_entity_rollup`).
        let mut latest: Option<(u64, String)> = None;
        for sp in sps {
            let v_opt = sp
                .attributes
                .get(&pol.filter_column)
                .or_else(|| sp.attributes.get(&col))
                .cloned()
                .or_else(|| {
                    JsonValue::Object(sp.attributes.clone())
                        .json_path(&pol.filter_column)
                        .cloned()
                })
                .filter(|v| !matches!(v, JsonValue::Null));
            if let Some(v) = v_opt {
                let s = match v {
                    JsonValue::String(st) => st,
                    other => other.to_canonical_string(),
                };
                match &latest {
                    Some((ts, _)) if *ts > sp.start_ns => {}
                    _ => latest = Some((sp.start_ns, s)),
                }
            }
        }
        latest.as_ref().is_some_and(|(_, s)| s == &pol.filter_value)
    })
}

#[derive(Default)]
pub(crate) struct SpanScanFilter<'a> {
    pub experiment_ids: Option<&'a HashSet<String>>,
    pub status: Option<SpanStatus>,
    pub min_start_ns: Option<u64>,
    pub max_start_ns: Option<u64>,
    pub rls_policies: Option<&'a [RlsPolicy]>,
    pub limit: Option<usize>,
}

impl TrajectDb {
    /// Lock-free, zonemap/row-group pruned, memory- & deadline-bounded streaming span scan:
    /// snapshots `Arc<ColumnarSegment>` handles + memtable, releases the global `DbInner` read lock
    /// BEFORE disk/S3 I/O, streams independent row groups one at a time, and enforces `QueryExecutionContext`!
    pub(crate) fn scan_spans_bounded(&self, filter: &SpanScanFilter<'_>) -> Result<Vec<Span>> {
        let (segments, memtable, qctx) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let segs: Vec<Arc<crate::storage::columnar_seg::ColumnarSegment>> = db
                .columnar
                .segments
                .iter()
                .filter(|seg| {
                    if let Some(st) = filter.status
                        && !seg.zonemap.statuses.contains(&(st as u8))
                    {
                        return false;
                    }
                    if let Some(eids) = filter.experiment_ids
                        && !eids.iter().any(|e| seg.zonemap.may_match_experiment(e))
                    {
                        return false;
                    }
                    if let Some(pols) = filter.rls_policies {
                        for pol in pols {
                            let c = pol.filter_column.to_ascii_lowercase();
                            let ok = match c.as_str() {
                                "project_id" | "org_id" | "workspace_id" => {
                                    seg.zonemap.may_match_project(&pol.filter_value)
                                }
                                "environment" => seg
                                    .zonemap
                                    .may_match_attr_value("environment", &pol.filter_value),
                                "user_id" => seg.zonemap.may_match_user(&pol.filter_value),
                                "conversation_id" | "session_id" => {
                                    seg.zonemap.may_match_conversation(&pol.filter_value)
                                }
                                "experiment_id" => {
                                    seg.zonemap.may_match_experiment(&pol.filter_value)
                                }
                                "tool_name" => seg.zonemap.may_match_tool(&pol.filter_value),
                                "model" => seg.zonemap.may_match_model(&pol.filter_value),
                                "trace_id" => TraceId::parse_flexible(&pol.filter_value)
                                    .is_ok_and(|tid| seg.zonemap.may_match_trace(&tid)),
                                "span_id" | "name" | "kind" | "status" | "provider"
                                | "agent_name" | "generation_id" => true,
                                _ => seg
                                    .zonemap
                                    .may_match_attr_value(&pol.filter_column, &pol.filter_value),
                            };
                            if !ok {
                                return false;
                            }
                        }
                    }
                    seg.zonemap
                        .may_match_time_range(filter.min_start_ns, filter.max_start_ns)
                })
                .cloned()
                .collect();
            let qctx = QueryExecutionContext::new(
                db.config.max_query_ms,
                db.config.max_query_memory_bytes,
                None,
            );
            (segs, db.snapshot_all_memtable(), qctx)
        };

        let mut map: HashMap<SpanLwwKey, Span> = HashMap::new();
        let row_matches = |sp: &Span| -> bool {
            if let Some(st) = filter.status
                && sp.status != st
            {
                return false;
            }
            if let Some(eids) = filter.experiment_ids
                && !eids.contains(&sp.experiment_id)
            {
                return false;
            }
            if let Some(lo) = filter.min_start_ns
                && sp.start_ns < lo
            {
                return false;
            }
            if let Some(hi) = filter.max_start_ns
                && sp.start_ns > hi
            {
                return false;
            }
            if let Some(pols) = filter.rls_policies
                && !span_matches_rls_policies(sp, pols)
            {
                return false;
            }
            true
        };

        if let Some(ref s3_eng) = self.stateless_s3 {
            let min_i64 = filter.min_start_ns.map(|v| v.min(i64::MAX as u64) as i64);
            let max_i64 = filter.max_start_ns.map(|v| v.min(i64::MAX as u64) as i64);
            let has_post_filters = filter.status.is_some()
                || filter.experiment_ids.is_some()
                || filter.rls_policies.is_some();
            let fetched = if let Some(lim) = filter.limit
                && !has_post_filters
            {
                s3_eng.read_spans_bounded(min_i64, max_i64, lim)?
            } else {
                s3_eng.read_all_spans(min_i64, max_i64)?
            };
            for mut sp in fetched {
                qctx.check()?;
                restore_stateless_inline_payloads(&mut sp);
                if !row_matches(&sp) {
                    continue;
                }
                qctx.reserve_memory(512 + sp.output_text.len())?;
                map.insert(sp.lww_key(), sp);
                if let Some(lim) = filter.limit
                    && map.len() >= lim
                {
                    break;
                }
            }
            let mut out: Vec<Span> = map.into_values().collect();
            out.sort_by_key(|a| a.start_ns);
            return Ok(out);
        }

        'segs: for seg in &segments {
            qctx.check()?;
            if seg.live_row_count() == 0 {
                continue;
            }
            let cont = seg.for_each_row_group(filter.min_start_ns, filter.max_start_ns, |batch| {
                qctx.check()?;
                for sp in batch {
                    if !row_matches(&sp) {
                        continue;
                    }
                    qctx.reserve_memory(512 + sp.output_text.len())?;
                    map.insert(sp.lww_key(), sp);
                    if let Some(lim) = filter.limit
                        && map.len() >= lim
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
            if !cont {
                break 'segs;
            }
        }
        if filter.limit.is_none_or(|lim| map.len() < lim) {
            for sp in memtable {
                qctx.check()?;
                if !row_matches(&sp) {
                    continue;
                }
                qctx.reserve_memory(512 + sp.output_text.len())?;
                map.insert(sp.lww_key(), (*sp).clone());
                if let Some(lim) = filter.limit
                    && map.len() >= lim
                {
                    break;
                }
            }
        }
        let mut out: Vec<Span> = map.into_values().collect();
        out.sort_by_key(|a| a.start_ns);
        Ok(out)
    }
}

// =================================================================================================
// TrajectDB v1.9.0 Unified High-Level Engine APIs
// (Compaction Rehydration & Forensics, Post-Quantum & Cryptographic Proofs, CoW Branching,
//  Streaming Continuous Alerts, Robotics MCAP/ASOF & Scenario Mining, Flight Policies, DLPack RLVR)
// =================================================================================================

const SHREDDED_KEYS_AAD: &[u8] = b"trajectdb:shredded_keys:v1";
const PROOF_ATTESTATION_KEY_AAD: &[u8] = b"trajectdb:proof_attestation_key:v1";

#[derive(Debug, Clone)]
struct ShreddedKeyRecord {
    key_name: String,
    key_version: u32,
    cipher_suite: String,
    destroyed_key_fingerprint_blake3: [u8; 32],
    shredded_at_ns: u64,
    affected_tables: Vec<String>,
    affected_shard_ids: Vec<u32>,
    memtables_zeroized: bool,
    query_cache_invalidated: bool,
    audit_chain_tip: [u8; 32],
}

impl ShreddedKeyRecord {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("key_name".into(), JsonValue::String(self.key_name.clone()));
        m.insert("key_version".into(), JsonValue::Int(self.key_version as i64));
        m.insert(
            "cipher_suite".into(),
            JsonValue::String(self.cipher_suite.clone()),
        );
        m.insert(
            "destroyed_key_fingerprint_blake3".into(),
            JsonValue::String(crate::codec::base64::hex_encode(
                &self.destroyed_key_fingerprint_blake3,
            )),
        );
        m.insert(
            "shredded_at_ns".into(),
            JsonValue::Int(self.shredded_at_ns.min(i64::MAX as u64) as i64),
        );
        m.insert(
            "affected_tables".into(),
            JsonValue::Array(
                self.affected_tables
                    .iter()
                    .map(|t| JsonValue::String(t.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "affected_shard_ids".into(),
            JsonValue::Array(
                self.affected_shard_ids
                    .iter()
                    .map(|&s| JsonValue::Int(s as i64))
                    .collect(),
            ),
        );
        m.insert(
            "memtables_zeroized".into(),
            JsonValue::Bool(self.memtables_zeroized),
        );
        m.insert(
            "query_cache_invalidated".into(),
            JsonValue::Bool(self.query_cache_invalidated),
        );
        m.insert(
            "audit_chain_tip".into(),
            JsonValue::String(crate::codec::base64::hex_encode(&self.audit_chain_tip)),
        );
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        let key_name = v
            .get("key_name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("shredded key record missing key_name".into()))?
            .to_string();
        let key_version = v
            .get("key_version")
            .and_then(|x| x.as_u64())
            .unwrap_or(1)
            .clamp(1, u32::MAX as u64) as u32;
        let cipher_suite = v
            .get("cipher_suite")
            .and_then(|x| x.as_str())
            .unwrap_or("AES256_GCM")
            .to_string();
        let fp_hex = v
            .get("destroyed_key_fingerprint_blake3")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::Corruption("shredded key record missing fingerprint".into()))?;
        let destroyed_key_fingerprint_blake3 = decode_hex_32(fp_hex).ok_or_else(|| {
            DbError::Corruption("shredded key record invalid fingerprint hex".into())
        })?;
        let shredded_at_ns = v
            .get("shredded_at_ns")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let affected_tables = v
            .get("affected_tables")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let affected_shard_ids = v
            .get("affected_shard_ids")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_u64().map(|u| u as u32))
                    .collect()
            })
            .unwrap_or_else(|| vec![0]);
        let memtables_zeroized = v
            .get("memtables_zeroized")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        let query_cache_invalidated = v
            .get("query_cache_invalidated")
            .and_then(|x| x.as_bool())
            .unwrap_or(true);
        let tip_hex = v
            .get("audit_chain_tip")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::Corruption("shredded key record missing audit_chain_tip".into())
            })?;
        let audit_chain_tip = decode_hex_32(tip_hex).ok_or_else(|| {
            DbError::Corruption("shredded key record invalid audit_chain_tip hex".into())
        })?;
        Ok(Self {
            key_name,
            key_version,
            cipher_suite,
            destroyed_key_fingerprint_blake3,
            shredded_at_ns,
            affected_tables,
            affected_shard_ids,
            memtables_zeroized,
            query_cache_invalidated,
            audit_chain_tip,
        })
    }
}

#[inline]
fn span_tenant_id(sp: &Span) -> &str {
    sp.attributes
        .get("tenant_id")
        .or_else(|| sp.attributes.get("project_id"))
        .or_else(|| sp.attributes.get("org_id"))
        .or_else(|| sp.attributes.get("workspace_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = crate::codec::base64::hex_decode(hex_str.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Stack-allocated 32-byte key wrapper that volatile-zeroizes its bytes on Drop (RT1-P1-2).
struct ZeroizingKey([u8; 32]);

impl ZeroizingKey {
    #[inline]
    fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    #[inline]
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        crate::crypto::aead::zeroize_bytes(&mut self.0);
    }
}

fn attr_contains_forged_cdc_prefix(v: &JsonValue) -> bool {
    match v {
        JsonValue::String(s) => {
            s.starts_with(ATTR_CDC_STR_PREFIX) || s.starts_with(ATTR_CDC_JSON_PREFIX)
        }
        _ => false,
    }
}

fn segment_may_contain_tenant(
    zm: &crate::storage::columnar_seg::SegmentZoneMap,
    tenant_id: &str,
) -> bool {
    if tenant_id.is_empty()
        || tenant_id == GLOBAL_TENANT_SCOPE
        || tenant_id == crate::storage::branching::DEFAULT_TENANT_ID
    {
        return true;
    }
    let project_match = if zm.exact_projects.is_some() || zm.project_bloom.is_some() {
        zm.may_match_project(tenant_id)
    } else {
        false
    };
    let attr_match = if zm.unique_attr_keys == 0 {
        false
    } else {
        zm.may_match_attr_value("tenant_id", tenant_id)
            || zm.may_match_attr_value("project_id", tenant_id)
            || zm.may_match_attr_value("org_id", tenant_id)
            || zm.may_match_attr_value("workspace_id", tenant_id)
            || zm.may_match_attr_value("customer_id", tenant_id)
    };
    project_match || attr_match || zm.may_match_user(tenant_id)
}

fn atomic_write_kms_file(dir: &Path, dst: &Path, data: &[u8]) -> Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".tmp.kms.{}.{seq}", std::process::id()));
    let write_res: Result<()> = (|| {
        {
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let f = fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o600)
                    .open(&tmp)?;
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
                f
            };
            #[cfg(not(unix))]
            let mut f = fs::File::create(&tmp)?;
            std::io::Write::write_all(&mut f, data)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, dst)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(df) = fs::File::open(dir) {
        let _ = df.sync_all();
    }
    Ok(())
}

fn load_shredded_keys_file(
    storage_root: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<BTreeMap<String, ShreddedKeyRecord>> {
    let kms_dir = storage_root.join("kms");
    let enc_path = kms_dir.join("shredded_keys.tae2");
    let plain_path = kms_dir.join("shredded_keys.json");
    let has_master = key_ring.is_some_and(KeyRing::has_master_key);

    let raw_bytes = if enc_path.exists() {
        let sealed = fs::read(&enc_path)?;
        let kr = key_ring
            .filter(|k| k.has_master_key())
            .ok_or_else(|| {
                DbError::PermissionDenied(
                    "encrypted kms/shredded_keys.tae2 present but KeyRing has no master key".into(),
                )
            })?;
        kr.decrypt(SHREDDED_KEYS_AAD, &sealed)?
    } else if plain_path.exists() {
        if has_master {
            return Err(DbError::Corruption(
                "plaintext downgrade rejected: unencrypted kms/shredded_keys.json under active KMS KeyRing"
                    .into(),
            ));
        }
        fs::read(&plain_path)?
    } else {
        return Ok(BTreeMap::new());
    };

    let mut buf = raw_bytes;
    let parsed = std::str::from_utf8(&buf)
        .map_err(|_| DbError::Corruption("shredded_keys file is not valid UTF-8".into()))
        .and_then(crate::codec::json::parse);
    if has_master {
        crate::crypto::aead::zeroize_bytes(&mut buf);
    }
    let val = parsed?;
    let mut map = BTreeMap::new();
    if let Some(arr) = val.get("records").and_then(|v| v.as_array()) {
        for item in arr {
            let rec = ShreddedKeyRecord::from_json(item)?;
            map.insert(rec.key_name.clone(), rec);
        }
    }
    Ok(map)
}

fn persist_shredded_keys_file(
    storage_root: &Path,
    key_ring: Option<&KeyRing>,
    records: &BTreeMap<String, ShreddedKeyRecord>,
) -> Result<()> {
    let kms_dir = storage_root.join("kms");
    let enc_path = kms_dir.join("shredded_keys.tae2");
    let plain_path = kms_dir.join("shredded_keys.json");

    let mut root = BTreeMap::new();
    root.insert("version".into(), JsonValue::Int(1));
    root.insert(
        "records".into(),
        JsonValue::Array(records.values().map(ShreddedKeyRecord::to_json).collect()),
    );
    let mut plaintext = JsonValue::Object(root).to_canonical_string().into_bytes();

    if let Some(kr) = key_ring.filter(|k| k.has_master_key()) {
        let sealed = kr.encrypt(SHREDDED_KEYS_AAD, &plaintext);
        crate::crypto::aead::zeroize_bytes(&mut plaintext);
        let sealed = sealed?;
        atomic_write_kms_file(&kms_dir, &enc_path, &sealed)?;
        if plain_path.exists() {
            let _ = fs::remove_file(&plain_path);
        }
    } else {
        atomic_write_kms_file(&kms_dir, &plain_path, &plaintext)?;
    }
    Ok(())
}

fn load_proof_attestation_key_file(
    storage_root: &Path,
    key_ring: Option<&KeyRing>,
) -> Result<Option<ZeroizingKey>> {
    let kms_dir = storage_root.join("kms");
    let enc_path = kms_dir.join("attestation.tae2");
    let plain_path = kms_dir.join("attestation.key");
    let has_master = key_ring.is_some_and(KeyRing::has_master_key);

    let mut raw = if enc_path.exists() {
        let sealed = fs::read(&enc_path)?;
        let kr = key_ring
            .filter(|k| k.has_master_key())
            .ok_or_else(|| {
                DbError::PermissionDenied(
                    "encrypted kms/attestation.tae2 present but KeyRing has no master key".into(),
                )
            })?;
        kr.decrypt(PROOF_ATTESTATION_KEY_AAD, &sealed)?
    } else if plain_path.exists() {
        if has_master {
            return Err(DbError::Corruption(
                "plaintext downgrade rejected: unencrypted kms/attestation.key under active KMS KeyRing"
                    .into(),
            ));
        }
        fs::read(&plain_path)?
    } else {
        return Ok(None);
    };

    if raw.len() != 32 {
        crate::crypto::aead::zeroize_bytes(&mut raw);
        return Err(DbError::Corruption(
            "invalid proof attestation key length (expected 32 bytes)".into(),
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    crate::crypto::aead::zeroize_bytes(&mut raw);
    let zk = ZeroizingKey::new(key);
    crate::crypto::aead::zeroize_bytes(&mut key);
    Ok(Some(zk))
}

fn persist_proof_attestation_key_file(
    storage_root: &Path,
    key_ring: Option<&KeyRing>,
    key: &[u8; 32],
) -> Result<()> {
    let kms_dir = storage_root.join("kms");
    let enc_path = kms_dir.join("attestation.tae2");
    let plain_path = kms_dir.join("attestation.key");

    if let Some(kr) = key_ring.filter(|k| k.has_master_key()) {
        let sealed = kr.encrypt(PROOF_ATTESTATION_KEY_AAD, key)?;
        atomic_write_kms_file(&kms_dir, &enc_path, &sealed)?;
        if plain_path.exists() {
            let _ = fs::remove_file(&plain_path);
        }
    } else {
        atomic_write_kms_file(&kms_dir, &plain_path, key)?;
    }
    Ok(())
}

fn is_reserved_mcap_attr_key(k: &str) -> bool {
    let low = k.trim().to_ascii_lowercase();
    low.is_empty()
        || low.starts_with("__tdb_")
        || low.starts_with("_lww_")
        || low.starts_with("_peerdb_")
        || matches!(
            low.as_str(),
            "tenant_id"
                | "project_id"
                | "org_id"
                | "workspace_id"
                | "episode_id"
                | "_version"
                | "is_deleted"
        )
        || crate::model::ids::is_internal_raw_id_attr(&low)
        || crate::model::ids::is_internal_raw_id_attr(k)
}

fn sanitize_mcap_json_value(v: JsonValue) -> Option<JsonValue> {
    const MAX_MCAP_JSON_STRING_BYTES: usize = 4_096;
    const MAX_MCAP_JSON_ARRAY_LEN: usize = 64;
    match v {
        JsonValue::Float(f) if f.is_finite() => Some(JsonValue::Float(f)),
        JsonValue::Int(i) => Some(JsonValue::Int(i)),
        JsonValue::Bool(b) => Some(JsonValue::Bool(b)),
        JsonValue::String(s) => {
            if s.len() > MAX_MCAP_JSON_STRING_BYTES
                || s.starts_with(ATTR_CDC_STR_PREFIX)
                || s.starts_with(ATTR_CDC_JSON_PREFIX)
            {
                None
            } else {
                Some(JsonValue::String(s))
            }
        }
        JsonValue::Array(arr) => {
            let mut clean = Vec::with_capacity(arr.len().min(MAX_MCAP_JSON_ARRAY_LEN));
            for item in arr.into_iter().take(MAX_MCAP_JSON_ARRAY_LEN) {
                match item {
                    JsonValue::Float(f) if f.is_finite() => clean.push(JsonValue::Float(f)),
                    JsonValue::Int(i) => clean.push(JsonValue::Int(i)),
                    JsonValue::Bool(b) => clean.push(JsonValue::Bool(b)),
                    JsonValue::String(s)
                        if s.len() <= MAX_MCAP_JSON_STRING_BYTES
                            && !s.starts_with(ATTR_CDC_STR_PREFIX)
                            && !s.starts_with(ATTR_CDC_JSON_PREFIX) =>
                    {
                        clean.push(JsonValue::String(s));
                    }
                    _ => {}
                }
            }
            Some(JsonValue::Array(clean))
        }
        _ => None,
    }
}

fn extract_mcap_json_metrics(payload: &[u8], attrs: &mut BTreeMap<String, JsonValue>) {
    const MAX_MCAP_JSON_KEYS: usize = 64;
    let Ok(s) = std::str::from_utf8(payload) else {
        return;
    };
    let trimmed = s.trim();
    if !trimmed.starts_with('{') {
        return;
    }
    if let Ok(JsonValue::Object(map)) = crate::codec::json::parse(trimmed) {
        let mut extracted = 0usize;
        for (k, v) in map {
            if extracted >= MAX_MCAP_JSON_KEYS || attrs.len() >= MAX_MCAP_JSON_KEYS {
                break;
            }
            if k.len() > 128 || is_reserved_mcap_attr_key(&k) {
                continue;
            }
            if let Some(clean_v) = sanitize_mcap_json_value(v) {
                attrs.insert(k, clean_v);
                extracted += 1;
            }
        }
    }
}

fn hash_str_u64(s: &str) -> u64 {
    let mut h = Blake3Hasher::new();
    h.update(b"tdb-rlvr-group-v1\0");
    h.update(s.as_bytes());
    let digest = h.finalize();
    u64::from_le_bytes(digest[0..8].try_into().unwrap())
}

impl TrajectDb {
    // ── Internal Helpers ────────────────────────────────────────────────────────────────────────

    fn ensure_proof_attestation_key(&self) -> Result<ZeroizingKey> {
        if let Ok(g) = self.proof_attestation_key.read()
            && let Some(ref k) = *g
        {
            return Ok(ZeroizingKey::new(*k.as_bytes()));
        }
        let mut g = self
            .proof_attestation_key
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if let Some(ref k) = *g {
            return Ok(ZeroizingKey::new(*k.as_bytes()));
        }
        let mut raw_key = crate::crypto::aead::generate_random_key()?;
        let kr = self
            .inner
            .read()
            .ok()
            .and_then(|db| db.config.resolved_key_ring());
        let persist_res =
            persist_proof_attestation_key_file(&self.storage_root, kr.as_ref(), &raw_key);
        let zk = ZeroizingKey::new(raw_key);
        let ret = ZeroizingKey::new(raw_key);
        crate::crypto::aead::zeroize_bytes(&mut raw_key);
        persist_res?;
        *g = Some(zk);
        Ok(ret)
    }

    fn named_key_vault_locked(&self) -> bool {
        if !self.storage_root.join("kms").join("named_keys.tae2").exists() {
            return false;
        }
        let kr_opt = self
            .inner
            .read()
            .ok()
            .and_then(|db| db.config.resolved_key_ring())
            .or_else(|| self.custom_tables.key_ring_clone());
        !kr_opt.is_some_and(|kr| kr.has_master_key())
    }

    fn is_named_key_active(&self, key_name: &str) -> bool {
        let Ok(clean) = crate::crypto::aead::validate_named_key_name(key_name) else {
            return false;
        };
        let kr_opt = self
            .inner
            .read()
            .ok()
            .and_then(|db| db.config.resolved_key_ring())
            .or_else(|| self.custom_tables.key_ring_clone());
        kr_opt
            .and_then(|kr| kr.has_named_key(&clean).ok())
            .unwrap_or(false)
    }

    fn collect_live_spans_for_tenant(&self, tenant_filter: Option<&str>) -> Result<Vec<Span>> {
        let mut map: HashMap<SpanLwwKey, (u64, bool, Span)> = HashMap::new();
        // Perform LWW merge across ALL spans FIRST before applying tenant_filter so tombstones
        // without tenant_id attributes still shadow superseded live spans (RT1-P1-5).
        let mut accept = |sp: Span| {
            let key = sp.lww_key();
            let ver = span_lww_version(&sp);
            let del = span_is_deleted(&sp);
            match map.get_mut(&key) {
                Some((ev, edel, esp)) => {
                    if ver > *ev || (ver == *ev && (del || !*edel)) {
                        *ev = ver;
                        *edel = del;
                        *esp = sp;
                    }
                }
                None => {
                    map.insert(key, (ver, del, sp));
                }
            }
        };

        let lww_tombstones: HashMap<SpanLwwKey, u64> = if let Some(ref s3_eng) = self.stateless_s3 {
            for mut sp in s3_eng.read_all_spans(None, None)? {
                restore_stateless_inline_payloads(&mut sp);
                accept(sp);
            }
            HashMap::new()
        } else {
            let (segments, memtable, tombstones) = {
                let db = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                (
                    db.columnar.snapshot_segments(),
                    db.snapshot_all_memtable(),
                    db.lww_tombstones.clone(),
                )
            };
            for seg in &segments {
                if seg.live_row_count() == 0 {
                    continue;
                }
                for sp in seg.read_all_spans()? {
                    accept(sp);
                }
            }
            for sp in memtable {
                accept((*sp).clone());
            }
            tombstones
        };

        let mut out: Vec<Span> = map
            .into_iter()
            .filter_map(|(k, (ver, del, sp))| {
                if del || !lww_tombstones.get(&k).is_none_or(|&tv| ver > tv) {
                    return None;
                }
                if let Some(target_t) = tenant_filter
                    && span_tenant_id(&sp) != target_t
                {
                    return None;
                }
                Some(sp)
            })
            .collect();
        out.sort_by_key(|s| (s.start_ns, s.step_index, s.span_id.0));
        Ok(out)
    }

    fn resolve_trace_spans_for_tenant(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<Vec<Span>> {
        let mut spans = self.get_trace_spans_by_str(trace_id)?;
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        for sp in &spans {
            let st = span_tenant_id(sp);
            if st != tenant_id {
                return Err(DbError::PermissionDenied(format!(
                    "cross-tenant access denied for trace '{trace_id}' (requested tenant '{tenant_id}')"
                )));
            }
        }
        spans.sort_by_key(|s| (s.step_index, s.start_ns, s.context_depth));
        Ok(spans)
    }

    fn record_dag_chain_owners(
        &self,
        merkle: &crate::storage::merkle_dag::MerkleReadHandle,
        pairs: &[(String, Hash256)],
    ) {
        if pairs.is_empty() {
            return;
        }
        let Ok(mut owners) = self.dag_node_owners.write() else {
            return;
        };
        const MAX_OWNER_WALK: usize = 65_536;
        for (tenant, head) in pairs {
            if tenant.is_empty() {
                continue;
            }
            let mut cur = Some(*head);
            let mut steps = 0usize;
            while let Some(h) = cur {
                if steps >= MAX_OWNER_WALK {
                    break;
                }
                steps += 1;
                let set = owners.entry(h.0).or_default();
                if !set.insert(tenant.clone()) {
                    // Already recorded for this tenant (and therefore all ancestors were recorded).
                    break;
                }
                cur = merkle
                    .get_dag_node(h)
                    .ok()
                    .flatten()
                    .and_then(|node| node.parent_hash);
            }
        }
    }

    fn hydrate_dag_node_owners_once(
        &self,
        merkle: &crate::storage::merkle_dag::MerkleReadHandle,
    ) -> Result<()> {
        if self.dag_node_owners_hydrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let spans = self.collect_live_spans_for_tenant(None)?;
        let mut pairs: Vec<(String, Hash256)> = Vec::new();
        for sp in &spans {
            if let Some(h) = sp.context_dag_head {
                pairs.push((span_tenant_id(sp).to_string(), h));
            }
        }
        if let Ok(edges) = merkle.all_compaction_edges(None) {
            for e in edges {
                pairs.push((e.tenant_id.clone(), Hash256(e.pre_compaction_head)));
                pairs.push((e.tenant_id.clone(), Hash256(e.summary_node_hash)));
                if let Some(p) = e.post_compaction_first_hash {
                    pairs.push((e.tenant_id.clone(), Hash256(p)));
                }
                for th in e.compacted_turn_hashes {
                    pairs.push((e.tenant_id.clone(), Hash256(th)));
                }
            }
        }
        self.record_dag_chain_owners(merkle, &pairs);
        self.dag_node_owners_hydrated.store(true, Ordering::Release);
        Ok(())
    }

    /// Enforce RT4-P0-1: reject uncompacted trace squatting AND verify that every referenced
    /// DAG node hash that exists in the global `MerkleDagStore` is authorized for `tenant_id`.
    fn authorize_compaction_hashes_for_tenant(
        &self,
        trace_id: &str,
        tenant_id: &str,
        hashes: &[[u8; 32]],
    ) -> Result<()> {
        let tenant = tenant_id.trim();
        if tenant.is_empty() {
            return Err(DbError::PermissionDenied(
                "tenant_id must not be empty for compaction write".into(),
            ));
        }
        if trace_id.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "trace_id must not be empty for compaction write".into(),
            ));
        }

        // 1. Reject squatting any existing uncompacted trace owned by another tenant!
        let owned_trace_spans = self.resolve_trace_spans_for_tenant(trace_id, tenant)?;
        let merkle_handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };
        if !owned_trace_spans.is_empty() {
            let pairs: Vec<(String, Hash256)> = owned_trace_spans
                .iter()
                .filter_map(|sp| sp.context_dag_head.map(|h| (tenant.to_string(), h)))
                .collect();
            self.record_dag_chain_owners(&merkle_handle, &pairs);
        }

        // 2. Verify every referenced node hash existing in global `MerkleDagStore` is owned by `tenant`.
        for &h in hashes {
            if h == [0u8; 32] {
                continue;
            }
            let already_owned = self
                .dag_node_owners
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .get(&h)
                .is_some_and(|set| set.contains(tenant));
            if already_owned {
                continue;
            }
            if merkle_handle.get_dag_node(Hash256(h))?.is_none() {
                // Hash does not exist in global MerkleDagStore; cannot exfiltrate another tenant's data.
                continue;
            }
            self.hydrate_dag_node_owners_once(&merkle_handle)?;
            let authorized = self
                .dag_node_owners
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                .get(&h)
                .is_some_and(|set| set.contains(tenant));
            if !authorized {
                return Err(DbError::PermissionDenied(format!(
                    "DAG node {} is not owned by tenant '{tenant}'; cross-tenant compaction reference denied",
                    crate::codec::base64::hex_encode(&h)
                )));
            }
        }
        Ok(())
    }

    // ── 1. Native AI Context Compaction Rehydration & Forensics ────────────────────────────────

    /// Durably record a first-class [`CompactionEdge`] in `MerkleDagStore` (`compaction_edges.log`),
    /// enforcing fail-closed tenant ownership, DAG-node authorization, acyclicity, and chain depth
    /// bounds, returning its canonical BLAKE3 `edge_id`.
    pub fn record_compaction_edge(&self, edge: CompactionEdge) -> Result<[u8; 32]> {
        let mut referenced_hashes: Vec<[u8; 32]> =
            Vec::with_capacity(edge.compacted_turn_hashes.len() + 3);
        referenced_hashes.push(edge.pre_compaction_head);
        referenced_hashes.extend_from_slice(&edge.compacted_turn_hashes);
        referenced_hashes.push(edge.summary_node_hash);
        if let Some(post) = edge.post_compaction_first_hash {
            referenced_hashes.push(post);
        }
        self.authorize_compaction_hashes_for_tenant(
            &edge.trace_id,
            &edge.tenant_id,
            &referenced_hashes,
        )?;

        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let recorded = db.merkle.record_compaction_edge(edge)?;
        db.merkle.sync()?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(recorded.edge_id)
    }

    /// Persist the latest Merkle-DAG head hash for `(trace_id, tenant_id)` in `compaction_edges.log`
    /// so post-compaction rehydration resolves deterministically across full restarts.
    pub fn record_compaction_trace_head(
        &self,
        trace_id: &str,
        tenant_id: &str,
        head: [u8; 32],
    ) -> Result<()> {
        self.authorize_compaction_hashes_for_tenant(trace_id, tenant_id, &[head])?;

        let mut db = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        db.merkle.record_trace_head(trace_id, tenant_id, head)?;
        db.merkle.sync()?;
        db.data_generation.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Iteratively (`O(|V|)`, zero recursion) rehydrate a compacted or uncompacted trajectory in
    /// `ExactLlmView`, `FullLossless`, or `AtTurn(N)` mode with fail-closed tenant verification.
    /// Clones a lock-free `MerkleReadHandle` and drops `self.inner.read()` BEFORE hydration so
    /// concurrent writers are NEVER starved (RT4-P0-4).
    pub fn rehydrate_trajectory(
        &self,
        trace_id: &str,
        tenant_id: &str,
        mode: RehydrateMode,
    ) -> Result<RehydratedTrajectory> {
        let handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };
        let _ = handle.compaction_edges_for_trace(trace_id, tenant_id)?;
        let recorded_head = handle.trace_head(trace_id, tenant_id)?;

        let head_override = if recorded_head.is_some() {
            None
        } else {
            let spans = self.resolve_trace_spans_for_tenant(trace_id, tenant_id)?;
            spans
                .iter()
                .rev()
                .find_map(|sp| sp.context_dag_head)
        };

        rehydrate_trajectory_with_handle(&handle, trace_id, tenant_id, head_override, mode)
    }

    /// Analyze context-compaction compression ratios, cumulative tokens saved, dropped-entity recall,
    /// and KV-cache cliff attribution for `trace_id` under strict fail-closed tenant isolation.
    /// Drops `self.inner.read()` BEFORE running forensics over a lock-free `MerkleReadHandle`.
    pub fn analyze_compaction(
        &self,
        trace_id: &str,
        tenant_id: &str,
    ) -> Result<CompactionAnalysis> {
        let handle = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.merkle.read_handle()
        };
        let _ = handle.compaction_edges_for_trace(trace_id, tenant_id)?;
        let spans = self.resolve_trace_spans_for_tenant(trace_id, tenant_id)?;
        let turn_heads: Vec<Hash256> = spans
            .iter()
            .filter_map(|sp| sp.context_dag_head)
            .collect();
        analyze_compaction_with_handle(&handle, trace_id, tenant_id, &turn_heads)
    }

    // ── 2. Post-Quantum & Verifiable Cryptographic Proofs ──────────────────────────────────────

    /// Build a signed binary BLAKE3 Merkle inclusion proof (`PROVE TRACE`) over `tenant_id`'s
    /// sealed traces using the server's persistent attestation key with strict tenant isolation.
    pub fn prove_trace(&self, trace_id: &str, tenant_id: &str) -> Result<TraceInclusionProof> {
        let trace_trimmed = trace_id.trim();
        let tenant_trimmed = tenant_id.trim();
        if trace_trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "trace_id must not be empty for PROVE TRACE".into(),
            ));
        }
        if tenant_trimmed.is_empty() {
            return Err(DbError::InvalidArgument(
                "tenant_id must not be empty for PROVE TRACE".into(),
            ));
        }

        let target_parsed = TraceId::parse_flexible(trace_trimmed).ok();
        let spans = self.collect_live_spans_for_tenant(Some(tenant_trimmed))?;
        if spans.is_empty() {
            return Err(DbError::NotFound(format!(
                "trace '{trace_trimmed}' not found for tenant '{tenant_trimmed}'"
            )));
        }

        let mut grouped: BTreeMap<String, Vec<Span>> = BTreeMap::new();
        let mut matched_key: Option<String> = None;
        for sp in spans {
            let disp = sp.display_trace_id().into_owned();
            let hex = sp.trace_id.to_hex();
            if disp == trace_trimmed
                || hex == trace_trimmed
                || target_parsed.is_some_and(|tid| sp.trace_id == tid)
            {
                matched_key = Some(disp.clone());
            }
            grouped.entry(disp).or_default().push(sp);
        }

        let Some(target_key) = matched_key else {
            return Err(DbError::NotFound(format!(
                "trace '{trace_trimmed}' not found for tenant '{tenant_trimmed}'"
            )));
        };

        let mut entries: Vec<TraceLeafEntry> = Vec::with_capacity(grouped.len());
        for (tid_str, mut t_spans) in grouped {
            t_spans.sort_by_key(|s| (s.start_ns, s.span_id.0));
            let mut hasher = Blake3Hasher::new();
            hasher.update(b"tdb-trace-content-v1\0");
            hasher.update(&(t_spans.len() as u64).to_le_bytes());
            let mut sealed_at_ns = 0u64;
            for sp in &t_spans {
                sealed_at_ns = sealed_at_ns.max(sp.end_ns.max(sp.start_ns));
                hasher.update(&sp.span_id.0);
                hasher.update(&sp.start_ns.to_le_bytes());
                hasher.update(&sp.end_ns.to_le_bytes());
                hasher.update(&(sp.name.len() as u64).to_le_bytes());
                hasher.update(sp.name.as_bytes());
                hasher.update(&[sp.status as u8]);
                hasher.update(&sp.input_tokens.to_le_bytes());
                hasher.update(&sp.output_tokens.to_le_bytes());
                if let Some(h) = sp.context_dag_head {
                    hasher.update(&h.0);
                }
            }
            entries.push(TraceLeafEntry {
                trace_id: tid_str,
                tenant_id: tenant_trimmed.to_string(),
                span_count: t_spans.len() as u64,
                content_hash: hasher.finalize(),
                sealed_at_ns,
            });
        }

        let tree = TraceMerkleTree::build(&entries)?;
        let att_key = self.ensure_proof_attestation_key()?;
        tree.prove_by_trace_id(&target_key, tenant_trimmed, att_key.as_bytes())
    }

    /// Generate a cryptographically signed GDPR/HIPAA destruction receipt (`PROVE ERASURE`) for a
    /// shredded named KMS encryption key, binding to the immutable `kms.crypto_erasure` BLAKE3 SIEM
    /// audit chain tip recorded at shred time.
    ///
    /// Refuses fail-closed if the vault is locked, the key is still active, or the audit chain is invalid!
    pub fn prove_erasure(&self, key_name: &str) -> Result<CryptoErasureProof> {
        let clean = crate::crypto::aead::validate_named_key_name(key_name)?;
        if self.named_key_vault_locked() {
            return Err(DbError::PermissionDenied(
                "KMS vault kms/named_keys.tae2 is locked; refusing to issue erasure proof".into(),
            ));
        }
        if self.is_named_key_active(&clean) {
            return Err(DbError::InvalidArgument(format!(
                "refusing to issue erasure proof: encryption key '{clean}' is still active; SHRED ENCRYPTION KEY '{clean}' first"
            )));
        }
        let rec = {
            let map = self
                .shredded_keys
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            map.get(&clean).cloned().ok_or_else(|| {
                DbError::NotFound(format!(
                    "no cryptographic erasure record found for encryption key '{clean}'"
                ))
            })?
        };

        let audit_report = self.audit_logger.verify_chain()?;
        if !audit_report.valid {
            return Err(DbError::Corruption(
                "SIEM audit chain integrity check failed; refusing to issue erasure proof".into(),
            ));
        }
        // Always bind to the immutable audit_chain_tip captured when kms.crypto_erasure was logged (RT1-P0-3).
        let audit_chain_tip = rec.audit_chain_tip;

        let att_key = self.ensure_proof_attestation_key()?;
        CryptoErasureProof::issue(
            CryptoErasureParams {
                key_name: rec.key_name,
                key_version: rec.key_version,
                cipher_suite: rec.cipher_suite,
                destroyed_key_fingerprint_blake3: rec.destroyed_key_fingerprint_blake3,
                shredded_at_ns: rec.shredded_at_ns,
                affected_tables: rec.affected_tables,
                affected_shard_ids: rec.affected_shard_ids,
                memtables_zeroized: rec.memtables_zeroized,
                query_cache_invalidated: rec.query_cache_invalidated,
                audit_chain_tip,
            },
            att_key.as_bytes(),
        )
    }

    /// Verify a serialized `TraceInclusionProof` or `CryptoErasureProof` JSON receipt (`VERIFY PROOF`).
    pub fn verify_proof_json(&self, proof_json: &str) -> Result<JsonValue> {
        const MAX_PROOF_JSON_BYTES: usize = 256 * 1024;
        if proof_json.len() > MAX_PROOF_JSON_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "proof JSON payload ({} bytes) exceeds cap ({MAX_PROOF_JSON_BYTES} bytes)",
                proof_json.len()
            )));
        }
        let parsed = VerifiableProof::from_json(proof_json)?;
        let att_key = self.ensure_proof_attestation_key()?;
        let mut m = BTreeMap::new();
        match parsed {
            VerifiableProof::Inclusion(p) => {
                let merkle_valid = verify_inclusion_proof_merkle_only(&p, &p.merkle_root)?;
                let full_valid = verify_inclusion_proof(&p, &p.merkle_root, att_key.as_bytes())?;
                m.insert(
                    "proof_type".into(),
                    JsonValue::String("trace_inclusion".into()),
                );
                m.insert("valid".into(), JsonValue::Bool(full_valid));
                m.insert("merkle_path_valid".into(), JsonValue::Bool(merkle_valid));
                m.insert("attestation_valid".into(), JsonValue::Bool(full_valid));
                m.insert("trace_id".into(), JsonValue::String(p.trace_id));
                m.insert("tenant_id".into(), JsonValue::String(p.tenant_id));
                m.insert(
                    "merkle_root".into(),
                    JsonValue::String(crate::codec::base64::hex_encode(&p.merkle_root)),
                );
                m.insert("leaf_index".into(), JsonValue::Int(p.leaf_index as i64));
                m.insert("tree_size".into(), JsonValue::Int(p.tree_size as i64));
                m.insert("span_count".into(), JsonValue::Int(p.span_count as i64));
            }
            VerifiableProof::Erasure(p) => {
                let sig_valid = verify_erasure_proof(&p, None, att_key.as_bytes())?;
                // RT1-P0-2 / RT4-P1-4: NEVER query live KMS state when `sig_valid == false`
                // (eliminates unauthenticated/forged-receipt key-existence oracle!).
                let (key_shredded, audit_valid, valid) = if !sig_valid {
                    (false, false, false)
                } else {
                    if self.named_key_vault_locked() {
                        return Err(DbError::PermissionDenied(
                            "KMS vault kms/named_keys.tae2 is locked; cannot verify live key erasure status"
                                .into(),
                        ));
                    }
                    let key_inactive = !self.is_named_key_active(&p.key_name);
                    let record_matches = {
                        let map = self
                            .shredded_keys
                            .read()
                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                        map.get(&p.key_name).is_some_and(|rec| {
                            rec.key_version == p.key_version
                                && rec.cipher_suite == p.cipher_suite
                                && rec.destroyed_key_fingerprint_blake3
                                    == p.destroyed_key_fingerprint_blake3
                                && rec.shredded_at_ns == p.shredded_at_ns
                                && rec.affected_tables == p.affected_tables
                                && rec.audit_chain_tip == p.audit_chain_tip
                        })
                    };
                    let audit_ok = self.audit_logger.verify_chain()?.valid;
                    let shredded_now = key_inactive && record_matches;
                    (shredded_now, audit_ok, shredded_now && audit_ok)
                };
                m.insert(
                    "proof_type".into(),
                    JsonValue::String("crypto_erasure".into()),
                );
                m.insert("valid".into(), JsonValue::Bool(valid));
                m.insert(
                    "receipt_signature_valid".into(),
                    JsonValue::Bool(sig_valid),
                );
                m.insert(
                    "key_currently_shredded".into(),
                    JsonValue::Bool(key_shredded),
                );
                m.insert("audit_chain_valid".into(), JsonValue::Bool(audit_valid));
                m.insert("key_name".into(), JsonValue::String(p.key_name));
                m.insert("key_version".into(), JsonValue::Int(p.key_version as i64));
                m.insert("cipher_suite".into(), JsonValue::String(p.cipher_suite));
                m.insert(
                    "destroyed_key_fingerprint_blake3".into(),
                    JsonValue::String(crate::codec::base64::hex_encode(
                        &p.destroyed_key_fingerprint_blake3,
                    )),
                );
                m.insert(
                    "audit_chain_tip".into(),
                    JsonValue::String(crate::codec::base64::hex_encode(&p.audit_chain_tip)),
                );
                m.insert(
                    "memtables_zeroized".into(),
                    JsonValue::Bool(p.memtables_zeroized),
                );
                m.insert(
                    "query_cache_invalidated".into(),
                    JsonValue::Bool(p.query_cache_invalidated),
                );
                m.insert(
                    "affected_tables".into(),
                    JsonValue::Array(
                        p.affected_tables
                            .into_iter()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
            }
        }
        Ok(JsonValue::Object(m))
    }

    // ── 3. Zero-Copy Copy-on-Write Data Branching ──────────────────────────────────────────────

    /// Create a zero-copy CoW branch (`< 1 ms`, 0 bytes of segment data copied) atomically holding
    /// `self.inner.read()` across `self.branches.create_branch(...)` (strict `inner -> branches`
    /// lock ordering, zero TOCTOU race with concurrent GC/compaction!) and pinning immutable `.tseg`
    /// segments that may contain `tenant_id`.
    pub fn create_branch(
        &self,
        name: &str,
        parent: Option<&str>,
        tenant_id: &str,
        description: &str,
    ) -> Result<BranchMeta> {
        let db = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut seg_ids: Vec<u64> = db
            .columnar
            .segments
            .iter()
            .filter(|s| segment_may_contain_tenant(&s.zonemap, tenant_id))
            .map(|s| s.zonemap.segment_id)
            .collect();
        seg_ids.sort_unstable();
        seg_ids.dedup();
        let fork_seq = db
            .wal
            .last_lsn()
            .max(db.data_generation.load(Ordering::Relaxed));
        let mut h = Blake3Hasher::new();
        h.update(b"tdb-branch-merkle-pin-v1\0");
        h.update(tenant_id.as_bytes());
        h.update(&fork_seq.to_le_bytes());
        h.update(&db.merkle.stats.unique_chunks.to_le_bytes());
        h.update(&(seg_ids.len() as u64).to_le_bytes());
        for &sid in &seg_ids {
            h.update(&sid.to_le_bytes());
        }
        let merkle_root_pin = h.finalize();
        self.branches.create_branch(
            name,
            parent,
            tenant_id,
            fork_seq,
            seg_ids,
            merkle_root_pin,
            description,
        )
    }

    /// List active CoW branches, strictly filtered when `tenant_filter` is `Some`.
    pub fn list_branches(&self, tenant_filter: Option<&str>) -> Vec<BranchSummary> {
        self.branches.list_branches(tenant_filter)
    }

    /// Compute the exact structural + eval metric diff between `base` and `target` within `tenant_id`.
    pub fn diff_branches(&self, base: &str, target: &str, tenant_id: &str) -> Result<BranchDiff> {
        self.branches.diff_branches(base, target, tenant_id)
    }

    /// Atomically 3-way merge `source` into `target` within `tenant_id` under `policy`.
    pub fn merge_branch(
        &self,
        source: &str,
        target: &str,
        tenant_id: &str,
        policy: MergeConflictPolicy,
    ) -> Result<MergeReport> {
        self.branches.merge_branch(source, target, tenant_id, policy)
    }

    /// Drop branch `name` within `tenant_id`, releasing immutable segment GC pins.
    pub fn drop_branch(&self, name: &str, tenant_id: &str) -> Result<DropBranchReport> {
        self.branches.drop_branch(name, tenant_id)
    }

    // ── 4. Sub-Millisecond Streaming Continuous Alerts ─────────────────────────────────────────

    /// Register a persistent continuous alert rule (`CREATE CONTINUOUS ALERT`), enforcing SSRF
    /// webhook validation and strict superuser gating on wildcard `"*"` tenant scope.
    pub fn create_continuous_alert(&self, mut rule: AlertRule, is_superuser: bool) -> Result<()> {
        if rule.tenant_id == GLOBAL_TENANT_SCOPE {
            if !is_superuser {
                return Err(DbError::PermissionDenied(
                    "wildcard tenant '*' continuous alert requires SUPERUSER privileges".into(),
                ));
            }
            rule.is_global_superuser = true;
        } else if rule.is_global_superuser && !is_superuser {
            return Err(DbError::PermissionDenied(
                "only SUPERUSER may register global superuser continuous alerts".into(),
            ));
        }
        self.streaming_alerts.add_rule(rule)
    }

    /// Drop a continuous alert rule (`DROP CONTINUOUS ALERT`) strictly within `tenant_id`.
    pub fn drop_continuous_alert(
        &self,
        name: &str,
        tenant_id: &str,
        is_superuser: bool,
    ) -> Result<bool> {
        if tenant_id == GLOBAL_TENANT_SCOPE && !is_superuser {
            return Err(DbError::PermissionDenied(
                "dropping wildcard tenant '*' continuous alert requires SUPERUSER privileges"
                    .into(),
            ));
        }
        self.streaming_alerts.drop_rule(tenant_id, name)
    }

    /// List registered continuous alert rules, filtered by `tenant_filter` when `Some`.
    pub fn list_continuous_alerts(&self, tenant_filter: Option<&str>) -> Vec<AlertRule> {
        self.streaming_alerts.list_rules(tenant_filter)
    }

    /// Query bounded fired alert history (`SHOW ALERT HISTORY`), filtered by `tenant_filter`.
    pub fn alert_history(&self, tenant_filter: Option<&str>, limit: usize) -> Vec<AlertEvent> {
        self.streaming_alerts.alert_history(tenant_filter, 0, limit)
    }

    // ── 5. Robotics / Voice / MCAP / Hard-Scenario Mining & Flight Trigger Policies ────────────

    /// Parse a native MCAP v0 robotics/autonomous-driving recording, run linear-time nanosecond
    /// multi-sensor `ASOF` hardware-clock synchronization, persist synchronized [`SensorFrame`]s
    /// and telemetry [`Span`]s into TrajectDB under `tenant_id`, and return an ingest & sync report.
    pub fn ingest_mcap_bytes(
        &self,
        mcap_bytes: &[u8],
        tenant_id: &str,
        master_channel: Option<&str>,
        max_skew_ns: u64,
    ) -> Result<JsonValue> {
        const MAX_INGEST_MCAP_FRAMES: usize = 100_000;
        let tenant = tenant_id.trim();
        if tenant.is_empty() || tenant.len() > 256 {
            return Err(DbError::InvalidArgument(
                "tenant_id must be 1..=256 bytes for MCAP ingest".into(),
            ));
        }
        let episode = crate::ingest::mcap::read_mcap(mcap_bytes)?;
        // O(M) single pass to collect active channel IDs and per-channel frame counts (RT3-12).
        let mut active_channels: HashSet<u16> = HashSet::with_capacity(episode.channels.len());
        let mut channel_msg_counts: HashMap<u16, usize> =
            HashMap::with_capacity(episode.channels.len());
        for m in &episode.messages {
            active_channels.insert(m.channel_id);
            *channel_msg_counts.entry(m.channel_id).or_insert(0) += 1;
        }
        let master_topic = match master_channel.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ch) => ch.to_string(),
            None => episode
                .channels
                .values()
                .find(|ch| active_channels.contains(&ch.id))
                .or_else(|| episode.channels.values().next())
                .map(|ch| ch.topic.clone())
                .ok_or_else(|| {
                    DbError::InvalidArgument("MCAP recording contains no channels".into())
                })?,
        };
        let master_frame_count: usize = episode
            .channels
            .values()
            .filter(|ch| ch.topic == master_topic)
            .map(|ch| channel_msg_counts.get(&ch.id).copied().unwrap_or(0))
            .sum();
        if master_frame_count > MAX_INGEST_MCAP_FRAMES {
            return Err(DbError::PayloadTooLarge(format!(
                "MCAP recording master channel frame count ({master_frame_count}) exceeds MAX_INGEST_MCAP_FRAMES ({MAX_INGEST_MCAP_FRAMES})"
            )));
        }

        let sync_cfg = crate::ingest::mcap::AsofSyncConfig::new(master_topic.clone(), max_skew_ns);
        let synced = crate::ingest::mcap::sync_multi_sensor_episode(&episode, &sync_cfg)?;
        if synced.frames.len() > MAX_INGEST_MCAP_FRAMES {
            return Err(DbError::PayloadTooLarge(format!(
                "MCAP synced frame count ({}) exceeds MAX_INGEST_MCAP_FRAMES ({MAX_INGEST_MCAP_FRAMES})",
                synced.frames.len()
            )));
        }

        let trace_id = TraceId::new_random();
        let episode_id = format!("mcap_{}", &trace_id.to_hex()[..16]);
        let embodiment_id = if !episode.header.profile.is_empty() {
            episode.header.profile.clone()
        } else {
            "mcap_robot".to_string()
        };

        let mut sensor_frames =
            synced.to_sensor_frames(&embodiment_id, &episode_id, trace_id, 10.0);
        let mut spans: Vec<Span> = Vec::with_capacity(synced.frames.len());

        for (sf, synced_frame) in sensor_frames.iter_mut().zip(synced.frames.iter()) {
            extract_mcap_json_metrics(&synced_frame.master_payload, &mut sf.attributes);
            for sample in synced_frame.sensors.values() {
                extract_mcap_json_metrics(&sample.payload, &mut sf.attributes);
            }
            // Stamp authoritative tenant_id / project_id strictly AFTER extracting untrusted MCAP JSON (RT3-01)!
            sf.attributes
                .insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
            sf.attributes
                .insert("project_id".into(), JsonValue::String(tenant.to_string()));
            if sf
                .attributes
                .get("human_disengagement")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                sf.safety_interlock_triggered = true;
            }
            if let Some(arr) = sf
                .attributes
                .get("ego_position_xyz")
                .and_then(|v| v.as_array())
                && arr.len() >= 3
                && let (Some(x), Some(y), Some(z)) =
                    (arr[0].as_f64(), arr[1].as_f64(), arr[2].as_f64())
            {
                sf.ee_pose[0] = x;
                sf.ee_pose[1] = y;
                sf.ee_pose[2] = z;
            }

            let mut sp = Span {
                trace_id,
                span_id: SpanId::new_random(),
                kind: SpanKind::Custom,
                name: format!("mcap_frame_{}", synced_frame.frame_index),
                ..Span::default()
            };
            sp.step_index = synced_frame.frame_index;
            sp.embodiment_id = embodiment_id.clone();
            sp.start_ns = synced_frame.master_timestamp_ns;
            sp.end_ns = synced_frame.master_timestamp_ns;
            sp.attributes = sf.attributes.clone();
            sp.attributes
                .insert("episode_id".into(), JsonValue::String(episode_id.clone()));
            if let Some(ttc) = sp
                .attributes
                .get("ttc_sec")
                .and_then(|v| v.as_f64())
                && !sp.attributes.contains_key("ttc_s")
            {
                sp.attributes.insert("ttc_s".into(), JsonValue::Float(ttc));
            }
            spans.push(sp);
        }

        let sensor_frames_ingested = sensor_frames.len();
        for sf in sensor_frames {
            self.put_sensor_frame(sf)?;
        }
        let spans_ingested = if spans.is_empty() {
            0
        } else {
            self.ingest_spans(spans)?.len()
        };

        let mut per_topic = BTreeMap::new();
        for (topic, metrics) in &synced.stats.per_topic {
            let mut tm = BTreeMap::new();
            tm.insert(
                "matched_frames".into(),
                JsonValue::Int(metrics.matched_frames as i64),
            );
            tm.insert(
                "missing_frames".into(),
                JsonValue::Int(metrics.missing_frames as i64),
            );
            tm.insert(
                "mean_abs_skew_ns".into(),
                JsonValue::Float(metrics.mean_abs_skew_ns),
            );
            tm.insert(
                "max_abs_skew_ns".into(),
                JsonValue::Int(metrics.max_abs_skew_ns as i64),
            );
            per_topic.insert(topic.clone(), JsonValue::Object(tm));
        }

        let mut out = BTreeMap::new();
        out.insert("episode_id".into(), JsonValue::String(episode_id));
        out.insert("trace_id".into(), JsonValue::String(trace_id.to_hex()));
        out.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
        out.insert("profile".into(), JsonValue::String(episode.header.profile));
        out.insert("library".into(), JsonValue::String(episode.header.library));
        out.insert("master_topic".into(), JsonValue::String(master_topic));
        out.insert(
            "channels_count".into(),
            JsonValue::Int(episode.channels.len() as i64),
        );
        out.insert(
            "messages_count".into(),
            JsonValue::Int(episode.messages.len() as i64),
        );
        out.insert(
            "total_master_frames".into(),
            JsonValue::Int(synced.stats.total_master_frames as i64),
        );
        out.insert(
            "emitted_frames".into(),
            JsonValue::Int(synced.stats.emitted_frames as i64),
        );
        out.insert(
            "complete_frames".into(),
            JsonValue::Int(synced.stats.complete_frames as i64),
        );
        out.insert(
            "sensor_frames_ingested".into(),
            JsonValue::Int(sensor_frames_ingested as i64),
        );
        out.insert(
            "spans_ingested".into(),
            JsonValue::Int(spans_ingested as i64),
        );
        out.insert("per_topic".into(), JsonValue::Object(per_topic));
        Ok(JsonValue::Object(out))
    }

    /// Execute parallel hard-scenario mining (`MINE SCENARIOS`) over stored robotics/driving/voice
    /// episodes (`SensorFrame`s and scenario-annotated `Span`s) with strict tenant isolation.
    pub fn mine_scenarios(&self, query: &ScenarioQuery) -> Result<ScenarioMiningReport> {
        let sensor_frames = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            db.eval_lsm.all_sensor_frames()?
        };

        let mut by_episode: BTreeMap<(String, String), (String, String, Vec<ScenarioFrame>)> =
            BTreeMap::new();
        for sf in sensor_frames {
            let tenant = sf
                .attributes
                .get("tenant_id")
                .or_else(|| sf.attributes.get("project_id"))
                .or_else(|| sf.attributes.get("org_id"))
                .or_else(|| sf.attributes.get("workspace_id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("default")
                .to_string();
            // RT3-13: Filter cross-tenant SensorFrames BEFORE constructing ScenarioFrames!
            if let Some(ref target_t) = query.tenant_id
                && tenant != target_t.as_str()
            {
                continue;
            }

            let ttc_sec = sf
                .attributes
                .get("ttc_sec")
                .or_else(|| sf.attributes.get("ttc_s"))
                .and_then(|v| v.as_f64());
            let human_disengagement = sf
                .attributes
                .get("human_disengagement")
                .and_then(|v| v.as_bool())
                .unwrap_or(sf.safety_interlock_triggered);
            let brake_g = sf
                .attributes
                .get("brake_g")
                .or_else(|| sf.attributes.get("hard_brake_g"))
                .and_then(|v| v.as_f64());
            let steering_torque_nm = sf
                .attributes
                .get("steering_torque_nm")
                .and_then(|v| v.as_f64());
            let voice_barge_in_latency_ms = sf
                .attributes
                .get("voice_barge_in_latency_ms")
                .or_else(|| sf.attributes.get("barge_in_latency_ms"))
                .and_then(|v| v.as_f64());
            let ego_position_xyz = sf
                .attributes
                .get("ego_position_xyz")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    if arr.len() >= 3 {
                        Some([
                            arr[0].as_f64()? as f32,
                            arr[1].as_f64()? as f32,
                            arr[2].as_f64()? as f32,
                        ])
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if sf.ee_pose[0] != 0.0 || sf.ee_pose[1] != 0.0 || sf.ee_pose[2] != 0.0 {
                        Some([
                            sf.ee_pose[0] as f32,
                            sf.ee_pose[1] as f32,
                            sf.ee_pose[2] as f32,
                        ])
                    } else {
                        None
                    }
                });
            let mut custom_metrics = BTreeMap::new();
            for (k, v) in &sf.attributes {
                if let Some(f) = v.as_f64() {
                    custom_metrics.insert(k.clone(), f);
                }
            }
            let camera_refs: BTreeMap<String, String> = sf
                .modal_blob_refs
                .iter()
                .map(|(k, h)| (k.clone(), h.to_hex()))
                .collect();

            let sframe = ScenarioFrame {
                frame_index: sf.step_index,
                timestamp_ns: sf.timestamp_ns,
                ttc_sec,
                human_disengagement,
                brake_g,
                steering_torque_nm,
                voice_barge_in_latency_ms,
                ego_position_xyz,
                pointcloud_header: None,
                pointcloud_pc01_bytes: None,
                embedding: None,
                custom_metrics,
                camera_refs,
                attributes: sf.attributes,
            };

            let key = (tenant, sf.episode_id);
            let entry = by_episode
                .entry(key)
                .or_insert_with(|| (sf.embodiment_id, sf.task_instruction, Vec::new()));
            entry.2.push(sframe);
        }

        // Also include scenario-annotated spans whose episode_id/trace_id is not already present
        // in `SensorFrame` storage (supporting direct span-based safety telemetry mining).
        let spans = self.collect_live_spans_for_tenant(query.tenant_id.as_deref())?;
        let mut span_episodes: BTreeMap<(String, String), (String, Vec<ScenarioFrame>)> =
            BTreeMap::new();
        for sp in spans {
            let has_scenario_field = sp.attributes.contains_key("ttc_sec")
                || sp.attributes.contains_key("ttc_s")
                || sp.attributes.contains_key("human_disengagement")
                || sp.attributes.contains_key("brake_g")
                || sp.attributes.contains_key("hard_brake_g")
                || sp.attributes.contains_key("steering_torque_nm")
                || sp.attributes.contains_key("voice_barge_in_latency_ms")
                || sp.attributes.contains_key("barge_in_latency_ms");
            if !has_scenario_field {
                continue;
            }
            let tenant = span_tenant_id(&sp).to_string();
            let ep_id = sp
                .attributes
                .get("episode_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| sp.display_trace_id().into_owned());
            if by_episode.contains_key(&(tenant.clone(), ep_id.clone())) {
                continue;
            }
            let mut custom_metrics = BTreeMap::new();
            for (k, v) in &sp.attributes {
                if let Some(f) = v.as_f64() {
                    custom_metrics.insert(k.clone(), f);
                }
            }
            let sframe = ScenarioFrame {
                frame_index: sp.step_index,
                timestamp_ns: sp.start_ns,
                ttc_sec: sp
                    .attributes
                    .get("ttc_sec")
                    .or_else(|| sp.attributes.get("ttc_s"))
                    .and_then(|v| v.as_f64()),
                human_disengagement: sp
                    .attributes
                    .get("human_disengagement")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                brake_g: sp
                    .attributes
                    .get("brake_g")
                    .or_else(|| sp.attributes.get("hard_brake_g"))
                    .and_then(|v| v.as_f64()),
                steering_torque_nm: sp
                    .attributes
                    .get("steering_torque_nm")
                    .and_then(|v| v.as_f64()),
                voice_barge_in_latency_ms: sp
                    .attributes
                    .get("voice_barge_in_latency_ms")
                    .or_else(|| sp.attributes.get("barge_in_latency_ms"))
                    .and_then(|v| v.as_f64()),
                ego_position_xyz: None,
                pointcloud_header: None,
                pointcloud_pc01_bytes: None,
                embedding: sp.embedding,
                custom_metrics,
                camera_refs: BTreeMap::new(),
                attributes: sp.attributes,
            };
            let entry = span_episodes
                .entry((tenant, ep_id))
                .or_insert_with(|| (sp.embodiment_id, Vec::new()));
            entry.1.push(sframe);
        }

        let mut episodes: Vec<ScenarioEpisode> =
            Vec::with_capacity(by_episode.len() + span_episodes.len());
        for ((tenant_id, episode_id), (vehicle_or_robot_id, task_instruction, mut frames)) in
            by_episode
        {
            frames.sort_by_key(|f| (f.timestamp_ns, f.frame_index));
            let start_time_ns = frames.first().map_or(0, |f| f.timestamp_ns);
            let end_time_ns = frames.last().map_or(0, |f| f.timestamp_ns);
            episodes.push(ScenarioEpisode {
                episode_id,
                tenant_id,
                vehicle_or_robot_id,
                task_instruction,
                start_time_ns,
                end_time_ns,
                frames,
            });
        }
        for ((tenant_id, episode_id), (vehicle_or_robot_id, mut frames)) in span_episodes {
            frames.sort_by_key(|f| (f.timestamp_ns, f.frame_index));
            let start_time_ns = frames.first().map_or(0, |f| f.timestamp_ns);
            let end_time_ns = frames.last().map_or(0, |f| f.timestamp_ns);
            episodes.push(ScenarioEpisode {
                episode_id,
                tenant_id,
                vehicle_or_robot_id,
                task_instruction: String::new(),
                start_time_ns,
                end_time_ns,
                frames,
            });
        }

        run_mine_scenarios(&episodes, query)
    }

    /// Validate and deploy (or upgrade) a fleet-wide edge flight-recorder [`TriggerPolicy`].
    pub fn deploy_flight_trigger_policy(&self, policy: TriggerPolicy) -> Result<JsonValue> {
        policy.verify_integrity()?;
        let policy_id = policy.policy_id.clone();
        let version = policy.version;
        let policy_hash_hex = crate::codec::base64::hex_encode(&policy.policy_hash);
        let rule_count = policy.rules.len();
        let signature_present = policy.fleet_signature.is_some();

        let (previous_version, total_policies) = {
            let mut list = self
                .flight_policies
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let prev = if let Some(slot) = list.iter_mut().find(|p| p.policy_id == policy_id) {
                let pv = slot.version;
                // RT3-10: Enforce strict monotonic version high-water mark to defeat policy rollback/replay!
                if version <= pv {
                    return Err(DbError::InvalidArgument(format!(
                        "flight trigger policy '{policy_id}' version rollback rejected: version {version} must be > active version {pv}"
                    )));
                }
                *slot = policy;
                Some(pv)
            } else {
                list.push(policy);
                None
            };
            (prev, list.len())
        };

        let actor = current_audit_actor();
        let _ = self.audit_logger.log_event(
            actor.clone(),
            actor,
            "*",
            "flight_recorder.deploy_policy",
            format!("policy_id={policy_id},version={version},rules={rule_count}"),
            "deployed",
        );

        let mut out = BTreeMap::new();
        out.insert("policy_id".into(), JsonValue::String(policy_id));
        out.insert("version".into(), JsonValue::Int(version as i64));
        if let Some(pv) = previous_version {
            out.insert("previous_version".into(), JsonValue::Int(pv as i64));
        }
        out.insert("policy_hash".into(), JsonValue::String(policy_hash_hex));
        out.insert("rule_count".into(), JsonValue::Int(rule_count as i64));
        out.insert(
            "signature_present".into(),
            JsonValue::Bool(signature_present),
        );
        out.insert("signature_verified".into(), JsonValue::Bool(false));
        out.insert(
            "total_policies".into(),
            JsonValue::Int(total_policies as i64),
        );
        Ok(JsonValue::Object(out))
    }

    /// Return all currently deployed fleet-wide edge flight-recorder [`TriggerPolicy`] entries.
    pub fn list_flight_trigger_policies(&self) -> Vec<TriggerPolicy> {
        self.flight_policies
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    // ── 6. Zero-Copy DLPack v1.0 RLVR Shared-Memory Training Export ────────────────────────────

    /// Export tenant-isolated RLVR rollouts (GRPO group-normalized advantages + token IDs +
    /// attention masks + rewards) directly into a zero-copy `ShmTensorRing` at `ring_path`
    /// deterministically sharded across `(rank, world_size, seed)`.
    pub fn export_rlvr_dlpack_shm(
        &self,
        ring_path: &Path,
        tenant_id: &str,
        rank: usize,
        world_size: usize,
        batch_size: usize,
        seed: u64,
    ) -> Result<JsonValue> {
        let tenant = tenant_id.trim();
        if tenant.is_empty() {
            return Err(DbError::InvalidArgument(
                "tenant_id must not be empty for DLPack RLVR export".into(),
            ));
        }
        validate_ring_path(ring_path)?;
        let feeder = TrainingFeeder::new(FeederConfig::new(rank, world_size, seed, batch_size))?;

        let spans = self.collect_live_spans_for_tenant(Some(tenant))?;
        let (rl_signals, eval_scores, merkle_handle) = {
            let db = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            (
                db.eval_lsm.all_rl_signals()?,
                db.eval_lsm.all_scores()?,
                db.merkle.read_handle(),
            )
        };

        let mut signals_by_trace: HashMap<TraceId, Vec<RlSignal>> = HashMap::new();
        for sig in rl_signals {
            signals_by_trace.entry(sig.trace_id).or_default().push(sig);
        }
        let mut scores_by_trace: HashMap<TraceId, Vec<EvalScore>> = HashMap::new();
        for sc in eval_scores {
            scores_by_trace.entry(sc.trace_id).or_default().push(sc);
        }

        let mut spans_by_trace: BTreeMap<TraceId, Vec<Span>> = BTreeMap::new();
        for sp in spans {
            spans_by_trace.entry(sp.trace_id).or_default().push(sp);
        }

        let mut rollouts: Vec<RlvrRollout> = Vec::with_capacity(spans_by_trace.len());
        for (idx, (tid, mut trace_spans)) in spans_by_trace.into_iter().enumerate() {
            trace_spans.sort_by_key(|s| (s.step_index, s.start_ns));
            let rollout_id = u64::from_le_bytes(tid.0[0..8].try_into().unwrap()) ^ (idx as u64);

            // Resolve prompt_group_id from RlSignal -> span.rollout_group_id -> attributes -> conversation_id -> trace
            let sig_opt = signals_by_trace
                .get(&tid)
                .and_then(|v| v.last());
            let prompt_group_id = if let Some(sig) = sig_opt
                && !sig.rollout_group_id.is_empty()
            {
                hash_str_u64(&sig.rollout_group_id)
            } else if let Some(grp) = trace_spans
                .iter()
                .find_map(|s| {
                    if !s.rollout_group_id.is_empty() {
                        Some(s.rollout_group_id.as_str())
                    } else {
                        None
                    }
                })
            {
                hash_str_u64(grp)
            } else if let Some(v) = trace_spans
                .iter()
                .find_map(|s| s.attributes.get("prompt_group_id"))
            {
                v.as_u64()
                    .or_else(|| v.as_str().map(hash_str_u64))
                    .unwrap_or(0)
            } else if let Some(cid) = trace_spans
                .iter()
                .find_map(|s| (!s.conversation_id.is_empty()).then_some(s.conversation_id.as_str()))
            {
                hash_str_u64(cid)
            } else {
                0
            };

            // Resolve token_ids and attention_mask (bounded by MAX_RLVR_SEQ_LEN to defeat outlier padding OOM, RT2-02)
            const MAX_RLVR_SEQ_LEN: usize = 32_768;
            let (mut token_ids, mut attention_mask): (Vec<i64>, Vec<u8>) =
                if let Some(sig) = sig_opt
                    && !sig.token_ids.is_empty()
                {
                    let toks: Vec<i64> = sig
                        .token_ids
                        .iter()
                        .take(MAX_RLVR_SEQ_LEN)
                        .map(|&t| i64::from(t))
                        .collect();
                    let mask = if sig.loss_mask.len() >= toks.len() {
                        sig.loss_mask[..toks.len()].to_vec()
                    } else {
                        vec![1u8; toks.len()]
                    };
                    (toks, mask)
                } else if let Some(arr) = trace_spans
                    .iter()
                    .find_map(|s| s.attributes.get("token_ids").and_then(|v| v.as_array()))
                    && !arr.is_empty()
                {
                    let toks: Vec<i64> = arr
                        .iter()
                        .take(MAX_RLVR_SEQ_LEN)
                        .filter_map(|x| x.as_i64())
                        .collect();
                    let mask = vec![1u8; toks.len()];
                    (toks, mask)
                } else {
                    let mut text = String::new();
                    for sp in &trace_spans {
                        if !sp.output_text.is_empty() {
                            text.push_str(&sp.output_text);
                            text.push(' ');
                        } else if let Some(bref) = sp.output_blob_ref
                            && let Ok(bytes) = merkle_handle.read_blob(bref)
                            && let Ok(s) = std::str::from_utf8(&bytes)
                        {
                            text.push_str(s);
                            text.push(' ');
                        }
                    }
                    let toks: Vec<i64> = if !text.is_empty() {
                        text.bytes().take(512).map(i64::from).collect()
                    } else {
                        let tok_cnt = trace_spans
                            .iter()
                            .map(|s| (s.input_tokens + s.output_tokens) as usize)
                            .sum::<usize>()
                            .clamp(4, 64);
                        (1..=tok_cnt as i64).collect()
                    };
                    let mask = vec![1u8; toks.len()];
                    (toks, mask)
                };
            if token_ids.is_empty() {
                token_ids.push(1);
                attention_mask.push(1);
            }

            // Resolve scalar reward
            let reward = if let Some(sig) = sig_opt
                && let Some(r) = sig
                    .outcome_reward
                    .or(sig.prm_reward)
                    .or_else(|| sig.verifier_passed.map(|b| if b { 1.0 } else { 0.0 }))
            {
                r as f32
            } else if let Some(sc) = scores_by_trace.get(&tid).and_then(|list| {
                list.iter()
                    .find(|s| s.name.eq_ignore_ascii_case("reward"))
                    .or_else(|| list.first())
            }) && let Some(r) = sc
                .value_num
                .or_else(|| sc.value_bool.map(|b| if b { 1.0 } else { 0.0 }))
            {
                r as f32
            } else if let Some(r) = trace_spans
                .iter()
                .find_map(|s| s.attributes.get("reward").and_then(|v| v.as_f64()))
            {
                r as f32
            } else if trace_spans.iter().any(|s| s.status == SpanStatus::Error) {
                0.0
            } else {
                1.0
            };

            rollouts.push(RlvrRollout {
                rollout_id,
                prompt_group_id,
                token_ids,
                attention_mask,
                rewards: vec![reward],
                advantages: Vec::new(),
            });
        }

        if rollouts.is_empty() {
            return Err(DbError::NotFound(format!(
                "no RLVR rollouts found for tenant '{tenant}'"
            )));
        }

        const MAX_RLVR_BATCH_BYTES: usize = 256 * 1024 * 1024;
        let max_seq_len = rollouts.iter().map(|r| r.token_ids.len()).max().unwrap_or(1);
        let est_batch_bytes = batch_size
            .saturating_mul(max_seq_len)
            .saturating_mul(9);
        if est_batch_bytes > MAX_RLVR_BATCH_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "DLPack RLVR batch size ({batch_size} x {max_seq_len} tokens ~= {est_batch_bytes} bytes) exceeds cap ({MAX_RLVR_BATCH_BYTES} bytes)"
            )));
        }

        rollouts.sort_by_key(|r| (r.prompt_group_id, r.rollout_id));
        compute_grpo_group_advantages(&mut rollouts, 1e-6);

        let shard_rollouts = feeder.shard_indices(rollouts.len(), 0).len();
        let batches = feeder.pack_rlvr_epoch(&rollouts, 0)?;
        let max_batch_bytes = batches
            .iter()
            .map(|b| {
                b.token_ids.len()
                    + b.attention_mask.len()
                    + b.rewards.len()
                    + b.advantages.len()
                    + b.prompt_group_ids.len()
                    + 5 * (SHM_BUNDLE_DESC_SIZE + 64)
                    + 4096
            })
            .max()
            .unwrap_or(8192);
        let slot_payload_bytes = max_batch_bytes.div_ceil(4096) * 4096;
        let slot_count = (batches.len() + 1).max(4).next_power_of_two();

        let mut producer =
            ShmTensorProducer::create(ring_path, ShmRingConfig::new(slot_count, slot_payload_bytes))?;
        let mut total_bytes_written = 0u64;
        for batch in &batches {
            producer.push_rlvr_batch(batch, std::time::Duration::from_secs(5))?;
            total_bytes_written = total_bytes_written.saturating_add(
                (batch.token_ids.len()
                    + batch.attention_mask.len()
                    + batch.rewards.len()
                    + batch.advantages.len()
                    + batch.prompt_group_ids.len()) as u64,
            );
        }
        producer.close();

        let mut out = BTreeMap::new();
        out.insert(
            "ring_path".into(),
            JsonValue::String(ring_path.display().to_string()),
        );
        out.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
        out.insert("rank".into(), JsonValue::Int(rank as i64));
        out.insert("world_size".into(), JsonValue::Int(world_size as i64));
        out.insert("batch_size".into(), JsonValue::Int(batch_size as i64));
        out.insert("seed".into(), JsonValue::Int(seed as i64));
        out.insert(
            "total_rollouts".into(),
            JsonValue::Int(rollouts.len() as i64),
        );
        out.insert(
            "shard_rollouts".into(),
            JsonValue::Int(shard_rollouts as i64),
        );
        out.insert(
            "batches_exported".into(),
            JsonValue::Int(batches.len() as i64),
        );
        out.insert("slot_count".into(), JsonValue::Int(slot_count as i64));
        out.insert(
            "slot_payload_bytes".into(),
            JsonValue::Int(slot_payload_bytes as i64),
        );
        out.insert(
            "total_bytes_written".into(),
            JsonValue::Int(total_bytes_written as i64),
        );
        Ok(JsonValue::Object(out))
    }
}

/// Hydrate Merkle-DAG prompt history and large blob references into `span` using a lock-free
/// `MerkleReadHandle` (ZERO `DbInner` lock held during local packfile or remote S3 I/O!),
/// returning the exact newly hydrated payload byte size for accurate per-query memory budgeting!
/// Prefix for FastCDC content-addressed string attributes offloaded to `MerkleDagStore`.
pub const ATTR_CDC_STR_PREFIX: &str = "__tdb_cdc__:";
/// Prefix for FastCDC content-addressed JSON object/array attributes offloaded to `MerkleDagStore`.
pub const ATTR_CDC_JSON_PREFIX: &str = "__tdb_cdc_json__:";
/// Minimum byte length of an attribute value to offload via FastCDC + Zstd Merkle-DAG interning.
pub const ATTR_INTERN_MIN_BYTES: usize = 2048;

/// Transparently hydrate an interned `__tdb_cdc__:` / `__tdb_cdc_json__:` attribute value back
/// into its exact lossless `JsonValue` via `MerkleReadHandle`.
pub(crate) fn hydrate_attr_value(
    v: &mut JsonValue,
    merkle: &crate::storage::merkle_dag::MerkleReadHandle,
) -> Result<usize> {
    let JsonValue::String(s) = v else {
        return Ok(0);
    };
    if let Some(hex) = s.strip_prefix(ATTR_CDC_STR_PREFIX) {
        let h = Hash256::from_hex(hex)?;
        let bytes = merkle
            .get_blob_fastcdc(&h, 64 * 1024 * 1024)?
            .ok_or_else(|| DbError::NotFound(format!("missing FastCDC attribute blob {hex}")))?;
        let n = bytes.len();
        *v = JsonValue::String(String::from_utf8_lossy(&bytes).into_owned());
        return Ok(n);
    }
    if let Some(hex) = s.strip_prefix(ATTR_CDC_JSON_PREFIX) {
        let h = Hash256::from_hex(hex)?;
        let bytes = merkle
            .get_blob_fastcdc(&h, 64 * 1024 * 1024)?
            .ok_or_else(|| DbError::NotFound(format!("missing FastCDC JSON attribute blob {hex}")))?;
        let n = bytes.len();
        let text = String::from_utf8_lossy(&bytes);
        *v = crate::codec::json::parse(&text)?;
        return Ok(n);
    }
    Ok(0)
}

pub(crate) fn hydrate_span_with_handle(
    span: &mut Span,
    merkle: &crate::storage::merkle_dag::MerkleReadHandle,
) -> Result<usize> {
    let mut added_bytes = 0usize;
    if span.input_messages.is_empty()
        && let Some(h) = span.context_dag_head
    {
        let msgs = merkle.reconstruct_messages(h)?;
        for m in &msgs {
            added_bytes = added_bytes.saturating_add(m.role.len() + m.content.len() + 64);
        }
        span.input_messages = msgs;
    }
    if span.output_text.is_empty()
        && let Some(h) = span.output_blob_ref
    {
        let b = merkle.read_blob(h)?;
        added_bytes = added_bytes.saturating_add(b.len());
        span.output_text = String::from_utf8_lossy(&b).into_owned();
    }
    if span.tool_args.is_empty()
        && let Some(h) = span.tool_args_ref
    {
        let b = merkle.read_blob(h)?;
        added_bytes = added_bytes.saturating_add(b.len());
        span.tool_args = String::from_utf8_lossy(&b).into_owned();
    }
    if span.tool_result.is_empty()
        && let Some(h) = span.tool_result_ref
    {
        let b = merkle.read_blob(h)?;
        added_bytes = added_bytes.saturating_add(b.len());
        span.tool_result = String::from_utf8_lossy(&b).into_owned();
    }
    for v in span.attributes.values_mut() {
        added_bytes = added_bytes.saturating_add(hydrate_attr_value(v, merkle)?);
    }
    Ok(added_bytes)
}

/// Hydrate Merkle-DAG prompt history and large blob references into `span`.
/// Explicitly propagates storage/corruption/missing-object errors instead of silently
/// returning empty text!
pub(crate) fn hydrate_span_inner(span: &mut Span, merkle: &MerkleDagStore) -> Result<()> {
    let _ = hydrate_span_with_handle(span, &merkle.read_handle())?;
    Ok(())
}

fn index_span_into_secondary(
    sp: &Span,
    merkle: &MerkleDagStore,
    fulltext: &mut FullTextIndex,
    vector: &mut HnswIndex,
    auto_sketch: bool,
) {
    let need_ft = fulltext.doc_count() < MAX_INMEM_FULLTEXT_DOCS;
    let has_explicit_emb = sp.embedding.is_some();
    let need_sketch = !has_explicit_emb
        && auto_sketch
        && vector.len() < MAX_AUTO_SKETCH_HNSW_NODES
        && (sp.status == SpanStatus::Error
            || matches!(
                sp.kind,
                SpanKind::Llm | SpanKind::Tool | SpanKind::Agent | SpanKind::Guardrail
            ));
    if !need_ft && !has_explicit_emb && !need_sketch {
        return;
    }

    if let Some(emb) = &sp.embedding {
        vector.insert(sp.trace_id, sp.span_id, emb);
        if !need_ft {
            return;
        }
    }

    let mut chunks: Vec<String> = Vec::new();
    let mut text_budget = MAX_SECONDARY_TEXT_BYTES_PER_SPAN;
    fn push_capped(chunks: &mut Vec<String>, text_budget: &mut usize, s: &str) {
        if s.is_empty() || *text_budget == 0 {
            return;
        }
        let lim = MAX_SECONDARY_FIELD_BYTES.min(*text_budget);
        let t = truncate_utf8_prefix(s, lim);
        if !t.is_empty() {
            *text_budget = text_budget.saturating_sub(t.len());
            chunks.push(t.to_string());
        }
    }

    push_capped(&mut chunks, &mut text_budget, &sp.name);
    push_capped(&mut chunks, &mut text_budget, &sp.tool_name);
    push_capped(&mut chunks, &mut text_budget, &sp.model);
    push_capped(&mut chunks, &mut text_budget, &sp.agent_name);
    push_capped(&mut chunks, &mut text_budget, &sp.user_id);
    push_capped(&mut chunks, &mut text_budget, &sp.status_message);

    if !sp.output_text.is_empty() {
        push_capped(&mut chunks, &mut text_budget, &sp.output_text);
    } else if text_budget > 0
        && let Some(h) = sp.output_blob_ref
        && matches!(merkle.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= MAX_SECONDARY_FIELD_BYTES)
        && let Ok(b) = merkle.read_blob(h)
    {
        push_capped(&mut chunks, &mut text_budget, &String::from_utf8_lossy(&b));
    }
    if !sp.tool_args.is_empty() {
        push_capped(&mut chunks, &mut text_budget, &sp.tool_args);
    } else if text_budget > 0
        && let Some(h) = sp.tool_args_ref
        && matches!(merkle.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= MAX_SECONDARY_FIELD_BYTES)
        && let Ok(b) = merkle.read_blob(h)
    {
        push_capped(&mut chunks, &mut text_budget, &String::from_utf8_lossy(&b));
    }
    if !sp.tool_result.is_empty() {
        push_capped(&mut chunks, &mut text_budget, &sp.tool_result);
    } else if text_budget > 0
        && let Some(h) = sp.tool_result_ref
        && matches!(merkle.blob_raw_len(h), Ok(Some(rl)) if (rl as usize) <= MAX_SECONDARY_FIELD_BYTES)
        && let Ok(b) = merkle.read_blob(h)
    {
        push_capped(&mut chunks, &mut text_budget, &String::from_utf8_lossy(&b));
    }
    // Index latest message (or reconstruct bounded from Merkle-DAG on WAL crash recovery!)
    if let Some(last_msg) = sp.input_messages.last() {
        push_capped(&mut chunks, &mut text_budget, &last_msg.content);
    } else if text_budget > 0
        && let Some(head) = sp.context_dag_head
        && let Ok(Some(msgs)) = merkle.reconstruct_messages_bounded(head, MAX_SECONDARY_FIELD_BYTES)
        && let Some(last_msg) = msgs.last()
    {
        push_capped(&mut chunks, &mut text_budget, &last_msg.content);
    }

    // Index up to 64 attributes into BM25 JSON-path index (multi-KB/MB FastCDC LLM prompts stay
    // on disk and are searched losslessly via `.tidx` + `.tseg`, never hydrated into RAM!).
    let mut json_paths = Vec::new();
    if need_ft {
        let mh = merkle.read_handle();
        let mut jp_bytes = 0usize;
        for (k, v) in sp.attributes.iter().take(64) {
            if jp_bytes >= MAX_SECONDARY_TEXT_BYTES_PER_SPAN {
                break;
            }
            if let JsonValue::String(st) = v
                && let Some(hex) = st
                    .strip_prefix(ATTR_CDC_STR_PREFIX)
                    .or_else(|| st.strip_prefix(ATTR_CDC_JSON_PREFIX))
            {
                if let Ok(h) = Hash256::from_hex(hex)
                    && matches!(mh.fastcdc_blob_raw_len(&h), Ok(Some(rl)) if rl <= MAX_SECONDARY_FIELD_BYTES as u64)
                {
                    let mut hydrated = v.clone();
                    if hydrate_attr_value(&mut hydrated, &mh).is_ok() {
                        let before_len = json_paths.len();
                        hydrated.flatten_paths(k, &mut json_paths);
                        for (_, leaf) in &mut json_paths[before_len..] {
                            if leaf.len() > MAX_SECONDARY_JSON_LEAF_BYTES {
                                let end =
                                    truncate_utf8_prefix(leaf, MAX_SECONDARY_JSON_LEAF_BYTES)
                                        .len();
                                leaf.truncate(end);
                            }
                            jp_bytes = jp_bytes.saturating_add(leaf.len());
                        }
                    }
                }
            } else if let JsonValue::String(s) = v
                && s.len() > MAX_SECONDARY_FIELD_BYTES
            {
                let trunc = truncate_utf8_prefix(s, MAX_SECONDARY_JSON_LEAF_BYTES);
                jp_bytes = jp_bytes.saturating_add(k.len() + trunc.len());
                json_paths.push((k.clone(), trunc.to_string()));
            } else {
                let before_len = json_paths.len();
                v.flatten_paths(k, &mut json_paths);
                for (_, leaf) in &mut json_paths[before_len..] {
                    if leaf.len() > MAX_SECONDARY_JSON_LEAF_BYTES {
                        let end =
                            truncate_utf8_prefix(leaf, MAX_SECONDARY_JSON_LEAF_BYTES).len();
                        leaf.truncate(end);
                    }
                    jp_bytes = jp_bytes.saturating_add(leaf.len());
                }
            }
        }
    }

    if need_ft {
        let refs: Vec<&str> = chunks.iter().map(|s| s.as_str()).collect();
        fulltext.index_document(sp.trace_id, sp.span_id, &refs, &json_paths);
    }

    if need_sketch {
        let joined = chunks.join(" ");
        if !joined.trim().is_empty() {
            let sketch = embed_text_sketch(&joined, vector.dim());
            vector.insert(sp.trace_id, sp.span_id, &sketch);
        }
    }
}

fn encode_media_chunk_wal(track_id: &str, chunk: &MediaChunkRef) -> Vec<u8> {
    let tid = track_id.as_bytes();
    let payload = chunk.encode_bin();
    let mut out = Vec::with_capacity(4 + tid.len() + payload.len());
    out.extend_from_slice(&(tid.len() as u32).to_le_bytes());
    out.extend_from_slice(tid);
    out.extend_from_slice(&payload);
    out
}

fn decode_media_chunk_wal(bytes: &[u8]) -> Option<(String, MediaChunkRef)> {
    if bytes.len() < 4 {
        return None;
    }
    let tid_len = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    if 4 + tid_len > bytes.len() {
        return None;
    }
    let tid = std::str::from_utf8(&bytes[4..4 + tid_len]).ok()?.to_string();
    let chunk = MediaChunkRef::decode_bin(&bytes[4 + tid_len..]).ok()?;
    Some((tid, chunk))
}

pub(crate) fn is_builtin_table_name(low: &str) -> bool {
    matches!(
        low,
        "spans"
            | "observations"
            | "tracer_observation_span"
            | "traces"
            | "tracer_trace"
            | "conversations"
            | "sessions"
            | "trace_sessions"
            | "users"
            | "end_users"
            | "scores"
            | "eval_results"
            | "annotations"
            | "tracer_eval_logger"
            | "model_hub_score"
            | "datasets"
            | "experiments"
            | "dataset_runs"
            | "checkpoints"
            | "prompt_cache_stats"
            | "memories"
            | "generations"
            | "rl_signals"
            | "sensor_frames"
            | "plans"
            | "media_assets"
            | "computer_actions"
            | "voice_sessions"
            | "voice_turns"
            | "media_tracks"
            | "storage_tiers"
            | "query_log"
            | "table_stats"
            | "attribute_catalog"
            | "observed_attribute_keys"
            | "property_definition_catalog"
    )
}

pub(crate) fn is_pure_select_stmt(stmt: &crate::query::ast::Statement) -> bool {
    match stmt {
        crate::query::ast::Statement::Select(_) => true,
        crate::query::ast::Statement::SetOp { left, right, .. } => {
            is_pure_select_stmt(left) && is_pure_select_stmt(right)
        }
        _ => false,
    }
}

/// Reconstruct a credential-safe `query_log` string from the parsed AST, unwrapping `EXPLAIN`
/// and `EXPLAIN ANALYZE` recursively so credentials inside wrapped DDL/prepared statements are
/// NEVER copied verbatim into `query_log`.
pub(crate) fn format_safe_query_log(stmt: &crate::query::ast::Statement, raw_sql: &str) -> String {
    match stmt {
        crate::query::ast::Statement::Explain(inner) => {
            format!("EXPLAIN {}", format_safe_query_log(inner, raw_sql))
        }
        crate::query::ast::Statement::ExplainAnalyze(inner) => {
            format!("EXPLAIN ANALYZE {}", format_safe_query_log(inner, raw_sql))
        }
        crate::query::ast::Statement::ExplainEstimate(inner) => {
            format!("EXPLAIN ESTIMATE {}", format_safe_query_log(inner, raw_sql))
        }
        crate::query::ast::Statement::CreateContinuousAlert {
            name,
            metric,
            condition_type,
            threshold,
            severity,
            cooldown_ms,
            webhook_url,
            tenant,
            if_not_exists,
        } => {
            let mut s = format!(
                "CREATE CONTINUOUS ALERT {}{name} ON '{metric}' CONDITION '{condition_type}' THRESHOLD {threshold}",
                if *if_not_exists { "IF NOT EXISTS " } else { "" }
            );
            if let Some(sev) = severity {
                s.push_str(&format!(" SEVERITY '{sev}'"));
            }
            if let Some(cd) = cooldown_ms {
                s.push_str(&format!(" COOLDOWN_MS {cd}"));
            }
            if webhook_url.is_some() {
                s.push_str(" WEBHOOK '***REDACTED***'");
            }
            if let Some(t) = tenant {
                s.push_str(&format!(" TENANT '{t}'"));
            }
            s
        }
        crate::query::ast::Statement::CreateRole {
            role_name,
            is_superuser,
            can_write,
            api_key,
        } => format!(
            "CREATE ROLE {role_name}{}{}{}",
            if *is_superuser { " SUPERUSER" } else { "" },
            if *can_write { " WRITE" } else { "" },
            if api_key.is_some() {
                " API_KEY '***REDACTED***'"
            } else {
                ""
            }
        ),
        crate::query::ast::Statement::CreateEncryptionKey {
            name,
            cipher,
            secret,
        } => {
            let mut s = format!("CREATE ENCRYPTION KEY {name}");
            if let Some(c) = cipher {
                s.push_str(&format!(" USING CIPHER '{c}'"));
            }
            if secret.is_some() {
                s.push_str(" FROM SECRET '***REDACTED***'");
            }
            s
        }
        crate::query::ast::Statement::RotateEncryptionKey { name, secret } => {
            if secret.is_some() {
                format!("ROTATE ENCRYPTION KEY {name} FROM SECRET '***REDACTED***'")
            } else {
                format!("ROTATE ENCRYPTION KEY {name}")
            }
        }
        crate::query::ast::Statement::PrepareStmt { name, .. } => {
            format!("PREPARE {name} AS [REDACTED]")
        }
        crate::query::ast::Statement::ExecutePrepared { name, .. } => {
            format!("EXECUTE {name} ([PARAMS REDACTED])")
        }
        _ => redact_sql_secrets(raw_sql).chars().take(256).collect(),
    }
}

/// Redact inline SQL credential literals (e.g. `API_KEY '...'`, `"..."`, `E'...'`, `$$...$$`,
/// skipping `--` and `/* ... */` comments) before recording queries in `query_log`.
pub(crate) fn redact_sql_secrets(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0usize;
    let mut redact_next = false;

    while i < bytes.len() {
        let b = bytes[i];
        // Skip SQL line comments `-- ... \n` WITHOUT disarming `redact_next`!
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Skip SQL block comments `/* ... */` WITHOUT disarming `redact_next`!
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }
        // Handle PostgreSQL escape strings `E'...'` / `e'...'`
        if (b == b'E' || b == b'e') && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            continue;
        }
        // Handle dollar-quoted strings `$$...$$`
        if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'$' && bytes[i + 1] == b'$') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            continue;
        }
        // Handle backtick-quoted identifiers `` `...` `` (with doubled `` `` `` escapes)
        if b == b'`' {
            let start = i;
            i += 1;
            let mut unquoted = String::new();
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                        unquoted.push('`');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = sql[i..].chars().next().unwrap();
                unquoted.push(ch);
                i += ch.len_utf8();
            }
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
                if unquoted.eq_ignore_ascii_case("api_key")
                    || unquoted.eq_ignore_ascii_case("password")
                    || unquoted.eq_ignore_ascii_case("secret")
                    || unquoted.eq_ignore_ascii_case("token")
                    || unquoted.eq_ignore_ascii_case("webhook")
                {
                    redact_next = true;
                }
            }
            continue;
        }
        // Handle single-quoted `'...'` OR double-quoted `"..."` SQL literals
        if b == b'\'' || b == b'"' {
            let quote = b;
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == quote {
                    if i + 1 < bytes.len() && bytes[i + 1] == quote {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            if redact_next {
                out.push_str("'***REDACTED***'");
                redact_next = false;
            } else {
                out.push_str(&sql[start..i]);
            }
            continue;
        }
        // Handle identifier / keyword tokens (match SQL lexer: alphanumeric + '_' ONLY, NOT '-'
        // so `API_KEY--comment\n'secret'` splits `API_KEY` cleanly from `--comment`!)
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &sql[start..i];
            if redact_next {
                out.push_str("***REDACTED***");
                redact_next = false;
            } else {
                out.push_str(tok);
                if tok.eq_ignore_ascii_case("api_key")
                    || tok.eq_ignore_ascii_case("password")
                    || tok.eq_ignore_ascii_case("secret")
                    || tok.eq_ignore_ascii_case("token")
                    || tok.eq_ignore_ascii_case("webhook")
                {
                    redact_next = true;
                }
            }
            continue;
        }
        // Whitespace and '=' keep `redact_next` armed until the literal arrives; any other punctuation disarms it.
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        if !ch.is_ascii_whitespace() && ch != '=' {
            redact_next = false;
        }
        i += ch.len_utf8();
    }
    out
}

/// Public SQL secret redactor for safe SIEM audit logging.
pub fn redact_sql_for_audit(sql: &str) -> String {
    redact_sql_secrets(sql)
}

/// Derive canonical tenant isolation scope keys `(scopes, unscoped_single_tenant)` for an RBAC role.
fn derive_role_tenant_scopes(
    role_name: &str,
    is_admin: bool,
    all_policies: &[RlsPolicy],
) -> (Vec<String>, bool) {
    if is_admin {
        return (vec!["scope:admin".into()], false);
    }
    let mut role_preds: BTreeSet<String> = BTreeSet::new();
    for p in all_policies {
        if p.role_name.eq_ignore_ascii_case(role_name) {
            role_preds.insert(format!(
                "{}={}",
                p.filter_column.trim().to_ascii_lowercase(),
                p.filter_value
            ));
        }
    }
    if !role_preds.is_empty() {
        let joined = role_preds.into_iter().collect::<Vec<_>>().join("&");
        return (vec![format!("rls:{joined}")], false);
    }
    let role_key = format!("role:{}", role_name.trim().to_ascii_lowercase());
    if all_policies.is_empty() {
        // Single-tenant deployment (zero RLS policies): unscoped reader/writer share global blob namespace.
        (vec!["*".into(), role_key], true)
    } else {
        // Multi-tenant deployment (RLS policies active): isolate non-policy role by its own role scope.
        (vec![role_key], false)
    }
}

fn sanitize_oidc_role_ident(raw: &str) -> String {
    let mut out: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    if out.is_empty() {
        out = "reader".into();
    }
    out
}

fn extract_simple_col_eq_str(expr: &crate::query::ast::Expr, target_col: &str) -> Option<String> {
    use crate::query::ast::{BinOp, Expr, Literal};
    if let Expr::Binary {
        left,
        op: BinOp::Eq,
        right,
    } = expr
    {
        match (left.as_ref(), right.as_ref()) {
            (Expr::Column(c), Expr::Literal(Literal::Str(s)))
            | (Expr::Literal(Literal::Str(s)), Expr::Column(c))
                if c.eq_ignore_ascii_case(target_col) =>
            {
                return Some(s.clone());
            }
            _ => {}
        }
    }
    None
}

/// O(1) `.tdv` Roaring Deletion Vector soft-delete by `user_id` across all local immutable
/// `.tseg` segments (drops 100%-deleted segments directly; rewrites remote cold segments).
/// Returns `(segments_rewritten_or_dropped, rows_deleted)`.
fn soft_delete_user_segments_inner<F: Fn(u64) -> bool>(
    db: &mut DbInner,
    user_id: &str,
    is_pinned: F,
) -> Result<(usize, usize)> {
    use crate::storage::columnar_seg::ColMask;

    let mut local_actions: Vec<(u64, Vec<u32>, bool)> = Vec::new();
    let mut cold_ids: HashSet<u64> = HashSet::new();
    let mut cm = ColMask::default();
    cm.add(ColMask::USER);

    for seg in &db.columnar.segments {
        let n = seg.zonemap.row_count as usize;
        let live_before = seg.live_row_count();
        if n == 0 || live_before == 0 || !seg.zonemap.may_match_user(user_id) {
            continue;
        }
        if seg.is_cold_remote() {
            cold_ids.insert(seg.zonemap.segment_id);
            continue;
        }
        let proj = seg.read_projected_columns(cm)?;
        let Some(ref users) = proj.user_ids else {
            continue;
        };
        let mut matching: Vec<u32> = Vec::new();
        for i in 0..n {
            if seg.is_row_deleted(i) {
                continue;
            }
            if users.get(i) == user_id {
                matching.push(i as u32);
            }
        }
        if !matching.is_empty() {
            let drop_all = (matching.len() as u64) >= live_before;
            local_actions.push((seg.zonemap.segment_id, matching, drop_all));
        }
    }

    let mut segs_rewritten = 0usize;
    let mut rows_removed = 0usize;
    for (seg_id, rows, drop_all) in local_actions {
        if drop_all && !is_pinned(seg_id) {
            let live = db
                .columnar
                .segments
                .iter()
                .find(|s| s.zonemap.segment_id == seg_id)
                .map_or(0, |s| s.live_row_count() as usize);
            db.columnar.remove_segment_by_id(seg_id)?;
            db.tier_manager.records.remove(&seg_id);
            segs_rewritten += 1;
            rows_removed += live;
        } else {
            let newly = db.columnar.soft_delete_rows_in_segment(seg_id, &rows)?;
            rows_removed += newly as usize;
        }
    }

    if !cold_ids.is_empty() {
        let (cr, cd) = db.columnar.purge_matching_pruned(
            |zm| cold_ids.contains(&zm.segment_id),
            |s| s.user_id == user_id,
        )?;
        segs_rewritten += cr;
        rows_removed += cd;
    }

    Ok((segs_rewritten, rows_removed))
}

/// O(1) `.tdv` Roaring Deletion Vector soft-delete by `trace_id` set across all local immutable
/// `.tseg` segments (drops 100%-deleted unpinned segments directly; preserves CoW-pinned `.tseg`
/// via `.tdv`; rewrites remote cold segments).
/// Returns `(segments_rewritten_or_dropped, rows_deleted)`.
fn soft_delete_traces_segments_inner<F: Fn(u64) -> bool>(
    db: &mut DbInner,
    target_set: &HashSet<TraceId>,
    is_pinned: F,
) -> Result<(usize, usize)> {
    use crate::storage::columnar_seg::ColMask;

    let mut local_actions: Vec<(u64, Vec<u32>, bool)> = Vec::new();
    let mut cold_ids: HashSet<u64> = HashSet::new();
    let mut cm = ColMask::default();
    cm.add(ColMask::TRACE_ID);

    for seg in &db.columnar.segments {
        let n = seg.zonemap.row_count as usize;
        let live_before = seg.live_row_count();
        if n == 0
            || live_before == 0
            || !target_set.iter().any(|t| seg.zonemap.may_match_trace(t))
        {
            continue;
        }
        if seg.is_cold_remote() {
            cold_ids.insert(seg.zonemap.segment_id);
            continue;
        }
        let proj = seg.read_projected_columns(cm)?;
        let Some(ref tids) = proj.trace_ids else {
            continue;
        };
        let mut matching: Vec<u32> = Vec::new();
        for (i, tid) in tids.iter().enumerate().take(n) {
            if seg.is_row_deleted(i) {
                continue;
            }
            if target_set.contains(tid) {
                matching.push(i as u32);
            }
        }
        if !matching.is_empty() {
            let drop_all = (matching.len() as u64) >= live_before;
            local_actions.push((seg.zonemap.segment_id, matching, drop_all));
        }
    }

    let mut segs_rewritten = 0usize;
    let mut rows_removed = 0usize;
    for (seg_id, rows, drop_all) in local_actions {
        if drop_all && !is_pinned(seg_id) {
            let live = db
                .columnar
                .segments
                .iter()
                .find(|s| s.zonemap.segment_id == seg_id)
                .map_or(0, |s| s.live_row_count() as usize);
            db.columnar.remove_segment_by_id(seg_id)?;
            db.tier_manager.records.remove(&seg_id);
            segs_rewritten += 1;
            rows_removed += live;
        } else {
            let newly = db.columnar.soft_delete_rows_in_segment(seg_id, &rows)?;
            rows_removed += newly as usize;
        }
    }

    if !cold_ids.is_empty() {
        let (cr, cd) = db.columnar.purge_matching_pruned(
            |zm| cold_ids.contains(&zm.segment_id),
            |s| target_set.contains(&s.trace_id),
        )?;
        segs_rewritten += cr;
        rows_removed += cd;
    }

    Ok((segs_rewritten, rows_removed))
}

/// Retain only live rows matching bitmask `live_mask` inside an `AnalyticalProjection` (Audit #13).
fn filter_analytical_projection_by_mask(proj: &mut AnalyticalProjection, live_mask: &[u64]) {
    #[inline]
    fn retain_by_mask<T>(v: &mut Vec<T>, mask: &[u64]) {
        let mut idx = 0usize;
        v.retain(|_| {
            let keep = (mask[idx >> 6] & (1u64 << (idx & 63))) != 0;
            idx += 1;
            keep
        });
    }
    retain_by_mask(&mut proj.trace_ids, live_mask);
    retain_by_mask(&mut proj.span_ids, live_mask);
    retain_by_mask(&mut proj.names, live_mask);
    retain_by_mask(&mut proj.user_ids, live_mask);
    retain_by_mask(&mut proj.conversation_ids, live_mask);
    retain_by_mask(&mut proj.session_ids, live_mask);
    retain_by_mask(&mut proj.generation_ids, live_mask);
    retain_by_mask(&mut proj.embodiment_ids, live_mask);
    retain_by_mask(&mut proj.models, live_mask);
    retain_by_mask(&mut proj.providers, live_mask);
    retain_by_mask(&mut proj.agents, live_mask);
    retain_by_mask(&mut proj.tools, live_mask);
    retain_by_mask(&mut proj.experiments, live_mask);
    retain_by_mask(&mut proj.kinds, live_mask);
    retain_by_mask(&mut proj.statuses, live_mask);
    retain_by_mask(&mut proj.start_ns, live_mask);
    retain_by_mask(&mut proj.duration_ns, live_mask);
    retain_by_mask(&mut proj.input_tokens, live_mask);
    retain_by_mask(&mut proj.output_tokens, live_mask);
    retain_by_mask(&mut proj.cache_read_tokens, live_mask);
    retain_by_mask(&mut proj.cost_usd, live_mask);
    retain_by_mask(&mut proj.step_indices, live_mask);
}

/// Physically reclaim `.tdv` soft-deleted rows for local segments satisfying `predicate`,
/// registering fresh live-only segments in `db.tier_manager` and dropping 0-live segments.
fn reclaim_tdv_segments_matching<F>(db: &mut DbInner, predicate: F) -> Result<usize>
where
    F: Fn(&crate::storage::columnar_seg::ColumnarSegment) -> bool,
{
    let targets: Vec<Arc<crate::storage::columnar_seg::ColumnarSegment>> = db
        .columnar
        .segments
        .iter()
        .filter(|s| !s.is_cold_remote() && s.deleted_row_count() > 0 && predicate(s))
        .cloned()
        .collect();
    if targets.is_empty() {
        return Ok(0);
    }

    let mut reclaimed = 0usize;
    for seg in targets {
        let old_id = seg.zonemap.segment_id;
        let old_tier = db.tier_manager.records.get(&old_id).map(|r| r.tier);
        let min_lsn = seg.zonemap.min_lsn;
        let max_lsn = seg.zonemap.max_lsn;
        let live_spans = seg.read_all_spans()?;
        // Crash-safe ordering: write the clean compacted segment FIRST before removing the old one!
        if !live_spans.is_empty() {
            let new_seg = db.columnar.flush_spans_with_merkle(
                &live_spans,
                min_lsn,
                max_lsn,
                Some(&db.merkle),
            )?;
            let new_id = new_seg.zonemap.segment_id;
            let fname = new_seg
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("seg.tseg")
                .to_string();
            db.tier_manager.register_hot_segment(
                new_id,
                fname,
                new_seg.zonemap.min_start_ns,
                new_seg.zonemap.max_start_ns,
                new_seg.file_size_bytes,
                new_seg.zonemap.row_count,
            );
            if let Some(prev_tier) = old_tier
                && let Some(rec) = db.tier_manager.records.get_mut(&new_id)
            {
                rec.tier = prev_tier;
            }
        }
        // Drop our local Arc clone BEFORE `remove_segment_by_id` so `mark_unlink_on_drop()` unlinks
        // both the old `.tseg` and old `.tdv` immediately on drop!
        drop(seg);
        db.columnar.remove_segment_by_id(old_id)?;
        db.tier_manager.records.remove(&old_id);
        reclaimed += 1;
    }
    Ok(reclaimed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScoreSource;
    use crate::memory::MemoryTier;

    fn make_test_span(trace_id: TraceId, user_id: &str, idx: u64) -> Span {
        let start_ns = 1_700_000_000_000_000_000 + idx * 1_000;
        Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: format!("op_{idx}"),
            kind: SpanKind::Llm,
            user_id: user_id.to_string(),
            start_ns,
            end_ns: start_ns + 500,
            status: SpanStatus::Ok,
            ..Span::default()
        }
    }

    #[test]
    fn test_p0_1_bg_auto_flush_flushes_eval_lsm_before_wal_prune() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_p0_1_bg_eval_lsm_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let score_tid = TraceId::new_random();
        {
            let mut cfg = DbConfig::new(&dir);
            cfg.span_memtable_flush_rows = 1_024;
            let db = TrajectDb::open(cfg).unwrap();

            // Write RBAC role, eval score, and cognitive memory into `eval_lsm` + WAL WITHOUT calling `flush()`.
            db.create_role(RoleDef {
                role_name: "analyst_p0_1".to_string(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::new(),
                api_key: None,
                created_ns: 1_700_000_000_000_000_000,
            })
            .unwrap();
            db.put_score(EvalScore {
                score_id: "score_p0_1".to_string(),
                trace_id: score_tid,
                span_id: None,
                name: "accuracy".to_string(),
                value_num: Some(0.99),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::UnitTest,
                evaluator_version: "v1".to_string(),
                rationale: "bg flush durability check".to_string(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_000_000_001,
                version_ns: 1_700_000_000_000_000_001,
            })
            .unwrap();
            db.put_memory(MemoryRecord {
                memory_id: "mem_p0_1".to_string(),
                tier: MemoryTier::Episodic,
                agent_name: "agent-a".to_string(),
                user_id: "user-p0-1".to_string(),
                conversation_id: "conv-1".to_string(),
                content: "critical memory must survive bg wal prune".to_string(),
                edges: Vec::new(),
                confidence: 0.95,
                salience: 0.9,
                valid_from_ns: 1_700_000_000_000_000_000,
                valid_until_ns: None,
                recorded_ns: 1_700_000_000_000_000_002,
                superseded_by: None,
                source_trace_id: Some(score_tid),
                source_span_id: None,
                tags: Vec::new(),
                attributes: BTreeMap::new(),
            })
            .unwrap();

            // Ingest 1,024 spans to trigger the background auto-flush + WAL pruning path (`use_bg_flush == true`).
            let spans: Vec<Span> = (0..1_024u64)
                .map(|i| make_test_span(TraceId::new_random(), "u_bg", i))
                .collect();
            db.ingest_spans(spans).unwrap();
            db.wait_bg_flush_done().unwrap();

            // Confirm the background flush committed a columnar segment, flushed `eval_lsm` to
            // `.tsst` on disk, AND pruned the pre-flush active WAL segment!
            {
                let inner = db.inner.read().unwrap();
                assert!(
                    inner.columnar.flushed_lsn >= 1_024,
                    "background flush must have committed columnar segment"
                );
                let active_wal_files: Vec<String> = fs::read_dir(dir.join("wal"))
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                assert!(
                    !active_wal_files.iter().any(|n| n.contains("000001")),
                    "background flush must have pruned active WAL segment 1, remaining: {active_wal_files:?}"
                );
                let lsm_sst_count = fs::read_dir(dir.join("eval_lsm"))
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tsst"))
                    .count();
                assert!(
                    lsm_sst_count >= 1,
                    "background auto-flush must flush eval_lsm SSTs before capturing target_lsn"
                );
            }
            // Drop WITHOUT calling explicit `db.flush()` (simulates crash/restart right after bg WAL prune).
        }

        // Reopen from disk and verify RBAC role, eval score, and memory all survived!
        let mut cfg2 = DbConfig::new(&dir);
        cfg2.span_memtable_flush_rows = 1_024;
        let db2 = TrajectDb::open(cfg2).unwrap();
        let roles = db2.list_roles().unwrap();
        assert!(
            roles.iter().any(|r| r.role_name == "analyst_p0_1"),
            "RBAC role must survive background auto-flush WAL pruning"
        );
        let scores = db2.inner.read().unwrap().eval_lsm.scores_for_trace(&score_tid).unwrap();
        assert_eq!(scores.len(), 1, "eval score must survive background auto-flush WAL pruning");
        assert_eq!(scores[0].score_id, "score_p0_1");
        let memories = db2.inner.read().unwrap().eval_lsm.all_memories().unwrap();
        assert!(
            memories.iter().any(|m| m.memory_id == "mem_p0_1"),
            "memory record must survive background auto-flush WAL pruning"
        );

        drop(db2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_p0_2_quiesce_bg_flush_and_lock_write_waits_for_inflight_bg_flush() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_p0_2_quiesce_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);

        let db = Arc::new(TrajectDb::open(DbConfig::new(&dir)).unwrap());

        // Seed memtable and drain into `flushing`, marking `bg_flush_state.in_flight = true`
        // to simulate an active background flush racing with a delete/flush caller.
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_test_span(tid, "alice", 1)])
            .unwrap();
        {
            let inner = db.inner.write().unwrap();
            let mut st = db.bg_flush_state.0.lock().unwrap();
            st.in_flight = true;
            let drained = inner.span_memtable.drain_for_flush();
            assert!(drained.is_some());
            assert!(!inner.span_memtable.flushing_is_empty());
        }

        let db_bg = Arc::clone(&db);
        let done_flag = Arc::new(AtomicBool::new(false));
        let done_bg = Arc::clone(&done_flag);
        let bg_handle = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(40));
            {
                let inner = db_bg.inner.write().unwrap();
                inner.span_memtable.clear_flushing();
            }
            done_bg.store(true, Ordering::Release);
            let mut st = db_bg.bg_flush_state.0.lock().unwrap();
            st.in_flight = false;
            db_bg.bg_flush_state.1.notify_all();
        });

        let (_fg, inner_guard) = db.quiesce_bg_flush_and_lock_write().unwrap();
        assert!(
            done_flag.load(Ordering::Acquire),
            "quiesce_bg_flush_and_lock_write must not return before bg flush clears flushing"
        );
        assert!(inner_guard.span_memtable.flushing_is_empty());
        assert!(!db.bg_flush_state.0.lock().unwrap().in_flight);
        drop(inner_guard);
        drop(_fg);
        bg_handle.join().unwrap();

        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}
