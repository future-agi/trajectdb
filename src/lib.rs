//! TrajectDB — Pure-Rust database engineered from scratch
//! for AI Agent Telemetry, Prefix-Deduplicated Trajectories, Evals, Datasets, Replay,
//! and ultra-compact zero-dependency Edge/Mobile/WASM Local-AI deployments.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(feature = "full")]
pub mod cluster;
pub mod codec;
pub mod crypto;
pub mod edge;
pub mod edge_abi;
pub mod edge_compaction;
pub mod edge_flight_recorder;
#[cfg(feature = "full")]
pub mod engine;
pub mod error;
#[cfg(feature = "full")]
pub mod eval;
#[cfg(feature = "full")]
pub mod fault_hooks;
#[cfg(feature = "full")]
pub mod ffi;
#[cfg(feature = "full")]
pub mod ingest;
#[cfg(feature = "full")]
pub mod memory;
#[cfg(feature = "full")]
pub mod model;
#[cfg(feature = "full")]
pub mod multimodal;
#[cfg(feature = "full")]
pub mod query;
#[cfg(feature = "full")]
pub mod rl;
#[cfg(feature = "full")]
pub mod robotics;
#[cfg(feature = "full")]
pub mod security;
#[cfg(feature = "full")]
pub mod server;
#[cfg(feature = "full")]
pub mod storage;
#[cfg(feature = "full")]
pub mod streaming;

pub use edge::{
    EdgeCacheBustCliff, EdgeDedupStats, EdgeDistanceMetric, EdgeIngestResult, EdgeKvCacheStats,
    EdgeLoopFinding, EdgeMemory, EdgeMemoryEdge, EdgeMemoryHit, EdgeMemoryNeighbor,
    EdgeQueryResult, EdgeSearchHit, EdgeSensorFrame, EdgeSpan, EdgeSpanMeta, EdgeStats,
    TrajectEdgeDb,
};
pub use error::{DbError, Result};

#[cfg(feature = "full")]
pub use cluster::coordinator::{
    spawn_coordinator, spawn_coordinator_tls, spawn_coordinator_with_config, CoordinatorConfig,
    CoordinatorHandle,
};
#[cfg(feature = "full")]
pub use cluster::ddsketch::DdSketch;
#[cfg(feature = "full")]
pub use cluster::raft::{InstallSnapshotReq, InstallSnapshotResp, RaftClusterGroup, RaftNode, RaftRole};
#[cfg(feature = "full")]
pub use cluster::raft_net::{
    ClusterCatalogCommand, ClusterCatalogStateMachine, NetworkedRaftNode, RaftNetConfig,
};
#[cfg(feature = "full")]
pub use cluster::sharding::ConsistentHashRing;
#[cfg(feature = "full")]
pub use engine::{DbConfig, DbStats, HybridSearchHit, TrajectDb};
#[cfg(feature = "full")]
pub use memory::{MemoryEdge, MemoryRecord, MemoryTier};
#[cfg(feature = "full")]
pub use model::eval::{DatasetItem, DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint, ScoreSource, ToolCassette};
#[cfg(feature = "full")]
pub use model::ids::{Hash256, SpanId, TraceId};
#[cfg(feature = "full")]
pub use model::rl::{DpoPair, GrpoGroup, PolicyGeneration, RlSignal};
#[cfg(feature = "full")]
pub use model::span::{ChatMessage, Span, SpanEvent, SpanKind, SpanStatus, ToolCall};
#[cfg(feature = "full")]
pub use multimodal::{
    ChunkEncoding, ComputerAction, ComputerActionType, MediaAsset, MediaChunkRef, MediaModality,
    MediaTrack, PcmAnalysis, TimelineEvent, VoiceDiagnosticsReport, VoicePipelineArch,
    VoiceSession, VoiceSpeaker, VoiceTurn, WordTimestamp,
};
#[cfg(feature = "full")]
pub use query::executor::QueryResult;
#[cfg(feature = "full")]
pub use robotics::{PlanGraph, PlanStep, SensorFrame};
#[cfg(feature = "full")]
pub use security::{GrantedRole, RlsPolicy, RoleDef};
#[cfg(feature = "full")]
pub use crypto::aead::KeyRing;
#[cfg(feature = "full")]
pub use crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
#[cfg(feature = "full")]
pub use server::http::{
    serve_blocking, serve_blocking_tls, spawn_server, spawn_server_tls, spawn_server_with_config,
    HttpServerConfig, ServerHandle,
};
#[cfg(feature = "full")]
pub use server::pgwire::{
    spawn_pgwire_server, spawn_pgwire_server_tls, spawn_pgwire_server_with_config, PgAuthMode,
    PgWireConfig, PgWireHandle,
};
#[cfg(feature = "full")]
pub use storage::backup::{BackupReport, MaterializedView, QueryLogEntry};
#[cfg(feature = "full")]
pub use storage::bundle::{pack_dir_to_tdb, unpack_tdb_to_dir, BundleStats};
#[cfg(feature = "full")]
pub use storage::ivf_vector::{
    IdPrefilter, IvfBuildConfig, IvfIndexSummary, IvfSearchStats, IvfVectorIndex, IvfVectorItem,
};
#[cfg(feature = "full")]
pub use storage::block_cache::{BlockCacheStats, CachedObjectStore, LruBlockCache};
#[cfg(feature = "full")]
pub use storage::compactor::{
    CompactionReport, CompactorDaemonHandle, ManifestCatalog, ManifestEvalSstEntry,
    ManifestSegmentEntry, ObjectStoreManifest, StatelessCompactor,
};
#[cfg(feature = "full")]
pub use storage::relations::{ColumnDef, ColumnStat, SecondaryIndexDef, UserTable};

#[cfg(all(doctest, feature = "full"))]
#[doc = include_str!("../docs/guides/postgresql-cdc.md")]
pub mod _doctest_postgresql_cdc_guide {}
#[cfg(feature = "full")]
pub use storage::scrubber::ScrubReport;
#[cfg(feature = "full")]
pub use storage::tiering::{RetentionPolicy, SegmentTierRecord, StorageTier, TapeArchiveReport};
#[cfg(feature = "full")]
pub use storage::wal::SyncMode;
#[cfg(feature = "full")]
pub use streaming::{StreamEvent, TriggerDef};
