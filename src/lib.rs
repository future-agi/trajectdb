//! TrajectDB — Zero-dependency pure-Rust database engineered from scratch
//! for AI Agent Telemetry, Prefix-Deduplicated Trajectories, Evals, Datasets, and Replay.

pub mod cluster;
pub mod codec;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod eval;
pub mod ingest;
pub mod memory;
pub mod model;
pub mod multimodal;
pub mod query;
pub mod rl;
pub mod robotics;
pub mod security;
pub mod server;
pub mod storage;
pub mod streaming;

pub use cluster::coordinator::{
    spawn_coordinator, spawn_coordinator_tls, spawn_coordinator_with_config, CoordinatorConfig,
    CoordinatorHandle,
};
pub use cluster::ddsketch::DdSketch;
pub use cluster::raft::{InstallSnapshotReq, InstallSnapshotResp, RaftClusterGroup, RaftNode, RaftRole};
pub use cluster::raft_net::{
    ClusterCatalogCommand, ClusterCatalogStateMachine, NetworkedRaftNode, RaftNetConfig,
};
pub use cluster::sharding::ConsistentHashRing;
pub use engine::{DbConfig, DbStats, HybridSearchHit, TrajectDb};
pub use error::{DbError, Result};
pub use memory::{MemoryEdge, MemoryRecord, MemoryTier};
pub use model::eval::{DatasetItem, DatasetSnapshot, EvalScore, Experiment, ReplayCheckpoint, ScoreSource, ToolCassette};
pub use model::ids::{Hash256, SpanId, TraceId};
pub use model::rl::{DpoPair, GrpoGroup, PolicyGeneration, RlSignal};
pub use model::span::{ChatMessage, Span, SpanEvent, SpanKind, SpanStatus, ToolCall};
pub use multimodal::{
    ChunkEncoding, ComputerAction, ComputerActionType, MediaAsset, MediaChunkRef, MediaModality,
    MediaTrack, PcmAnalysis, TimelineEvent, VoiceDiagnosticsReport, VoicePipelineArch,
    VoiceSession, VoiceSpeaker, VoiceTurn, WordTimestamp,
};
pub use query::executor::QueryResult;
pub use robotics::{PlanGraph, PlanStep, SensorFrame};
pub use security::{RlsPolicy, RoleDef};
pub use crypto::aead::KeyRing;
pub use crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
pub use server::http::{
    serve_blocking, serve_blocking_tls, spawn_server, spawn_server_tls, spawn_server_with_config,
    HttpServerConfig, ServerHandle,
};
pub use server::pgwire::{
    spawn_pgwire_server, spawn_pgwire_server_tls, spawn_pgwire_server_with_config, PgAuthMode,
    PgWireConfig, PgWireHandle,
};
pub use storage::backup::{BackupReport, MaterializedView, QueryLogEntry};
pub use storage::block_cache::{BlockCacheStats, CachedObjectStore, LruBlockCache};
pub use storage::compactor::{
    CompactionReport, CompactorDaemonHandle, ManifestCatalog, ManifestEvalSstEntry,
    ManifestSegmentEntry, ObjectStoreManifest, StatelessCompactor,
};
pub use storage::relations::{ColumnDef, ColumnStat, SecondaryIndexDef, UserTable};
pub use storage::scrubber::ScrubReport;
pub use storage::tiering::{RetentionPolicy, SegmentTierRecord, StorageTier, TapeArchiveReport};
pub use storage::wal::SyncMode;
pub use streaming::{StreamEvent, TriggerDef};
