//! Abstract Syntax Tree for SQL + ATQL (Agent Trajectory Query Language).

use crate::query::compaction::RehydrateMode;
use crate::storage::branching::MergeConflictPolicy;
use crate::storage::custom_tables::ColumnEncryption;
use crate::storage::iceberg_catalog::IcebergReadTarget;
use crate::storage::relations::ColumnDef;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOpKind {
    Union,
    UnionAll,
    Intersect,
    Except,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinKind {
    Inner,
    Left,
    Right,
    Full,
    Cross,
    LeftSemi,
    LeftAnti,
    RightSemi,
    RightAnti,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CteDef {
    pub name: String,
    pub query: SelectStmt,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JoinClause {
    pub kind: JoinKind,
    /// ClickHouse `ANY` join strictness: emit at most one match per outer row (first match).
    pub any_strictness: bool,
    pub table: TableRef,
    pub table_raw_name: Option<String>,
    pub final_modifier: bool,
    pub alias: Option<String>,
    /// Optional Apache Iceberg v2 time-travel selector on the joined table (`AS OF SNAPSHOT|VERSION|TIMESTAMP`).
    pub time_travel: Option<IcebergReadTarget>,
    pub on: Option<Expr>,
}

/// ClickHouse `[LEFT] ARRAY JOIN <expr> [AS <alias>]` row-expansion clause.
#[derive(Debug, Clone, PartialEq)]
pub struct ArrayJoinClause {
    pub expr: Expr,
    pub alias: Option<String>,
    pub left: bool,
}

/// Column definition for ClickHouse `CREATE TABLE` / `CREATE DICTIONARY` DDL.
#[derive(Debug, Clone, PartialEq)]
pub struct ClickHouseColSpec {
    pub name: String,
    pub ch_type: String,
    pub default_expr: Option<Expr>,
    pub materialized_expr: Option<Expr>,
    pub alias_expr: Option<Expr>,
    pub codec: Option<String>,
    pub comment: Option<String>,
    pub ttl: Option<String>,
    pub encryption: Option<ColumnEncryption>,
}

/// Secondary skipping index definition (`INDEX <name> <expr> TYPE <type> GRANULARITY <n>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickHouseIndexSpec {
    pub name: String,
    pub expr: String,
    pub index_type: String,
    pub granularity: u32,
}

/// Table projection definition (`PROJECTION <name> (SELECT ...)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickHouseProjectionSpec {
    pub name: String,
    pub query: String,
}

/// ClickHouse `ENGINE = ...` specification parsed from `CREATE TABLE` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClickHouseTableEngineSpec {
    MergeTree,
    ReplacingMergeTree {
        version_col: Option<String>,
        is_deleted_col: Option<String>,
    },
    AggregatingMergeTree,
    SummingMergeTree {
        cols: Vec<String>,
    },
    CollapsingMergeTree {
        sign_col: String,
    },
    VersionedCollapsingMergeTree {
        sign_col: String,
        version_col: String,
    },
}

/// Target object kind for `SHOW CREATE [TABLE | VIEW | DICTIONARY] <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowCreateKind {
    Table,
    View,
    Dictionary,
}

/// Administrative `SYSTEM ...` subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemCommand {
    FlushLogs,
    StopMerges { table: Option<String> },
    StartMerges { table: Option<String> },
    ReloadDictionaries,
    Compact { table: Option<String> },
    DropMarkCache,
    SyncReplica { table: Option<String> },
}

/// ClickHouse `SOURCE(...)` specification parsed from `CREATE DICTIONARY` DDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClickHouseDictSourceSpec {
    Inline,
    Table(String),
    JsonFile(String),
}

/// Column positioning specifier for `ALTER TABLE ... ADD COLUMN ... [FIRST | AFTER <col>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlterColumnPosition {
    End,
    First,
    After(String),
}

/// Individual action inside an `ALTER TABLE <name> <action> [, <action> ...]` statement.
#[derive(Debug, Clone, PartialEq)]
pub enum AlterTableAction {
    AddColumn {
        if_not_exists: bool,
        column: ClickHouseColSpec,
        primary_key: bool,
        not_null: bool,
        position: AlterColumnPosition,
    },
    DropColumn {
        if_exists: bool,
        name: String,
    },
    ModifyColumn {
        if_exists: bool,
        name: String,
        ch_type: String,
        default_expr: Option<Expr>,
        materialized_expr: Option<Expr>,
        alias_expr: Option<Expr>,
        codec: Option<String>,
        comment: Option<String>,
        ttl: Option<String>,
    },
    RenameColumn {
        if_exists: bool,
        old_name: String,
        new_name: String,
    },
    ClearColumn {
        if_exists: bool,
        name: String,
    },
    AddIndex {
        if_not_exists: bool,
        index: ClickHouseIndexSpec,
    },
    DropIndex {
        if_exists: bool,
        name: String,
    },
    MaterializeIndex {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ClearIndex {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    AddProjection {
        if_not_exists: bool,
        projection: ClickHouseProjectionSpec,
    },
    DropProjection {
        if_exists: bool,
        name: String,
    },
    MaterializeProjection {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ClearProjection {
        if_exists: bool,
        name: String,
        partition: Option<String>,
    },
    ModifyTtl {
        ttl: String,
    },
    RemoveTtl,
    ModifySetting {
        settings: Vec<(String, String)>,
    },
    ModifyComment {
        comment: String,
    },
    Update {
        assignments: Vec<(String, Expr)>,
        where_clause: Expr,
    },
    DeleteWhere {
        where_clause: Expr,
    },
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum Statement {
    Select(SelectStmt),
    SetOp {
        left: Box<Statement>,
        op: SetOpKind,
        right: Box<Statement>,
    },
    BeginTx,
    CommitTx,
    RollbackTx,
    Savepoint {
        name: String,
    },
    RollbackToSavepoint {
        name: String,
    },
    CreateTable {
        name: String,
        columns: Vec<ColumnDef>,
    },
    CreateCustomTable {
        database: Option<String>,
        name: String,
        if_not_exists: bool,
        columns: Vec<ClickHouseColSpec>,
        engine: ClickHouseTableEngineSpec,
        partition_by: Option<String>,
        primary_key: Vec<String>,
        order_by: Vec<String>,
        ttl: Option<String>,
        settings: Vec<(String, String)>,
        comment: Option<String>,
        indexes: Vec<ClickHouseIndexSpec>,
        projections: Vec<ClickHouseProjectionSpec>,
        allow_extra_columns: Option<bool>,
    },
    AlterTable {
        table: String,
        actions: Vec<AlterTableAction>,
    },
    RenameTable {
        old_name: String,
        new_name: String,
    },
    TruncateTable {
        name: String,
        if_exists: bool,
    },
    DropTable {
        name: String,
        if_exists: bool,
    },
    InsertInto {
        table: String,
        columns: Vec<String>,
        values: Vec<Vec<Expr>>,
    },
    UpdateTable {
        table: String,
        assignments: Vec<(String, Expr)>,
        where_clause: Option<Expr>,
    },
    DeleteFrom {
        table: String,
        where_clause: Option<Expr>,
    },
    CreateIndex {
        index_name: String,
        table_name: String,
        column_name: String,
        index_kind: String,
    },
    DropIndex {
        index_name: String,
    },
    ShowIndexes,
    AnalyzeTable {
        table_name: String,
    },
    CreateRole {
        role_name: String,
        is_superuser: bool,
        can_write: bool,
        api_key: Option<String>,
    },
    DropRole {
        role_name: String,
    },
    GrantRole {
        role_name: String,
        table: String,
        can_write: bool,
    },
    ShowRoles,
    SetRole {
        role_name: Option<String>,
    },
    CreatePolicy {
        policy_name: String,
        table_name: String,
        role_name: String,
        filter_column: String,
        filter_value: String,
    },
    DropPolicy {
        policy_name: String,
    },
    ShowPolicies,
    CreateEncryptionKey {
        name: String,
        cipher: Option<String>,
        secret: Option<String>,
    },
    RotateEncryptionKey {
        name: String,
        secret: Option<String>,
    },
    ShredEncryptionKey {
        name: String,
        if_exists: bool,
    },
    ShowEncryptionKeys,
    ShowEncryptionStatus,
    PrepareStmt {
        name: String,
        sql_template: String,
    },
    ExecutePrepared {
        name: String,
        params: Vec<String>,
    },
    DeallocatePrepared {
        name: String,
    },
    CopyTo {
        table: String,
        path: String,
        format: String,
    },
    CopyFrom {
        table: String,
        path: String,
        format: String,
    },
    Notify {
        channel: String,
        payload: String,
    },
    Listen {
        channel: String,
        limit: usize,
    },
    CreateTrigger {
        trigger_name: String,
        table_name: String,
        field_name: String,
        expected_value: String,
        notify_channel: String,
    },
    DropTrigger {
        trigger_name: String,
    },
    ShowTriggers,
    RestorePitr {
        source_dir: String,
        target_dir: String,
        target_lsn: u64,
    },
    ShowTree {
        trace_id: String,
    },
    ShowLineage,
    ShowTimeline {
        trace_id: String,
    },
    ShowTables,
    ShowViews,
    ShowTiers,
    ShowQueries {
        limit: usize,
    },
    DescribeTable {
        table: String,
    },
    CreateView {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        query_sql: String,
    },
    CreateMaterializedView {
        name: String,
        query_sql: String,
    },
    CreateClickHouseMv {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        target_table: Option<String>,
        order_by: Vec<String>,
        populate: bool,
        select: Box<SelectStmt>,
    },
    RefreshMaterializedView {
        name: String,
    },
    DropMaterializedView {
        name: String,
        if_exists: bool,
    },
    CreateDictionary {
        name: String,
        or_replace: bool,
        if_not_exists: bool,
        columns: Vec<ClickHouseColSpec>,
        primary_keys: Vec<String>,
        source: ClickHouseDictSourceSpec,
        layout: String,
        lifetime_secs: u64,
    },
    DropDictionary {
        name: String,
        if_exists: bool,
    },
    ReloadDictionary {
        name: String,
    },
    ShowDictionaries,
    ArchiveToTape {
        tape_path: String,
        before_ns: Option<u64>,
        offload: bool,
    },
    RestoreFromTape {
        tape_path: String,
    },
    ApplyRetention,
    BackupTo {
        dir: String,
    },
    DeleteUser {
        user_id: String,
    },
    PurgeTrace {
        trace_id: String,
    },
    Vacuum,
    VacuumTable {
        table: String,
    },
    OptimizeTable {
        table: String,
        final_modifier: bool,
        deduplicate: bool,
    },
    CheckTable {
        table: String,
    },
    ShowCreate {
        kind: ShowCreateKind,
        name: String,
    },
    CreateDatabase {
        name: String,
        if_not_exists: bool,
    },
    DropDatabase {
        name: String,
        if_exists: bool,
    },
    ShowDatabases,
    UseDatabase {
        name: String,
    },
    ShowProcesses,
    KillQuery {
        query_id: String,
        sync: bool,
    },
    SystemCmd(SystemCommand),
    AnalyzeCache {
        trace_id: String,
    },
    AnalyzeVoice {
        target_id: String,
    },
    SyncMultimodal {
        trace_id: String,
        start_ms: Option<u64>,
        end_ms: Option<u64>,
    },
    DiffExperiments {
        exp_a: String,
        exp_b: String,
        metric: String,
    },
    DiffTrajectories {
        trace_a: String,
        trace_b: String,
    },
    DiffTrajectoryFailureCluster {
        where_clause: Option<Expr>,
        limit: usize,
    },
    AnalyzeKvCache {
        where_clause: Option<Expr>,
        limit: Option<usize>,
    },
    DetectAgentLoops {
        where_clause: Option<Expr>,
        limit: usize,
    },
    ScanMerklePii {
        tenant: Option<String>,
        limit: Option<usize>,
    },
    ScanMerklePatterns {
        patterns: Vec<String>,
        case_insensitive: bool,
        tenant: Option<String>,
        limit: Option<usize>,
    },
    SearchMerkleBm25 {
        query: String,
        tenant: Option<String>,
        limit: usize,
    },
    DiscoverCausalForks {
        min_support: u64,
        min_lift: f64,
        min_chi2: f64,
        tenant: Option<String>,
        limit: usize,
    },
    SimulateKvRouting {
        replicas: usize,
        input_usd_per_1m: f64,
        cached_input_usd_per_1m: f64,
        strip_dynamic_root_prefix: bool,
        max_context_turns: Option<u32>,
        tenant: Option<String>,
    },
    AnalyzeCohortRetention {
        table: TableRef,
        table_raw_name: Option<String>,
        entity_expr: Expr,
        bucket_expr: Expr,
        where_clause: Option<Expr>,
    },
    AnalyzeDrift {
        table: TableRef,
        table_raw_name: Option<String>,
        val_expr: Expr,
        split_expr: Expr,
        baseline_value: String,
        current_value: String,
        bins: usize,
        where_clause: Option<Expr>,
    },
    DetectChangepoints {
        table: TableRef,
        table_raw_name: Option<String>,
        val_expr: Expr,
        order_by: Option<OrderByItem>,
        drift_k: f64,
        threshold_h: f64,
        mad_window: Option<usize>,
        mad_z: Option<f64>,
        where_clause: Option<Expr>,
        limit: Option<usize>,
    },
    AnalyzeCorrelation {
        table: TableRef,
        table_raw_name: Option<String>,
        columns: Vec<(String, Expr)>,
        where_clause: Option<Expr>,
    },
    CreateExternalTable {
        name: String,
        if_not_exists: bool,
        engine: String,
        location: String,
        /// `true` when parsed via v1.11 `FORMAT PARQUET|ICEBERG LOCATION '<uri>'` (KMS-encrypted
        /// `ExternalTableCatalog` + fail-closed `ExternalAccessPolicy`); `false` for legacy
        /// v1.4/v1.10 `ENGINE = Parquet(...)` / `ENGINE = ICEBERG LOCATION '...'`.
        is_format_syntax: bool,
        tenant: Option<String>,
    },
    DropExternalTable {
        name: String,
        if_exists: bool,
    },
    ShowExternalTables,
    PromoteDataset {
        dataset_name: String,
        where_clause: Option<Expr>,
    },
    Replay {
        trace_id: String,
        from_step: u32,
    },
    ClusterFailures {
        k: usize,
        experiment: Option<String>,
        entity: String,
        where_clause: Option<Expr>,
    },
    HybridSearch {
        query: String,
        limit: usize,
    },
    MineDpo {
        min_margin: f64,
    },
    MineGrpo {
        min_std: f64,
    },
    RecallMemory {
        query: String,
        user_id: Option<String>,
        as_of_ns: Option<u64>,
        limit: usize,
    },
    ExportLeRobot {
        episode_id: String,
    },
    // ── v1.9.0 Statements: Compaction Rehydration, Verifiable Proofs, CoW Branching,
    //    Streaming Continuous Alerts, and Robotics Hard-Scenario Mining ──
    RehydrateTrajectory {
        trace_id: String,
        mode: RehydrateMode,
        tenant: Option<String>,
    },
    AnalyzeCompaction {
        trace_id: String,
        tenant: Option<String>,
    },
    ProveTrace {
        trace_id: String,
        tenant: Option<String>,
    },
    ProveErasure {
        key_name: String,
    },
    VerifyProof {
        proof_json: String,
    },
    ShowAttestationPublicKey,
    SliceVideo {
        target: String,
        start_ns: u64,
        end_ns: u64,
        format: String,
        tenant: Option<String>,
    },
    UpdateTrainingPriority {
        sample_id: String,
        priority: f64,
        tenant: Option<String>,
    },
    ShowTrainingStreamStats {
        tenant: Option<String>,
    },
    CreateBranch {
        name: String,
        parent: Option<String>,
        description: String,
        tenant: Option<String>,
    },
    ShowBranches {
        tenant: Option<String>,
    },
    DiffBranch {
        base: String,
        target: String,
        tenant: Option<String>,
    },
    MergeBranch {
        source: String,
        target: String,
        policy: MergeConflictPolicy,
        tenant: Option<String>,
    },
    DropBranch {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    CreateContinuousAlert {
        name: String,
        metric: String,
        condition_type: String,
        threshold: f64,
        severity: Option<String>,
        cooldown_ms: Option<u64>,
        webhook_url: Option<String>,
        tenant: Option<String>,
        if_not_exists: bool,
    },
    ShowContinuousAlerts {
        tenant: Option<String>,
    },
    DropContinuousAlert {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    ShowAlertHistory {
        limit: usize,
        tenant: Option<String>,
    },
    MineScenarios {
        ttc_below: Option<f64>,
        disengagement: bool,
        hard_brake_g: Option<f64>,
        pre_ms: u64,
        post_ms: u64,
        limit: Option<usize>,
        tenant: Option<String>,
    },
    VerifyIntegrity,
    // ── v1.11.0 Statements: Compliance POST, Incremental Rollup MVs, Streaming/CDC Admin,
    //    and Cross-Region Geo-Residency ──
    VerifyCompliance,
    CreateRollupView {
        name: String,
        if_not_exists: bool,
        tenant: Option<String>,
        time_bucket_ns: u64,
        group_by_fields: Vec<String>,
        where_filters: Vec<crate::streaming::incremental_mv::RollupFilter>,
        metrics: Vec<crate::streaming::incremental_mv::RollupMetricSpec>,
        max_groups_per_view: Option<usize>,
    },
    ShowRollupViews {
        tenant: Option<String>,
    },
    DropRollupView {
        name: String,
        if_exists: bool,
        tenant: Option<String>,
    },
    ShowStreamSources {
        tenant: Option<String>,
    },
    ShowCdcSinks {
        tenant: Option<String>,
    },
    SetGeoResidencyPolicy {
        tenant_id: String,
        home_region: String,
        replica_regions: Vec<String>,
        strict_pinned: bool,
    },
    DropGeoResidencyPolicy {
        tenant_id: String,
        if_exists: bool,
    },
    ShowGeoResidencyPolicies,
    ShowReplicationStatus,
    Explain(Box<Statement>),
    ExplainAnalyze(Box<Statement>),
    ExplainEstimate(Box<Statement>),
    Stats,
    Flush,
    Compact,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SelectStmt {
    pub ctes: Vec<CteDef>,
    pub distinct: bool,
    pub projections: Vec<SelectItem>,
    pub from: TableRef,
    pub from_raw_name: Option<String>,
    pub final_modifier: bool,
    pub from_alias: Option<String>,
    /// Optional Apache Iceberg v2 time-travel selector (`AS OF SNAPSHOT`, `AS OF VERSION`, `AS OF TIMESTAMP`).
    pub time_travel: Option<IcebergReadTarget>,
    pub joins: Vec<JoinClause>,
    pub array_joins: Vec<ArrayJoinClause>,
    pub sample: Option<f64>,
    pub where_clause: Option<Expr>,
    pub group_by: Vec<String>,
    /// Full expression ASTs for `GROUP BY` (supports `DATE_TRUNC(...)`, `toStartOfHour(...)`,
    /// `TIME_BUCKET(...)`, `WIDTH_BUCKET(...)`, `attributes->'k'`, aliases, and ordinals `1, 2`).
    pub group_by_exprs: Vec<Expr>,
    pub with_rollup: bool,
    pub having: Option<Expr>,
    pub order_by: Vec<OrderByItem>,
    pub limit_by: Option<(usize, Vec<Expr>)>,
    pub limit: Option<usize>,
    pub offset: usize,
    /// Trailing `UNION [ALL|DISTINCT] / INTERSECT / EXCEPT` branches inside subqueries/CTEs.
    pub set_ops: Vec<(SetOpKind, SelectStmt)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TableRef {
    Spans,
    Traces,
    Conversations,
    Users,
    Scores,
    Datasets,
    DatasetNamed { name: String, version: Option<u32> },
    Experiments,
    ExperimentNamed { id: String },
    Checkpoints,
    PromptCacheStats,
    Memories,
    Generations,
    RlSignals,
    SensorFrames,
    Plans,
    MediaAssets,
    ComputerActions,
    VoiceSessions,
    VoiceTurns,
    MediaTracks,
    StorageTiers,
    QueryLog,
    TableStats,
    AttributeCatalog,
    Subquery(Box<SelectStmt>),
    MaterializedView(String),
    ExternalParquet {
        uri: String,
    },
    ExternalIceberg {
        uri: String,
    },
    RollupView {
        name: String,
    },
    RolloutForest {
        prompt_group: Option<String>,
        project_id: Option<String>,
        gamma: Option<f64>,
        gae_lambda: Option<f64>,
        method: Option<String>,
        hydrate_top_k: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    Wildcard,
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrderByItem {
    pub column: String,
    pub desc: bool,
    pub expr: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Like,
    ILike,
    NotLike,
    NotILike,
    Regex,
    IRegex,
    NotRegex,
    NotIRegex,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(Literal),
    Column(String),
    JsonExtract {
        column: String,
        path: String,
    },
    Function {
        name: String,
        args: Vec<Expr>,
    },
    Lambda {
        params: Vec<String>,
        body: Box<Expr>,
    },
    CountDistinct(Box<Expr>),
    UnaryNeg(Box<Expr>),
    Cast {
        expr: Box<Expr>,
        target_type: String,
    },
    Window {
        func: String,
        args: Vec<Expr>,
        partition_by: Vec<String>,
        order_by: Vec<OrderByItem>,
    },
    InSubquery {
        expr: Box<Expr>,
        subquery: Box<SelectStmt>,
    },
    NotInSubquery {
        expr: Box<Expr>,
        subquery: Box<SelectStmt>,
    },
    Exists(Box<SelectStmt>),
    Binary {
        left: Box<Expr>,
        op: BinOp,
        right: Box<Expr>,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    Case {
        branches: Vec<(Expr, Expr)>,
        else_expr: Option<Box<Expr>>,
    },
    Not(Box<Expr>),
    InList {
        expr: Box<Expr>,
        list: Vec<Literal>,
    },
    NotInList {
        expr: Box<Expr>,
        list: Vec<Literal>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    Matches(String),
    SimilarTo {
        text: String,
        top_k: usize,
    },
    Trajectory(String),
}
