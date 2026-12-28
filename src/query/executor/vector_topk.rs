//! SQL vector top-k over immutable segment and memtable snapshots.
use super::*;
use crate::storage::fulltext::{
    ExactBm25PartitionAccum, ParsedBm25Query, compute_rrf_score, fuse_hybrid_rrf,
};
use crate::storage::ivf_vector::IvfVectorIndex;
use crate::storage::merkle_dag::MerkleReadHandle;
use std::cell::RefCell;
use std::collections::{BTreeSet, BinaryHeap};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};

/// HTTP response header carrying vector query width observations from a shard to the
/// coordinator when the shard executes a `SELECT` or `EXPLAIN ANALYZE` over `TDBR`.
pub const VECTOR_WIDTH_REPORT_HEADER: &str = "X-TrajectDB-Vector-Widths";

/// Maximum number of distinct stored embedding widths listed in [`VECTOR_WIDTH_REPORT_HEADER`].
pub const MAX_REPORTED_VECTOR_WIDTHS: usize = 64;

/// Per-query record of vector width observations on a single shard.
#[derive(Debug, Default, Clone)]
pub struct VectorWidthReport {
    /// Query vector dimension recorded by a vector ranking query on this shard.
    pub query_dim: Option<usize>,
    /// Count of visible matching-width embeddings observed for `query_dim`
    /// (ensures a shard whose matching-width vectors are all zero-norm still reports a match
    /// even when it returns zero rows).
    pub matched: usize,
    /// Up to [`MAX_REPORTED_VECTOR_WIDTHS`] distinct non-matching visible embedding widths.
    pub widths: BTreeSet<usize>,
    /// True once a vector ranking leg saw zero matching-width embeddings alongside another
    /// visible embedding width on this shard.
    pub has_unmatched: bool,
    /// True once any vector ranking leg on this shard observed any non-matching stored width
    /// (even if matching rows were also present).
    pub has_mismatched_widths: bool,
}

impl VectorWidthReport {
    pub(crate) fn note(
        &mut self,
        query_dim: usize,
        matched_rows: usize,
        mismatched_dims: &BTreeSet<usize>,
    ) {
        if !mismatched_dims.is_empty() {
            self.has_mismatched_widths = true;
        }
        let record_widths = |target: &mut BTreeSet<usize>| {
            for &d in mismatched_dims {
                if target.len() >= MAX_REPORTED_VECTOR_WIDTHS {
                    break;
                }
                target.insert(d);
            }
        };

        match self.query_dim {
            None => {
                self.query_dim = Some(query_dim);
                self.matched = matched_rows;
                if matched_rows == 0 && !mismatched_dims.is_empty() {
                    self.has_unmatched = true;
                }
                record_widths(&mut self.widths);
            }
            Some(prev) if prev == query_dim => {
                if matched_rows > 0 {
                    self.matched = self.matched.saturating_add(matched_rows);
                    self.has_unmatched = false;
                } else if self.matched == 0 && !mismatched_dims.is_empty() {
                    self.has_unmatched = true;
                }
                record_widths(&mut self.widths);
            }
            Some(_) => {
                if matched_rows == 0 && !mismatched_dims.is_empty() && !self.has_unmatched {
                    self.query_dim = Some(query_dim);
                    self.matched = 0;
                    self.has_unmatched = true;
                    self.widths.clear();
                    record_widths(&mut self.widths);
                } else if matched_rows > 0 && self.matched == 0 && !self.has_unmatched {
                    self.query_dim = Some(query_dim);
                    self.matched = matched_rows;
                    self.widths.clear();
                    record_widths(&mut self.widths);
                }
            }
        }
    }

    /// True when at least one vector ranking check recorded a query dimension on this report.
    pub fn has_query(&self) -> bool {
        self.query_dim.is_some()
    }

    /// True when this report observed at least one matching-width embedding and zero non-matching
    /// stored widths, so its result and width header can safely be cached on a shard or
    /// intermediate coordinator.
    pub fn is_clean_match(&self) -> bool {
        self.query_dim.is_some()
            && self.matched > 0
            && self.widths.is_empty()
            && !self.has_unmatched
            && !self.has_mismatched_widths
    }

    /// Render `query=<dim>;matched=<n>;widths=<d1,d2,...>` if a vector width check ran.
    pub fn format_header_value(&self) -> Option<String> {
        let qdim = self.query_dim?;
        let widths: Vec<String> = self
            .widths
            .iter()
            .take(MAX_REPORTED_VECTOR_WIDTHS)
            .map(usize::to_string)
            .collect();
        Some(format!(
            "query={qdim};matched={};widths={}",
            self.matched,
            widths.join(",")
        ))
    }
}

/// Parse `query=<dim>[;matched=<n>];widths=<d1,d2,...>` from [`VECTOR_WIDTH_REPORT_HEADER`].
pub fn parse_vector_width_report_header(raw: &str) -> Option<(usize, usize, Vec<usize>)> {
    let mut query_dim: Option<usize> = None;
    let mut matched: usize = 0;
    let mut widths: Vec<usize> = Vec::new();
    let mut saw_widths = false;
    for part in raw.trim().split(';') {
        let part = part.trim();
        if let Some(q) = part.strip_prefix("query=") {
            let parsed = q.trim().parse::<usize>().ok()?;
            if parsed == 0 {
                return None;
            }
            query_dim = Some(parsed);
        } else if let Some(m) = part.strip_prefix("matched=") {
            matched = m.trim().parse::<usize>().ok()?;
        } else if let Some(w) = part.strip_prefix("widths=") {
            saw_widths = true;
            let trimmed = w.trim();
            if !trimmed.is_empty() {
                for tok in trimmed.split(',') {
                    if widths.len() >= MAX_REPORTED_VECTOR_WIDTHS {
                        break;
                    }
                    let d = tok.trim().parse::<usize>().ok()?;
                    if d > 0 && !widths.contains(&d) {
                        widths.push(d);
                    }
                }
            }
        }
    }
    if saw_widths {
        query_dim.map(|q| (q, matched, widths))
    } else {
        None
    }
}

thread_local! {
    static WIDTH_REPORT_SCOPE: RefCell<Option<Arc<Mutex<VectorWidthReport>>>> =
        const { RefCell::new(None) };
}

/// Thread-scoped collector for shard-level vector width reporting on `TDBR` HTTP reads.
///
/// Built on the same thread-local pattern as [`super::SimilarToPartialScope`]: while active on
/// a shard thread, outermost non-replicated `SELECT`, `SetOp`, and `EXPLAIN ANALYZE` reads use
/// the shard `query_cache` under a separate `wr1` key tag for non-vector queries and for vector
/// queries that match with no other stored widths (replaying their [`VectorWidthReport`] on cache
/// hits), while unmatched or mixed-width vector queries skip shard cache insertion and record
/// `matched` counts plus any non-matching stored widths instead of failing the individual shard
/// with HTTP 400, returning normal rows alongside [`VECTOR_WIDTH_REPORT_HEADER`].
pub struct WidthReportScope {
    report: Arc<Mutex<VectorWidthReport>>,
    previous: Option<Arc<Mutex<VectorWidthReport>>>,
    _thread_bound: PhantomData<*const ()>,
}

impl WidthReportScope {
    /// Enable shard vector width reporting on the current thread until this guard is dropped.
    pub fn enter() -> Self {
        let report = Arc::new(Mutex::new(VectorWidthReport::default()));
        let previous = WIDTH_REPORT_SCOPE.with(|s| s.replace(Some(Arc::clone(&report))));
        Self {
            report,
            previous,
            _thread_bound: PhantomData,
        }
    }

    /// Format the [`VECTOR_WIDTH_REPORT_HEADER`] value if a vector width check was recorded.
    pub fn header_value(&self) -> Option<String> {
        self.report
            .lock()
            .ok()
            .and_then(|r| r.format_header_value())
    }
}

impl Drop for WidthReportScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        WIDTH_REPORT_SCOPE.with(|s| *s.borrow_mut() = previous);
    }
}

/// Take the active thread-local [`VectorWidthReport`] handle out of TLS so only the
/// outermost statement execution consumes it and nested statements (`EXECUTE`, view builds)
/// never inherit it.
pub(crate) fn take_width_report() -> Option<Arc<Mutex<VectorWidthReport>>> {
    WIDTH_REPORT_SCOPE.with(|s| s.borrow_mut().take())
}

/// Format the standard vector query dimension mismatch error message.
pub(crate) fn format_vector_width_mismatch_msg(
    query_dim: usize,
    mismatched_dims: &BTreeSet<usize>,
) -> String {
    let dims_list: Vec<String> = mismatched_dims.iter().map(usize::to_string).collect();
    format!(
        "vector query dimension {query_dim} does not match any visible stored embedding (available dimensions: [{}])",
        dims_list.join(", ")
    )
}

/// Unified vector query width check shared across windowed RRF, top-k snapshot, and CBO prefilter
/// routes. When `qctx.vector_width_report` is attached, records `query_dim`, `matched_rows`, and
/// any non-matching observed dimensions (empty if no visible row held another embedding) and
/// returns `Ok(())` so normal rows can be returned to the coordinator. Without a report, raises
/// `DbError::InvalidArgument` whenever `matched_rows == 0` and another stored width was visible.
pub(crate) fn check_or_report_vector_widths(
    query_dim: usize,
    matched_rows: usize,
    mismatched_dims: &BTreeSet<usize>,
    qctx: &QueryExecutionContext,
) -> Result<()> {
    if let Some(ref report_arc) = qctx.vector_width_report {
        if let Ok(mut report) = report_arc.lock() {
            report.note(query_dim, matched_rows, mismatched_dims);
        }
        return Ok(());
    }
    if matched_rows == 0 && !mismatched_dims.is_empty() {
        return Err(DbError::InvalidArgument(format_vector_width_mismatch_msg(
            query_dim,
            mismatched_dims,
        )));
    }
    Ok(())
}

type Id = (TraceId, SpanId);
type Position = (usize, usize);
/// Fused hits in output order: position, RRF score, BM25 score.
type Ranked = Vec<(Position, Option<f64>, Option<f64>)>;
/// One filtered row's leg values: BM25 score and vector distance, each if present.
type RowLegs = Option<(Option<f64>, Option<f64>)>;
/// LWW ordering key for one stored span copy.
type SpanRank = (
    u64,
    bool,
    (u8, crate::storage::columnar_seg::SegmentWriteOrderKey),
    usize,
);

/// Per-scope query memory guard: what it reserved is given back when it is dropped, also on an
/// error. Multi-part span assembly disables it inside replicated entries
/// (`skip_eval_budget_active()`) so replicas with different flush or merge boundaries never
/// diverge on memory limits.
struct PartListBudget<'a> {
    qctx: &'a QueryExecutionContext,
    bytes: usize,
    active: bool,
}

impl<'a> PartListBudget<'a> {
    fn new(qctx: &'a QueryExecutionContext, active: bool) -> Self {
        Self {
            qctx,
            bytes: 0,
            active,
        }
    }

    fn reserve(&mut self, bytes: usize) -> Result<()> {
        if self.active && bytes > 0 {
            self.qctx.reserve_memory(bytes)?;
            self.bytes = self.bytes.saturating_add(bytes);
        }
        Ok(())
    }

    fn release(&mut self, bytes: usize) {
        if self.active && bytes > 0 {
            let sub = bytes.min(self.bytes);
            self.qctx.release_memory(sub);
            self.bytes -= sub;
        }
    }

    fn release_all(&mut self) {
        self.release(self.bytes);
    }

    /// Take over `bytes` that are reserved on the same query already.
    fn adopt(&mut self, bytes: usize) {
        if self.active {
            self.bytes = self.bytes.saturating_add(bytes);
        }
    }

    /// Leave everything reserved for the rest of the query and return how much that is.
    fn keep(mut self) -> usize {
        std::mem::take(&mut self.bytes)
    }
}

impl Drop for PartListBudget<'_> {
    fn drop(&mut self) {
        if self.active && self.bytes > 0 {
            self.qctx.release_memory(self.bytes);
            self.bytes = 0;
        }
    }
}

pub(super) fn plan(stmt: &SelectStmt) -> Option<HybridOrderSpec> {
    let spec = crate::query::planner::extract_hybrid_order_spec(stmt)?;
    if !matches!(stmt.from, TableRef::Spans)
        || stmt.limit.is_none()
        || stmt.time_travel.is_some()
        || !stmt.joins.is_empty()
        || !stmt.array_joins.is_empty()
        || stmt.sample.is_some()
        || !stmt.group_by.is_empty()
        || !stmt.group_by_exprs.is_empty()
        || stmt.having.is_some()
        || stmt.limit_by.is_some()
        || stmt.distinct
        || stmt_has_window(stmt)
        || stmt
            .where_clause
            .as_ref()
            .is_some_and(expr_uses_legacy_search)
        || stmt
            .projections
            .iter()
            .any(|p| matches!(p, SelectItem::Expr {expr,..} if expr_contains_agg(expr)))
        || !spec
            .vector_column
            .as_deref()?
            .rsplit('.')
            .next()?
            .eq_ignore_ascii_case("embedding")
        || (spec.kind == HybridQueryKind::HybridRrf && !spec.descending)
        || (stmt.order_by[0].nulls_first == Some(true)
            && spec.kind != HybridQueryKind::VectorOnly)
        || !topk_serves_bm25_calls(stmt, &spec)
    {
        return None;
    }
    if stmt.order_by.len() != 1 {
        let second = stmt.order_by.get(1)?;
        let shadowed = stmt.projections.iter().any(|p| {
            matches!(p, SelectItem::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case("span_id"))
        });
        if stmt.order_by.len() != 2
            || second.desc
            || !second.column.eq_ignore_ascii_case("span_id")
            || spec.kind != HybridQueryKind::VectorOnly
            || shadowed
        {
            return None;
        }
    }
    Some(spec)
}

/// `true` for a statement that runs directly on this server: not in a Multi-Raft entry, not on a
/// pool worker that runs a part of one, and not through the replicated-apply entry point. Only
/// direct reads use the column prefilter and an index that covers a part of the files. An entry
/// keeps its earlier read at every apply level.
fn is_direct_read() -> bool {
    crate::cluster::apply_level::forwarded_apply_level().is_none()
        && !crate::cluster::apply_level::skip_eval_budget_active()
}

/// A filtered direct read scores the covered rows that pass the prefilter exactly, without the
/// index, when there are at most this many of them (or 16 per wanted row, if that is more).
const EXACT_SURVIVORS: usize = 256;
/// The most span IDs a filtered direct read hands to the index. With more survivors the covered
/// files are scored exactly.
const MAX_ALLOWED_IDS: usize = 65_536;
/// Budget charge per span ID in the set handed to the index.
const ALLOWED_ID_BYTES: usize = 64;
/// The most candidates one index search returns.
const MAX_INDEX_CANDIDATES: usize = crate::query::cbo::DEFAULT_HYBRID_MAX_OVERFETCH;
/// Rows of one file read per call after the prefilter. Each call reads the row group directory
/// once and unpacks each row group it touches once.
const PREFILTER_READ_ROWS: usize = 8 * 1024;

/// The attached index and the files of the snapshot it covers, for a direct read.
struct CoveringIndex {
    ivf: Arc<IvfVectorIndex>,
    /// `files[i]`: the index holds every vector of its width in `segments[i]`.
    files: Vec<bool>,
}

impl CoveringIndex {
    /// The `count` spans nearest to `qvec`, out of `allowed` if given.
    fn nearest(
        &self,
        qvec: &[f32],
        (count, nprobe): (usize, usize),
        allowed: Option<&HashSet<Id>>,
        qctx: &QueryExecutionContext,
    ) -> Result<HashSet<Id>> {
        let (hits, _) = self
            .ivf
            .search_with_prefilter_stats_budgeted(qvec, count, nprobe, None, allowed, 4, Some(qctx))?;
        Ok(hits.into_iter().map(|h| (h.trace_id, h.span_id)).collect())
    }

    /// Candidate count and probed clusters of the two searches one read may make: 8 candidates
    /// per wanted row from a quarter of the clusters, then 4 times as much.
    fn searches(&self, k: usize) -> [(usize, usize); 2] {
        let nlist = self.ivf.summary().nlist;
        let len = self.ivf.len() as usize;
        let first = k.saturating_mul(8).clamp(64, MAX_INDEX_CANDIDATES);
        let second = first.saturating_mul(4).min(MAX_INDEX_CANDIDATES);
        [
            (first.min(len), nlist.div_ceil(4).max(8)),
            (second.min(len), nlist),
        ]
    }
}

/// Column check compiled from the parts of `WHERE` and the policies that a stored column answers.
/// It rules out only rows that fail the full check. The caller still checks every row it reads.
struct Prefilter {
    pred: VecPred,
    attrs: Vec<String>,
    mask: crate::storage::columnar_seg::ColMask,
}

impl Prefilter {
    fn new(
        stmt: &SelectStmt,
        policies: &[RlsPolicy],
        extensions: &[BuiltinColumnExtension],
        ctx: &EvalContext,
    ) -> Option<Self> {
        let mut terms = Vec::new();
        if let Some(w) = &stmt.where_clause {
            let alias = stmt.from_alias.as_deref();
            for term in split_and_conjuncts_vec(&where_with_defaults(w, ctx)) {
                if reads_only_span_cols(&term, alias) {
                    terms.push(term);
                }
            }
        }
        for policy in policies {
            if prefilter_reads_policy(policy, extensions) {
                terms.push(Expr::Binary {
                    left: Box::new(Expr::Column(policy.filter_column.clone())),
                    op: BinOp::Eq,
                    right: Box::new(Expr::Literal(Literal::Str(policy.filter_value.clone()))),
                });
            }
        }
        let mut attrs = Vec::new();
        let pred = extract_pushable_vec_pred_excluding(
            combine_predicates(BinOp::And, terms).as_ref(),
            &mut attrs,
            Some(ctx),
            &prefilter_unsafe_span_ext_cols(extensions),
        )?;
        let mut mask = crate::storage::columnar_seg::ColMask::default();
        collect_vec_pred_col_mask(&pred, &mut mask);
        Some(Self { pred, attrs, mask })
    }

    /// The live rows of `seg` that may pass, in order. `None` when the columns of this file
    /// cannot rule out any row.
    fn rows(&self, seg: &ColumnarSegment) -> Result<Option<Vec<u32>>> {
        eval_seg_prefilter_rows(seg, Some(&self.pred), &self.attrs, self.mask, None)
    }
}

/// Whether the parts of a file that a direct read checks before its rows (the prefilter and the
/// file's zone map and Bloom filters) read every column of `term` as the row check does.
fn reads_only_span_cols(term: &Expr, alias: Option<&str>) -> bool {
    let mut cols = Vec::new();
    collect_col_refs_deep_expr(term, &mut cols);
    cols.iter().all(|c| prefilter_reads_col(c, alias))
}

/// Whether an error of `WHERE` ends a direct read also on a row that is read only to count vector
/// widths: a limit of the query or a missing permission.
fn ends_direct_read(error: &DbError) -> bool {
    matches!(
        error,
        DbError::QueryExec(_)
            | DbError::QueryCancelled(_)
            | DbError::Timeout(_)
            | DbError::ResourceExhausted(_)
            | DbError::PermissionDenied(_)
    )
}

/// Whether the prefilter reads the `WHERE` column `col` as the row check does. The prefilter and
/// the hints that skip whole files look only at the last part of a dotted name, so they would
/// compare the field `name` inside a tool result (`tool_result.name`) with the name of the span.
/// Only a plain column, also behind the table name or alias, and an entry of an attribute map
/// are safe.
fn prefilter_reads_col(col: &str, alias: Option<&str>) -> bool {
    let low = col.to_ascii_lowercase();
    if !low.contains('.') {
        return true;
    }
    let alias = alias.map(str::to_ascii_lowercase);
    if alias
        .as_deref()
        .is_some_and(|a| is_attr_map_col(a) || is_core_payload_col_name(a))
    {
        // `FROM spans AS attributes`: the first part can be the alias or the column.
        return false;
    }
    let after = |table: &str| low.strip_prefix(table).and_then(|r| r.strip_prefix('.'));
    let bare = alias
        .as_deref()
        .and_then(after)
        .or_else(|| after("spans"))
        .unwrap_or(&low);
    match bare.split_once('.') {
        None => true,
        Some((map, _)) => is_attr_map_col(map),
    }
}

/// Whether comparing the stored column with the policy's value keeps every row the policy lets
/// through. The policy check compares the exact text of the value in the row, and looks a column
/// that is not a span column up in the attributes in any letter case.
fn prefilter_reads_policy(policy: &RlsPolicy, extensions: &[BuiltinColumnExtension]) -> bool {
    let col = policy.filter_column.as_str();
    let value = policy.filter_value.as_str();
    if value.eq_ignore_ascii_case("NULL")
        || extensions.iter().any(|ext| ext.name.eq_ignore_ascii_case(col))
    {
        return false;
    }
    match col {
        "user_id" | "model" | "provider" | "agent_name" | "tool_name" | "experiment_id"
        | "generation_id" => true,
        "project_id" | "org_id" | "workspace_id" | "environment" | "prompt_name"
        | "prompt_version" | "trace_name" => {
            parse_comparison_number(value).is_none() && !is_json_composite_literal(value)
        }
        _ => false,
    }
}

/// Rows of covered files that the prefilter let through, by file.
struct Survivors<'a> {
    rows: HashMap<usize, Vec<u32>>,
    mem: PartListBudget<'a>,
}

/// The spans of the covered files that a direct read asks the index about.
enum IndexScope {
    /// Every live row of the covered files may pass.
    EveryRow,
    /// Only these can pass.
    Spans(HashSet<Id>),
}

impl IndexScope {
    fn allowed(&self) -> Option<&HashSet<Id>> {
        match self {
            Self::EveryRow => None,
            Self::Spans(ids) => Some(ids),
        }
    }
}

/// The part of a snapshot one [`Snapshot::scan`] reads.
#[derive(Clone, Copy, Default)]
enum Files<'a> {
    /// Every file and the memtable.
    #[default]
    All,
    /// The marked files.
    Covered(&'a [bool]),
    /// The files that are not marked, and the memtable.
    Uncovered(&'a [bool]),
}

impl Files<'_> {
    fn has_segment(self, seg_num: usize) -> bool {
        match self {
            Self::All => true,
            Self::Covered(files) => files[seg_num],
            Self::Uncovered(files) => !files[seg_num],
        }
    }

    fn has_memtable(self) -> bool {
        !matches!(self, Self::Covered(_))
    }
}

/// What one [`Snapshot::scan`] reads and what it leaves out.
#[derive(Clone, Copy, Default)]
struct Scan<'a> {
    files: Files<'a>,
    hints: Option<&'a PushdownHints>,
    /// Read only these spans. The index that named them covers every file of the scan.
    candidates: Option<&'a HashSet<Id>>,
    /// Leave out file rows this rules out.
    prefilter: Option<&'a Prefilter>,
    /// Answers of `prefilter` that are known already, by file.
    survivors: Option<&'a HashMap<usize, Vec<u32>>>,
    skip_singles: bool,
}

pub(super) struct Snapshot {
    segments: Vec<Arc<ColumnarSegment>>,
    mem: Vec<Arc<Span>>,
    merkle: MerkleReadHandle,
    lww: bool,
    lww_tombstones: crate::engine::LwwTombstoneSnapshot,
    key_ring: Option<crate::crypto::aead::KeyRing>,
    eval_lsm_snap: Option<crate::storage::eval_lsm::EvalLsmLinkedSnapshot>,
    /// The attached index for a replicated entry below the level that reads the rows. It covers
    /// every file, and the memtable is empty.
    ivf: Option<Arc<IvfVectorIndex>>,
    /// The attached index for a direct read. It covers at least one file.
    index: Option<CoveringIndex>,
    /// [`is_direct_read`] when the snapshot was taken.
    direct: bool,
    write_order: bool,
    /// Newest-first physical positions for each live multi-part span assembled during `query`.
    parts: Vec<Vec<Position>>,
    /// Contiguous ranges in `parts` batched by the newest part's row group (or 256 if in memory).
    part_batches: Vec<std::ops::Range<usize>>,
    /// What `capture` reserved. `query` takes it over and gives it back if it fails.
    charged: usize,
}

#[derive(Clone)]
struct Hit {
    value: f64,
    id: Id,
    pos: Position,
    span_first: bool,
    raw_span_id: Option<Box<str>>,
}
#[inline]
fn span_id_to_hex_stack(bytes: &[u8; 8]) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for i in 0..8 {
        let b = bytes[i];
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

impl Hit {
    fn raw_bytes(&self) -> usize {
        self.raw_span_id.as_deref().map_or(0, str::len)
    }

    // Canonical lowercase hex sorts exactly like the underlying bytes. For
    // noncanonical IDs compare the displayed strings, including mixed pairs.
    fn compare_span_id(&self, other: &Self) -> Ordering {
        match (&self.raw_span_id, &other.raw_span_id) {
            (None, None) => self.id.1.cmp(&other.id.1),
            (Some(a), Some(b)) => a.cmp(b),
            (Some(a), None) => a.as_bytes().cmp(&span_id_to_hex_stack(&other.id.1.0)),
            (None, Some(b)) => span_id_to_hex_stack(&self.id.1.0).as_slice().cmp(b.as_bytes()),
        }
    }
}
impl Ord for Hit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value
            .total_cmp(&other.value)
            .then_with(|| {
                if self.span_first && other.span_first {
                    self.compare_span_id(other)
                } else {
                    self.span_first.cmp(&other.span_first)
                }
            })
            .then_with(|| self.id.cmp(&other.id))
            .then_with(|| self.pos.cmp(&other.pos))
    }
}
impl PartialOrd for Hit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Hit {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Hit {}

fn retain(
    heap: &mut BinaryHeap<Hit>,
    hit: Hit,
    k: usize,
    mem: &mut PartListBudget<'_>,
) -> Result<()> {
    if heap.len() < k {
        // Includes a slot for growth and the later ID/position lookup.
        mem.reserve(2 * std::mem::size_of::<Hit>() + 128 + hit.raw_bytes())?;
        heap.push(hit);
    } else if let Some(mut worst) = heap.peek_mut()
        && hit < *worst
    {
        let add = hit.raw_bytes().saturating_sub(worst.raw_bytes());
        let sub = worst.raw_bytes().saturating_sub(hit.raw_bytes());
        mem.qctx.check()?;
        mem.reserve(add)?;
        mem.release(sub);
        *worst = hit;
    }
    Ok(())
}

/// Largest per-leg window the windowed `RRF(...)` path keeps. A query that needs a larger one
/// fuses the full legs.
const MAX_RRF_WINDOW: usize = 1 << 16;
/// Budget charge per window entry: the ordered-map node, the ID index entry, growth slack and
/// the entry's share of the final ranking.
const RRF_WINDOW_ENTRY_BYTES: usize = 256;
/// Budget charge per span the second read tracks: an ID and a value in a hash map, with growth.
const RRF_COUNT_ENTRY_BYTES: usize = 96;
/// Budget charge per window span whose rank in the other leg the second read looks up.
const RRF_NEED_ENTRY_BYTES: usize = 64;

/// Per-leg window size for [`RrfWindows`], computed from the parameters as
/// [`compute_rrf_score`] clamps them: `ceil((w_b + w_v) / w_max * (rrf_k + k)) - rrf_k + 1`,
/// and at least `k + 1` (81 for the defaults and `k = 10`). `None` when both weights are 0 or
/// the window would exceed [`MAX_RRF_WINDOW`].
fn rrf_window(k: usize, rrf_k: f64, bm25_weight: f64, vec_weight: f64) -> Option<usize> {
    let weight = |w: f64| if w.is_finite() && w > 0.0 { w } else { 0.0 };
    let (wb, wv) = (weight(bm25_weight), weight(vec_weight));
    let w_max = wb.max(wv);
    if w_max <= 0.0 {
        return None;
    }
    let rrf_k = if rrf_k.is_finite() && rrf_k >= 0.0 {
        rrf_k
    } else {
        crate::storage::fulltext::DEFAULT_RRF_K
    };
    let reach = ((wb + wv) / w_max * (rrf_k + k as f64)).ceil() - rrf_k + 1.0;
    if !reach.is_finite() || reach > MAX_RRF_WINDOW as f64 {
        return None;
    }
    let window = (reach as usize).max(k.saturating_add(1));
    (window <= MAX_RRF_WINDOW).then_some(window)
}

/// Budget charge per stored row when `RRF(...)` fuses the full legs: a hit kept in each leg, as
/// [`retain`] charges it, plus its share of the fusion maps.
const RRF_FULL_ROW_BYTES: usize = 2 * (2 * std::mem::size_of::<Hit>() + 128 + 192);

/// Whether fusing the full legs of `rows` stored rows could need more than half of the query
/// memory left. Only then does `RRF(...)` keep windows ([`RrfWindows`]), which can read the rows
/// a second time; below that, one read of the full legs fits the budget. `false` when the query
/// has no memory budget.
fn full_legs_may_exceed_budget(rows: usize, qctx: &QueryExecutionContext) -> bool {
    if qctx.max_memory_bytes == 0 {
        return false;
    }
    let left = qctx
        .max_memory_bytes
        .saturating_sub(qctx.used_bytes.load(AtomicOrdering::Relaxed));
    rows.saturating_mul(RRF_FULL_ROW_BYTES) > left / 2
}

/// A leg's sort key, in the order [`fuse_hybrid_rrf`] ranks the leg: the value ascending (the
/// negated BM25 score, or the vector distance), then the trace ID, then the span ID.
#[derive(Clone, Copy)]
struct LegKey {
    value: f64,
    id: Id,
}

impl Ord for LegKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.value
            .total_cmp(&other.value)
            .then_with(|| self.id.cmp(&other.id))
    }
}
impl PartialOrd for LegKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for LegKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for LegKey {}

/// The leg keys of one row: the negated BM25 score and the vector distance, each only if
/// finite ([`fuse_hybrid_rrf`] drops non-finite values).
fn leg_values(bm25: Option<f64>, dist: Option<f64>) -> (Option<f64>, Option<f64>) {
    (
        bm25.filter(|s| s.is_finite()).map(|s| -s),
        dist.filter(|d| d.is_finite()),
    )
}

/// The better (lower) of two leg keys of the same span.
fn better(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) if y.total_cmp(&x).is_lt() => Some(y),
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

#[derive(Clone, Copy)]
struct WindowEntry {
    /// Position of the row that holds the span's best value in this leg.
    pos: Position,
    /// The best key in the other leg seen on rows of this span while it was in this window.
    other: Option<f64>,
}

/// The best `cap` distinct spans of one leg, each with its best value, as
/// [`fuse_hybrid_rrf`] keeps one value per span.
struct LegWindow {
    cap: usize,
    best: std::collections::BTreeMap<LegKey, WindowEntry>,
    values: HashMap<Id, f64>,
    /// A span with a value in this leg is not in the window. Until this is set, the window
    /// holds every span of the leg.
    truncated: bool,
}

impl LegWindow {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            best: std::collections::BTreeMap::new(),
            values: HashMap::new(),
            truncated: false,
        }
    }

    /// Offer one row's key in this leg. `other` is the row's key in the other leg.
    fn offer(
        &mut self,
        id: Id,
        value: f64,
        pos: Position,
        other: Option<f64>,
        mem: &mut PartListBudget<'_>,
    ) -> Result<()> {
        let key = LegKey { value, id };
        if let Some(&held) = self.values.get(&id) {
            let old = LegKey { value: held, id };
            if let Some(entry) = self.best.get_mut(&old) {
                entry.other = better(entry.other, other);
                if key < old {
                    let moved = WindowEntry {
                        pos,
                        other: entry.other,
                    };
                    self.best.remove(&old);
                    self.best.insert(key, moved);
                    self.values.insert(id, value);
                }
            }
            return Ok(());
        }
        if self.best.len() >= self.cap {
            self.truncated = true;
            let Some(worst) = self.best.last_key_value().map(|(k, _)| *k) else {
                return Ok(());
            };
            if key >= worst {
                return Ok(());
            }
            self.best.remove(&worst);
            self.values.remove(&worst.id);
        } else {
            mem.reserve(RRF_WINDOW_ENTRY_BYTES)?;
        }
        self.best.insert(key, WindowEntry { pos, other });
        self.values.insert(id, value);
        Ok(())
    }

    /// 1-based rank and value of every span in the window. The window holds the best `cap`
    /// distinct spans of the leg, so these are their ranks in the whole leg.
    fn ranks(&self) -> HashMap<Id, (usize, f64)> {
        self.best
            .keys()
            .enumerate()
            .map(|(i, key)| (key.id, (i + 1, key.value)))
            .collect()
    }
}

/// The second read for one leg: the exact rank in this leg of each span that is in the other
/// leg's window but not in this one.
struct LegCount {
    /// Those spans, each with the key in this leg seen during the first read, if any.
    need: HashMap<Id, Option<f64>>,
    /// The largest key in `need`: a row at or past it ranks ahead of no span in `need`.
    threshold: Option<LegKey>,
    /// The best key of each span outside this leg's window that has a row before `threshold`.
    ahead: HashMap<Id, f64>,
}

impl LegCount {
    fn new(this: &LegWindow, other: &LegWindow) -> Self {
        let mut need = HashMap::new();
        if this.truncated {
            for (key, entry) in &other.best {
                if !this.values.contains_key(&key.id) {
                    need.insert(key.id, entry.other);
                }
            }
        }
        let threshold = need
            .iter()
            .filter_map(|(&id, &seen)| seen.map(|value| LegKey { value, id }))
            .max();
        Self {
            need,
            threshold,
            ahead: HashMap::new(),
        }
    }

    /// Record one row's key in this leg. `false`: the row gives a span in `need` a value in this
    /// leg that the first read did not see (another stored row with the same IDs), so the
    /// windows cannot give its score.
    fn record(
        &mut self,
        id: Id,
        value: f64,
        window: &LegWindow,
        mem: &mut PartListBudget<'_>,
    ) -> Result<bool> {
        if matches!(self.need.get(&id), Some(None)) {
            return Ok(false);
        }
        let key = LegKey { value, id };
        if window.values.contains_key(&id) || self.threshold.is_none_or(|t| key >= t) {
            return Ok(true);
        }
        match self.ahead.entry(id) {
            std::collections::hash_map::Entry::Occupied(mut held) => {
                if value.total_cmp(held.get()).is_lt() {
                    *held.get_mut() = value;
                }
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                mem.reserve(RRF_COUNT_ENTRY_BYTES)?;
                slot.insert(value);
            }
        }
        Ok(true)
    }

    /// 1-based rank and best key in this leg of each span in `need` that has a value in it:
    /// one plus the spans in the window plus the distinct spans of `ahead` ranked before it.
    /// Each span counts once however many rows it has.
    fn ranks(&self, window: &LegWindow) -> HashMap<Id, (usize, f64)> {
        let mut keys: Vec<LegKey> = self
            .need
            .iter()
            .filter_map(|(&id, &seen)| {
                let seen = seen?;
                let value = match self.ahead.get(&id) {
                    Some(&v) if v.total_cmp(&seen).is_lt() => v,
                    _ => seen,
                };
                Some(LegKey { value, id })
            })
            .collect();
        keys.sort_unstable();
        // between[i]: spans of `ahead` ranked after keys[i - 1] and before keys[i].
        let mut between = vec![0usize; keys.len() + 1];
        for (&id, &value) in &self.ahead {
            let key = LegKey { value, id };
            between[keys.partition_point(|t| *t <= key)] += 1;
        }
        let mut before = window.best.len();
        keys.iter()
            .zip(&between)
            .map(|(key, n)| {
                before += n;
                (key.id, (before + 1, key.value))
            })
            .collect()
    }
}

/// Weighted reciprocal rank fusion of the BM25 leg and the vector leg, with the same result as
/// [`fuse_hybrid_rrf`] over the full legs, while each leg keeps only its best `W` distinct spans
/// ([`rrf_window`]).
///
/// A span outside both windows ranks past `W` in every leg it is in, so it scores at most
/// `compute_rrf_score(W + 1, W + 1)`. That is below `w_max / (rrf_k + k)`, the lowest score of
/// the heavier leg's top `k`, so only spans in a window can be in the top `k`. Each of those
/// needs its exact rank in both legs. When a span is outside one leg's window and that leg has
/// spans beyond its window, a second read of the same rows counts the distinct spans ranked
/// ahead of it in that leg. Before it returns, [`RrfWindows::fuse`] checks that the k-th score
/// is above the outside bound.
///
/// Memory: the two windows, plus one entry per distinct span ranked between a window's last
/// span and the lowest-ranked window span the second read looks up. That entry count grows with
/// the number of spans: when the two legs rank spans in unrelated orders, a window span usually
/// ranks near the end of the other leg, so the entries cover most of that leg. Counting rows
/// instead of distinct spans would need only the windows, but a span stored in several rows
/// would then count more than once.
struct RrfWindows<'a> {
    k: usize,
    rrf_k: f64,
    bm25_weight: f64,
    vec_weight: f64,
    bm25: LegWindow,
    vector: LegWindow,
    /// The second read, for the BM25 leg and the vector leg.
    count: Option<(LegCount, LegCount)>,
    /// Cleared when the second read finds a leg value the first read did not see.
    consistent: bool,
    /// Pays for the windows and the second read. Given back when the windows are dropped.
    mem: PartListBudget<'a>,
}

impl<'a> RrfWindows<'a> {
    /// `None` when [`rrf_window`] gives no window.
    fn new(
        k: usize,
        rrf_k: f64,
        bm25_weight: f64,
        vec_weight: f64,
        qctx: &'a QueryExecutionContext,
    ) -> Option<Self> {
        let window = rrf_window(k, rrf_k, bm25_weight, vec_weight)?;
        Some(Self {
            k,
            rrf_k,
            bm25_weight,
            vec_weight,
            bm25: LegWindow::new(window),
            vector: LegWindow::new(window),
            count: None,
            consistent: true,
            mem: PartListBudget::new(qctx, true),
        })
    }

    /// First read: offer one filtered row to both windows.
    fn observe(
        &mut self,
        id: Id,
        pos: Position,
        bm25: Option<f64>,
        dist: Option<f64>,
    ) -> Result<()> {
        let (b, v) = leg_values(bm25, dist);
        if let Some(v) = v {
            self.vector.offer(id, v, pos, b, &mut self.mem)?;
        }
        if let Some(b) = b {
            self.bm25.offer(id, b, pos, v, &mut self.mem)?;
        }
        Ok(())
    }

    /// Whether some span in one window is outside the other leg's window while that leg has
    /// spans beyond its window. Only then is a rank, or the absence of a value, in that leg
    /// unknown after the first read.
    fn needs_count(&self) -> bool {
        let outside = |this: &LegWindow, other: &LegWindow| {
            this.truncated && other.values.keys().any(|id| !this.values.contains_key(id))
        };
        outside(&self.bm25, &self.vector) || outside(&self.vector, &self.bm25)
    }

    fn start_count(&mut self) -> Result<()> {
        let bm25 = LegCount::new(&self.bm25, &self.vector);
        let vector = LegCount::new(&self.vector, &self.bm25);
        let lookups = bm25.need.len().saturating_add(vector.need.len());
        self.mem.reserve(lookups.saturating_mul(RRF_NEED_ENTRY_BYTES))?;
        self.count = Some((bm25, vector));
        Ok(())
    }

    /// Second read: the same filtered rows as the first read.
    fn count(
        &mut self,
        id: Id,
        bm25: Option<f64>,
        dist: Option<f64>,
    ) -> Result<()> {
        if !self.consistent {
            return Ok(());
        }
        let (b, v) = leg_values(bm25, dist);
        let Some((bm25_count, vector_count)) = self.count.as_mut() else {
            return Ok(());
        };
        if let Some(b) = b
            && !bm25_count.record(id, b, &self.bm25, &mut self.mem)?
        {
            self.consistent = false;
        }
        if let Some(v) = v
            && !vector_count.record(id, v, &self.vector, &mut self.mem)?
        {
            self.consistent = false;
        }
        Ok(())
    }

    /// The top `k` as (position, RRF score, BM25 score), in [`fuse_hybrid_rrf`] order, or `None`
    /// when the windows cannot show the result is exact.
    fn fuse(&self) -> Option<Ranked> {
        if !self.consistent {
            return None;
        }
        let (bm25_outside, vector_outside) = match &self.count {
            Some((b, v)) => (b.ranks(&self.bm25), v.ranks(&self.vector)),
            None => (HashMap::new(), HashMap::new()),
        };
        let (bm25_inside, vector_inside) = (self.bm25.ranks(), self.vector.ranks());
        let mut seen = HashSet::new();
        let mut fused = Vec::with_capacity(bm25_inside.len() + vector_inside.len());
        // A span in both windows takes its row from the BM25 window.
        for (key, entry) in self.bm25.best.iter().chain(self.vector.best.iter()) {
            if !seen.insert(key.id) {
                continue;
            }
            let bm25 = bm25_inside
                .get(&key.id)
                .or_else(|| bm25_outside.get(&key.id))
                .copied();
            let vector = vector_inside
                .get(&key.id)
                .or_else(|| vector_outside.get(&key.id))
                .copied();
            let score = compute_rrf_score(
                bm25.map(|(rank, _)| rank),
                vector.map(|(rank, _)| rank),
                self.rrf_k,
                self.bm25_weight,
                self.vec_weight,
            );
            fused.push((score, key.id, entry.pos, bm25.map(|(_, value)| -value)));
        }
        fused.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        if self.bm25.truncated || self.vector.truncated {
            // The highest score any span outside both windows can have, computed by the same
            // float operations as its own score.
            let outside = compute_rrf_score(
                self.bm25.truncated.then_some(self.bm25.best.len() + 1),
                self.vector.truncated.then_some(self.vector.best.len() + 1),
                self.rrf_k,
                self.bm25_weight,
                self.vec_weight,
            );
            if fused.len() < self.k || fused[self.k - 1].0 <= outside {
                return None;
            }
        }
        fused.truncate(self.k);
        Some(
            fused
                .into_iter()
                .map(|(score, _, pos, bm25)| (pos, Some(score), bm25))
                .collect(),
        )
    }
}

impl Snapshot {
    pub(super) fn capture(
        guard: &crate::engine::DbInner,
        spec: &HybridOrderSpec,
        qctx: &QueryExecutionContext,
    ) -> Result<Self> {
        let segments = guard.columnar.segments.clone();
        let (mem, mem_lww) = guard.span_memtable.snapshot_all_with_lww_flag();
        let mut held = PartListBudget::new(qctx, true);
        held.reserve((mem.len() + segments.len()).saturating_mul(std::mem::size_of::<usize>()))?;
        let lww = mem_lww || guard.lww_read_dedup_needed.load(AtomicOrdering::Acquire);
        let use_durable_lww_tombs = guard.use_durable_lww_tombstones();
        let lww_tombstones = if use_durable_lww_tombs && lww && !guard.lww_tombstones.is_empty() {
            guard.lww_tombstones.snapshot()
        } else {
            crate::engine::LwwTombstoneSnapshot::default()
        };
        let key_ring = if !lww_tombstones.is_empty() {
            guard.config.resolved_key_ring()
        } else {
            None
        };
        let direct = is_direct_read();
        let index = if direct && !lww && spec.kind == HybridQueryKind::VectorOnly {
            guard.indexes.read().ok().and_then(|idx| {
                let ivf = idx.ivf_vector.as_ref()?;
                let files: Vec<bool> = segments
                    .iter()
                    .map(|s| idx.ivf_covered_segments.contains(&s.zonemap.segment_id))
                    .collect();
                files.contains(&true).then(|| CoveringIndex {
                    ivf: Arc::clone(ivf),
                    files,
                })
            })
        } else {
            None
        };
        let skip_local_index = crate::cluster::apply_level::forwarded_apply_level()
            .is_some_and(|l| l >= crate::cluster::apply_level::LEVEL_VECTOR_RANK_READS_ROWS);
        let ivf = if !direct
            && !skip_local_index
            && !lww
            && mem.is_empty()
            && spec.kind == HybridQueryKind::VectorOnly
        {
            guard.indexes.read().ok().and_then(|idx| {
                if segments
                    .iter()
                    .all(|s| idx.ivf_covered_segments.contains(&s.zonemap.segment_id))
                {
                    idx.ivf_vector.clone()
                } else {
                    None
                }
            })
        } else {
            None
        };
        let eval_lsm_snap = if spec.bm25_query.is_some() && spec.bm25_column.is_none() {
            // Budgeted: only the linked-text namespaces are cloned, each charged.
            // Not while applying a replicated log entry, so an entry an older version applied
            // applies the same way.
            if crate::engine::in_replicated_apply() {
                Some(guard.eval_lsm.snapshot_linked_text_reader())
            } else {
                Some(guard.eval_lsm.linked_search_text_snapshot(qctx)?)
            }
        } else {
            None
        };
        held.adopt(eval_lsm_snap.as_ref().map_or(0, |snap| snap.charged()));
        Ok(Self {
            segments,
            mem,
            merkle: guard.merkle.read_handle(),
            lww,
            lww_tombstones,
            key_ring,
            eval_lsm_snap,
            ivf,
            index,
            direct,
            write_order: guard.columnar.write_order(),
            parts: Vec::new(),
            part_batches: Vec::new(),
            charged: held.keep(),
        })
    }

    /// Join a newest-first list of part positions with [`SpanLwwMerger`], ranking each part by its
    /// position in the list (`(list.len() - k) as u128`, never `segment_id`).
    fn join_positions(
        &self,
        list: &[Position],
        mut read_seg: impl FnMut(Position) -> Result<Span>,
    ) -> Result<Span> {
        let len = list.len();
        let mut iter = list.iter().enumerate();
        let (first_k, &first_pos) = iter
            .next()
            .ok_or_else(|| DbError::Corruption("empty span part list".into()))?;
        let first = if first_pos.0 == self.segments.len() {
            (*self.mem[first_pos.1]).clone()
        } else {
            read_seg(first_pos)?
        };
        let mut merger = crate::model::span::SpanLwwMerger::new(
            span_lww_version(&first),
            span_is_lww_deleted(&first),
            (len - first_k) as u128,
            first,
        );
        for (k, &pos) in iter {
            let sp = if pos.0 == self.segments.len() {
                (*self.mem[pos.1]).clone()
            } else {
                read_seg(pos)?
            };
            merger.push(
                span_lww_version(&sp),
                span_is_lww_deleted(&sp),
                (len - k) as u128,
                sp,
            );
        }
        let (_, _, _, merged) = merger.finalize();
        Ok(merged)
    }

    /// Group `self.parts` (already sorted by newest part position `list[0]`) into contiguous
    /// batches: all lists whose newest part lies in one row group, or 256 if newest part is in
    /// memory.
    fn build_part_batches(&self) -> Result<Vec<std::ops::Range<usize>>> {
        const MEM_PART_BATCH: usize = 256;
        let mut batches = Vec::new();
        let mut i = 0usize;
        while i < self.parts.len() {
            let seg_num = self.parts[i][0].0;
            let mut seg_end = i + 1;
            while seg_end < self.parts.len() && self.parts[seg_end][0].0 == seg_num {
                seg_end += 1;
            }
            if seg_num == self.segments.len() {
                while i < seg_end {
                    let j = (i + MEM_PART_BATCH).min(seg_end);
                    batches.push(i..j);
                    i = j;
                }
                continue;
            }
            let seg = &self.segments[seg_num];
            if !seg.has_row_groups() {
                batches.push(i..seg_end);
                i = seg_end;
                continue;
            }
            let dir = seg.read_row_group_dir()?;
            let mut rg_cur = 0usize;
            while i < seg_end {
                let row = self.parts[i][0].1;
                while rg_cur < dir.len() {
                    let end = (dir[rg_cur].start_row as usize)
                        .saturating_add(dir[rg_cur].row_count as usize);
                    if end <= row {
                        rg_cur += 1;
                    } else {
                        break;
                    }
                }
                if let Some(meta) = dir.get(rg_cur) {
                    let rg_start = meta.start_row as usize;
                    let rg_end = rg_start.saturating_add(meta.row_count as usize);
                    if row >= rg_start && row < rg_end {
                        let mut j = i + 1;
                        while j < seg_end && self.parts[j][0].1 < rg_end {
                            j += 1;
                        }
                        batches.push(i..j);
                        i = j;
                        continue;
                    }
                }
                let j = (i + crate::storage::columnar_seg::ROW_GROUP_ROWS).min(seg_end);
                batches.push(i..j);
                i = j;
            }
        }
        Ok(batches)
    }

    /// Read every file and the memtable, without the column prefilter.
    fn visit(
        &self,
        hints: Option<&PushdownHints>,
        skip_singles: bool,
        qctx: &QueryExecutionContext,
        f: impl FnMut(Position, Span) -> Result<()>,
    ) -> Result<usize> {
        self.scan(
            Scan {
                hints,
                skip_singles,
                ..Scan::default()
            },
            qctx,
            f,
        )
    }

    /// The segment iterator skips deleted spans. Track physical positions for
    /// point reads and use the segment ID (not iteration order) for LWW.
    fn scan(
        &self,
        scan: Scan<'_>,
        qctx: &QueryExecutionContext,
        mut f: impl FnMut(Position, Span) -> Result<()>,
    ) -> Result<usize> {
        let Scan {
            files,
            hints,
            candidates,
            prefilter,
            survivors,
            skip_singles,
        } = scan;
        let mut scanned = 0;
        let has_parts = !self.parts.is_empty();
        let mut touched_segs = if has_parts {
            vec![false; self.segments.len()]
        } else {
            Vec::new()
        };
        if !skip_singles {
            for (seg_num, seg) in self.segments.iter().enumerate() {
                if !files.has_segment(seg_num) {
                    continue;
                }
                qctx.check()?;
                // trust a legacy segment's zone map only after its whole-file CRC.
                seg.verify_legacy_crc_before_prune()?;
                if hints.is_some_and(|h| !segment_may_match(&seg.zonemap, h, true)) {
                    continue;
                }
                scanned += 1;
                if has_parts {
                    touched_segs[seg_num] = true;
                }
                if let Some(ids) = candidates {
                    // Fully covered IVF search: verify only matching identities.
                    // Keep the row buffer bounded even if many rows share a trace.
                    use crate::storage::columnar_seg::ColMask;
                    let mut id_mem = PartListBudget::new(qctx, true);
                    id_mem.reserve((seg.zonemap.row_count as usize).saturating_mul(24))?;
                    let cols =
                        seg.read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
                    let traces = cols
                        .trace_ids
                        .as_deref()
                        .ok_or_else(|| DbError::Corruption("missing trace ids".into()))?;
                    let spans = cols
                        .span_ids
                        .as_deref()
                        .ok_or_else(|| DbError::Corruption("missing span ids".into()))?;
                    let mut matching =
                        traces
                            .iter()
                            .zip(spans)
                            .enumerate()
                            .filter_map(|(i, (&t, &s))| {
                                (ids.contains(&(t, s)) && !seg.is_row_deleted(i)).then_some(i as u32)
                            });
                    loop {
                        qctx.check()?;
                        let positions: Vec<_> = matching.by_ref().take(128).collect();
                        if positions.is_empty() {
                            break;
                        }
                        let rows = seg.read_spans_at_rows(&positions)?;
                        if rows.len() != positions.len() {
                            return Err(DbError::Corruption("IVF candidate count mismatch".into()));
                        }
                        for (row, sp) in positions.into_iter().zip(rows) {
                            f((seg_num, row as usize), sp)?;
                        }
                    }
                    continue;
                }
                let checked;
                let rows = if let Some(known) = survivors.and_then(|s| s.get(&seg_num)) {
                    Some(known)
                } else if let Some(prefilter) = prefilter {
                    checked = prefilter.rows(seg)?;
                    checked.as_ref()
                } else {
                    None
                };
                if let Some(rows) = rows {
                    let per_read = if seg.has_row_groups() {
                        PREFILTER_READ_ROWS
                    } else {
                        rows.len().max(1)
                    };
                    for part in rows.chunks(per_read) {
                        qctx.check()?;
                        let part: Vec<usize> = part.iter().map(|&r| r as usize).collect();
                        let mut read = 0usize;
                        let mut outcome = Ok(());
                        seg.visit_live_span_rows(&part, |row, sp| {
                            read += 1;
                            if outcome.is_ok() {
                                outcome = f((seg_num, row), sp);
                            }
                        })?;
                        outcome?;
                        if read != part.len() {
                            return Err(DbError::Corruption(
                                "prefiltered span row count mismatch".into(),
                            ));
                        }
                    }
                    continue;
                }
                let mut row = 0;
                seg.for_each_row_group(None, None, |batch| {
                    qctx.check()?;
                    for sp in batch {
                        while seg.is_row_deleted(row) {
                            row += 1;
                        }
                        f((seg_num, row), sp)?;
                        row += 1;
                    }
                    Ok(true)
                })?;
            }
            if files.has_memtable() {
                for (i, sp) in self.mem.iter().enumerate() {
                    qctx.check()?;
                    f((self.segments.len(), i), (**sp).clone())?;
                }
            }
        }
        if has_parts {
            // Join multi-part spans after memory rows. WHERE pushdown hints never skip files
            // referenced by a multi-part span because predicate fields may live in an older part.
            let charge_parts = !crate::cluster::apply_level::skip_eval_budget_active();
            for range in &self.part_batches {
                qctx.check()?;
                let mut seg_rows: std::collections::BTreeMap<usize, Vec<usize>> =
                    std::collections::BTreeMap::new();
                for list in &self.parts[range.clone()] {
                    for &(seg_num, row_idx) in list {
                        if seg_num < self.segments.len() {
                            if !touched_segs[seg_num] {
                                touched_segs[seg_num] = true;
                                scanned += 1;
                            }
                            seg_rows.entry(seg_num).or_default().push(row_idx);
                        }
                    }
                }
                let mut batch_mem = PartListBudget::new(qctx, charge_parts);
                let mut fetched: HashMap<Position, Span> = HashMap::new();
                for (seg_num, mut rows) in seg_rows {
                    qctx.check()?;
                    rows.sort_unstable();
                    rows.dedup();
                    batch_mem.reserve(
                        rows.len()
                            .saturating_mul(std::mem::size_of::<(Position, Span)>()),
                    )?;
                    let seg = &self.segments[seg_num];
                    let mut extra_bytes = 0usize;
                    seg.visit_live_span_rows(&rows, |row_idx, sp| {
                        extra_bytes = extra_bytes
                            .saturating_add(sp.output_text.len())
                            .saturating_add(sp.embedding.as_ref().map_or(0, |e| e.len() * 4));
                        fetched.insert((seg_num, row_idx), sp);
                    })?;
                    batch_mem.reserve(extra_bytes)?;
                }
                for i in range.clone() {
                    qctx.check()?;
                    let list = &self.parts[i];
                    let merged = self.join_positions(list, |pos| {
                        fetched
                            .remove(&pos)
                            .ok_or_else(|| DbError::Corruption("missing multi-part span row".into()))
                    })?;
                    if candidates
                        .as_ref()
                        .is_none_or(|ids| ids.contains(&(merged.trace_id, merged.span_id)))
                    {
                        f((self.segments.len() + 1, i), merged)?;
                    }
                }
                drop(fetched);
                drop(batch_mem);
            }
        }
        Ok(scanned)
    }
    fn rank(&self, pos: Position, sp: &Span) -> SpanRank {
        (
            span_lww_version(sp),
            span_is_lww_deleted(sp),
            self.segments.get(pos.0).map_or((1, (0, 0, 0)), |s| {
                if self.write_order {
                    (0, crate::storage::columnar_seg::segment_write_order_key(s))
                } else {
                    (0, (0, 0, s.zonemap.segment_id))
                }
            }),
            pos.1,
        )
    }
    fn read(&self, pos: Position) -> Result<Span> {
        if let Some(seg) = self.segments.get(pos.0) {
            seg.read_span_at(pos.1)?
                .ok_or_else(|| DbError::Corruption("missing vector winner".into()))
        } else if pos.0 == self.segments.len() {
            Ok((*self.mem[pos.1]).clone())
        } else {
            let list = self
                .parts
                .get(pos.1)
                .ok_or_else(|| DbError::Corruption("missing vector multi-part winner".into()))?;
            self.join_positions(list, |p| {
                self.segments
                    .get(p.0)
                    .ok_or_else(|| DbError::Corruption("missing multi-part segment".into()))?
                    .read_span_at(p.1)?
                    .ok_or_else(|| DbError::Corruption("missing vector winner".into()))
            })
        }
    }

    /// Rows a read can visit: every segment row, deleted or not, plus the memtable spans.
    fn stored_rows(&self) -> usize {
        self.segments.iter().fold(self.mem.len(), |rows, seg| {
            rows.saturating_add(seg.zonemap.row_count as usize)
        })
    }

    /// The spans of the covered files that a direct read of the top `k` asks the index about, or
    /// `None` to score these files exactly. The rows `prefilter` let through are kept in
    /// `survivors` for the exact read. `mem` pays for the returned set.
    #[allow(clippy::too_many_arguments)]
    fn index_scope(
        &self,
        index: &CoveringIndex,
        metric: VectorDistanceOp,
        dim: usize,
        k: usize,
        filtered: bool,
        hints: &PushdownHints,
        prefilter: Option<&Prefilter>,
        survivors: &mut Survivors<'_>,
        mem: &mut PartListBudget<'_>,
    ) -> Result<Option<IndexScope>> {
        use crate::storage::columnar_seg::ColMask;
        use crate::storage::vector::DistanceMetric;
        let desired = match metric {
            VectorDistanceOp::Cosine => DistanceMetric::Cosine,
            VectorDistanceOp::L2 => DistanceMetric::L2,
            VectorDistanceOp::Dot => DistanceMetric::Dot,
        };
        if index.ivf.dim() != dim
            || index.ivf.is_empty()
            || index.ivf.summary().metric != desired
            || k > MAX_INDEX_CANDIDATES
        {
            return Ok(None);
        }
        // The covered files that can hold a row that passes, and whether `survivors` lists its rows.
        let mut read: Vec<(usize, bool)> = Vec::new();
        let mut total = 0usize;
        let mut every_row = true;
        for (seg_num, seg) in self.segments.iter().enumerate() {
            if !index.files[seg_num] {
                continue;
            }
            mem.qctx.check()?;
            // Trust a legacy segment's zone map only after its whole-file CRC.
            seg.verify_legacy_crc_before_prune()?;
            let live = seg.live_row_count() as usize;
            if !segment_may_match(&seg.zonemap, hints, true) {
                every_row &= live == 0;
                continue;
            }
            let rows = match prefilter {
                Some(p) => p.rows(seg)?,
                None => None,
            };
            let passed = rows.as_ref().map_or(live, Vec::len);
            total = total.saturating_add(passed);
            if filtered && total > MAX_ALLOWED_IDS {
                return Ok(None);
            }
            every_row &= passed == live;
            read.push((seg_num, rows.is_some()));
            if let Some(rows) = rows {
                if survivors.mem.reserve(rows.len().saturating_mul(4)).is_err() {
                    return Ok(None);
                }
                survivors.rows.insert(seg_num, rows);
            }
        }
        if total < k || (filtered && total <= k.saturating_mul(16).max(EXACT_SURVIVORS)) {
            return Ok(None);
        }
        if every_row {
            return Ok(Some(IndexScope::EveryRow));
        }
        if mem.reserve(total.saturating_mul(ALLOWED_ID_BYTES)).is_err() {
            return Ok(None);
        }
        let mut allowed = HashSet::with_capacity(total);
        for (seg_num, listed) in read {
            mem.qctx.check()?;
            let seg = &self.segments[seg_num];
            let id_bytes = (seg.zonemap.row_count as usize).saturating_mul(24);
            if mem.reserve(id_bytes).is_err() {
                return Ok(None);
            }
            let cols = seg.read_projected_columns(ColMask(ColMask::TRACE_ID | ColMask::SPAN_ID))?;
            let (Some(traces), Some(spans)) = (cols.trace_ids.as_deref(), cols.span_ids.as_deref())
            else {
                return Err(DbError::Corruption("missing span id columns".into()));
            };
            let id = |row: usize| Some((*traces.get(row)?, *spans.get(row)?));
            if listed {
                let rows = survivors.rows.get(&seg_num).into_iter().flatten();
                allowed.extend(rows.filter_map(|&row| id(row as usize)));
            } else {
                let rows = (0..traces.len()).filter(|&row| !seg.is_row_deleted(row));
                allowed.extend(rows.filter_map(id));
            }
            mem.release(id_bytes);
        }
        Ok(Some(IndexScope::Spans(allowed)))
    }

    /// Candidates for a replicated entry that still reads the attached index.
    fn indexed_candidates(
        &self,
        metric: VectorDistanceOp,
        qvec: &[f32],
        k: usize,
        mem: &mut PartListBudget<'_>,
    ) -> Result<Option<HashSet<Id>>> {
        use crate::storage::vector::DistanceMetric;
        let Some(ivf) = &self.ivf else {
            return Ok(None);
        };
        let desired = match metric {
            VectorDistanceOp::Cosine => DistanceMetric::Cosine,
            VectorDistanceOp::L2 => DistanceMetric::L2,
            VectorDistanceOp::Dot => DistanceMetric::Dot,
        };
        if ivf.dim() != qvec.len()
            || ivf.is_empty()
            || ivf.summary().metric != desired
            || k > crate::query::cbo::DEFAULT_HYBRID_MAX_OVERFETCH
        {
            return Ok(None);
        }
        let count = k.saturating_mul(4).max(64).min(ivf.len() as usize);
        mem.reserve(count.saturating_mul(128))?;
        let (hits, _) = ivf.search_with_prefilter_stats_budgeted(
            qvec,
            count,
            0,
            None,
            None,
            4,
            Some(mem.qctx),
        )?;
        if hits.len() < k {
            return Ok(None);
        }
        Ok(Some(
            hits.into_iter().map(|h| (h.trace_id, h.span_id)).collect(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn query(
        &mut self,
        stmt: &SelectStmt,
        spec: &HybridOrderSpec,
        ctx: &mut EvalContext,
        policies: &[RlsPolicy],
        extensions: &[BuiltinColumnExtension],
        qctx: &QueryExecutionContext,
        start: Instant,
    ) -> Result<QueryResult> {
        self.parts.clear();
        self.part_batches.clear();
        let mut replicated_qctx;
        let qctx = if crate::cluster::apply_level::forwarded_apply_level()
            .is_some_and(|l| l >= crate::cluster::apply_level::LEVEL_VECTOR_RANK_READS_ROWS)
            && crate::engine::active_leader_trial().is_none()
            && qctx.deadline.is_some()
        {
            replicated_qctx = qctx.clone();
            replicated_qctx.deadline = None;
            &replicated_qctx
        } else {
            qctx
        };
        let join_parts = crate::cluster::apply_level::apply_semantics_at_least_forwarded(
            crate::cluster::apply_level::LEVEL_VECTOR_RANK_READS_ROWS,
        );
        let charge_parts = !crate::cluster::apply_level::skip_eval_budget_active();
        let mut parts_mem = PartListBudget::new(qctx, charge_parts);
        // What stays reserved when the read succeeds. A read that fails gives all of it back.
        let mut held = PartListBudget::new(qctx, true);
        held.adopt(std::mem::take(&mut self.charged));
        let k = stmt.offset.saturating_add(stmt.limit.unwrap()).max(1);
        let metric = spec.vector_metric.unwrap();
        let qvec = spec.query_vector.as_deref().unwrap();
        let mut hints = PushdownHints::default();
        let add_hints = |expr: &Expr, hints: &mut PushdownHints| {
            if !self.direct {
                // An entry skips the same files as before.
                crate::query::planner::extract_pushdown_hints(expr, hints);
                return;
            }
            for term in split_and_conjuncts_vec(expr) {
                if reads_only_span_cols(&term, stmt.from_alias.as_deref()) {
                    crate::query::planner::extract_pushdown_hints(&term, hints);
                }
            }
        };
        if let Some(w) = &stmt.where_clause {
            match super::reduced_where_for_plan_hints(
                w,
                extensions,
                ctx,
                ctx.span_alter_step_covered,
            ) {
                Some(Some(rw)) => {
                    let folded = crate::query::planner::fold_constant_expr(rw);
                    if matches!(folded, Expr::Literal(Literal::Bool(false))) {
                        add_hints(w, &mut hints);
                    } else {
                        add_hints(&folded, &mut hints);
                    }
                }
                Some(None) => {}
                None => {
                    add_hints(w, &mut hints);
                }
            }
        }
        let mut winners: HashMap<SpanLwwKey, (SpanRank, Position, bool)> = HashMap::new();
        if self.lww {
            let mut raw_parts: HashMap<SpanLwwKey, (usize, Vec<(SpanRank, Position)>)> =
                HashMap::new();
            self.visit(None, false, qctx, |pos, sp| {
                let key = sp.lww_key();
                let rank = self.rank(pos, &sp);
                let partial = join_parts && !rank.1 && sp.has_incomplete_partial_mask();
                if let Some((old_rank, old_pos, old_partial)) = winners.get_mut(&key) {
                    if rank > *old_rank {
                        let prev = (*old_rank, *old_pos);
                        *old_rank = rank;
                        *old_pos = pos;
                        *old_partial = partial;
                        if join_parts {
                            if partial {
                                match raw_parts.entry(key) {
                                    std::collections::hash_map::Entry::Occupied(mut e) => {
                                        let delta = std::mem::size_of::<(SpanRank, Position)>();
                                        parts_mem.reserve(delta)?;
                                        let (charged, list) = e.get_mut();
                                        *charged = charged.saturating_add(delta);
                                        list.push((rank, pos));
                                    }
                                    std::collections::hash_map::Entry::Vacant(e) => {
                                        let cost = 128
                                            + e.key().tenant_scope.len()
                                            + e.key().raw_span_id.as_ref().map_or(0, String::len)
                                            + 2 * std::mem::size_of::<(SpanRank, Position)>();
                                        parts_mem.reserve(cost)?;
                                        e.insert((cost, vec![prev, (rank, pos)]));
                                    }
                                }
                            } else if let Some((charged, _)) = raw_parts.remove(&key) {
                                parts_mem.release(charged);
                            }
                        }
                    } else if join_parts && *old_partial {
                        let best = (*old_rank, *old_pos);
                        match raw_parts.entry(key) {
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                let delta = std::mem::size_of::<(SpanRank, Position)>();
                                parts_mem.reserve(delta)?;
                                let (charged, list) = e.get_mut();
                                *charged = charged.saturating_add(delta);
                                list.push((rank, pos));
                            }
                            std::collections::hash_map::Entry::Vacant(e) => {
                                let cost = 128
                                    + e.key().tenant_scope.len()
                                    + e.key().raw_span_id.as_ref().map_or(0, String::len)
                                    + 2 * std::mem::size_of::<(SpanRank, Position)>();
                                parts_mem.reserve(cost)?;
                                e.insert((cost, vec![best, (rank, pos)]));
                            }
                        }
                    }
                } else {
                    held.reserve(
                        256 + key.tenant_scope.len()
                            + key.raw_span_id.as_ref().map_or(0, String::len),
                    )?;
                    winners.insert(key, (rank, pos, partial));
                }
                Ok(())
            })?;
            let tombs = if !self.lww_tombstones.is_empty() && !winners.is_empty() {
                self.lww_tombstones
                    .lookup_many(winners.keys(), self.key_ring.as_ref())?
            } else {
                HashMap::new()
            };
            if !tombs.is_empty() {
                winners.retain(|k, &mut ((ver, _, _, _), _, _)| {
                    tombs.get(k).is_none_or(|&tv| ver > tv)
                });
            }
            if !raw_parts.is_empty() {
                let mut part_lists: Vec<Vec<Position>> = Vec::new();
                for (key, (charged, mut list)) in raw_parts {
                    list.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
                    let tomb_ver = tombs.get(&key).copied();
                    let cut = list
                        .iter()
                        .position(|(r, _)| r.1 || tomb_ver.is_some_and(|tv| r.0 <= tv))
                        .unwrap_or(list.len());
                    list.truncate(cut);
                    if list.len() <= 1 {
                        parts_mem.release(charged);
                        continue;
                    }
                    winners.remove(&key);
                    let positions: Vec<Position> = list.into_iter().map(|(_, p)| p).collect();
                    let keep_cost = std::mem::size_of::<Vec<Position>>()
                        + positions.len().saturating_mul(std::mem::size_of::<Position>());
                    if charged > keep_cost {
                        parts_mem.release(charged - keep_cost);
                    } else {
                        parts_mem.reserve(keep_cost - charged)?;
                    }
                    part_lists.push(positions);
                }
                part_lists.sort_unstable_by_key(|list| list[0]);
                self.parts = part_lists;
                self.part_batches = self.build_part_batches()?;
                parts_mem.reserve(
                    self.part_batches
                        .len()
                        .saturating_mul(std::mem::size_of::<std::ops::Range<usize>>()),
                )?;
            }
        }
        let skip_singles = self.lww && winners.is_empty();
        let live = |pos: Position, sp: &Span| {
            !self.lww
                || pos.0 > self.segments.len()
                || (!span_is_lww_deleted(sp)
                    && winners.get(&sp.lww_key()).map(|(r, _, _)| r)
                        == Some(&self.rank(pos, sp)))
        };
        let raw_attr_map_mask = ctx.span_raw_attr_map_mask;
        let row_for = |sp: &Span| {
            let mut row = span_to_row_with_exts_with_raw_maps(sp, extensions, raw_attr_map_mask);
            if let Some(alias) = &stmt.from_alias {
                let qualified: Vec<_> = row
                    .iter()
                    .map(|(k, v)| (format!("{alias}.{k}"), v.clone()))
                    .collect();
                row.extend(qualified);
            }
            row
        };

        // A candidate filter usually needs only scalar fields. Avoid expanding
        // every 1,536-element vector into copied JSON values in temporary rows.
        // This plan admits one span source, including an alias. Inspect
        // qualified references inside casts, functions and compound predicates.
        let mut filter_cols = Vec::new();
        if let Some(expr) = &stmt.where_clause {
            collect_col_refs_deep_expr(expr, &mut filter_cols);
        }
        let need_embedding = policies.iter().map(|p| &p.filter_column)
            .chain(&filter_cols)
            .any(|col| col.rsplit('.').next().is_some_and(|s| s.eq_ignore_ascii_case("embedding")));
        let filtered_row = |sp: &mut Span| {
            let embedding = (!need_embedding).then(|| sp.embedding.take());
            let row = row_for(sp);
            if let Some(value) = embedding {
                sp.embedding = value;
            }
            row
        };
        let parsed = spec.bm25_query.as_deref().map(ParsedBm25Query::parse);
        let mut stats = parsed.as_ref().map(ParsedBm25Query::new_accum);
        let mut scratch = parsed.as_ref().map(ParsedBm25Query::new_accum);
        let column = spec
            .bm25_column
            .as_deref()
            .map(|s| s.rsplit('.').next().unwrap_or(s).to_ascii_lowercase());
        let linked_map = if let Some(ref lsm_snap) = self.eval_lsm_snap {
            collect_linked_searchable_text_from_snapshot(lsm_snap, qctx)?
        } else {
            HashMap::new()
        };
        // The linked text is charged as `collect_linked_searchable_text_from_snapshot` keeps it.
        held.adopt(
            linked_map
                .values()
                .flat_map(|(texts, _)| texts)
                .map(|text| text.len().saturating_add(64))
                .sum(),
        );
        let nulls_first = stmt.order_by.first().is_some_and(|ob| ob.nulls_first == Some(true));
        let accumulate = |p: &ParsedBm25Query, acc: &mut ExactBm25PartitionAccum, sp: &Span| {
            if let Some(col) = &column {
                let text = span_bm25_column_text(sp, col, extensions);
                p.accumulate_document(acc, sp.trace_id, sp.span_id, &[text.as_ref()], &[], true);
            } else {
                accumulate_span_bm25(
                    p,
                    acc,
                    sp,
                    linked_map.get(&(sp.trace_id, sp.span_id)),
                    &mut Vec::new(),
                    true,
                );
            }
        };
        // Corpus statistics are computed before the WHERE restriction, but
        // only over spans visible under the caller's policies.
        if let (Some(p), Some(acc)) = (&parsed, &mut stats) {
            self.visit(None, skip_singles, qctx, |pos, mut sp| {
                if !live(pos, &sp) {
                    return Ok(());
                }
                let bytes = crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?;
                let mut row_mem = PartListBudget::new(qctx, true);
                qctx.check()?;
                row_mem.reserve(bytes)?;
                let visible = if policies.is_empty() {
                    true
                } else {
                    let row = filtered_row(&mut sp);
                    let row_bytes = estimate_rowmap_bytes(&row);
                    row_mem.reserve(row_bytes)?;
                    let ok = row_satisfies_rls(&row, policies);
                    row_mem.release(row_bytes);
                    ok
                };
                if visible {
                    let old_prefixes = acc.prefix_dfs.len();
                    let retained = if let Some(col) = &column {
                        let text = span_bm25_column_text(&sp, col, extensions);
                        p.accumulate_document_stats(acc, &[text.as_ref()], &[])
                    } else {
                        accumulate_span_bm25_stats(
                            p,
                            acc,
                            &sp,
                            linked_map.get(&(sp.trace_id, sp.span_id)),
                            &mut Vec::new(),
                        )
                    };
                    let charge = if crate::cluster::apply_level::skip_eval_budget_active() {
                        acc.prefix_dfs
                            .len()
                            .saturating_sub(old_prefixes)
                            .saturating_mul(96)
                    } else {
                        retained
                    };
                    held.reserve(charge)?;
                }
                Ok(())
            })?;
        }
        let check_vector_widths =
            !crate::cluster::apply_level::legacy_vector_width_mismatch_active();
        let need_row = !policies.is_empty() || stmt.where_clause.is_some();
        // Not with several stored versions of a span: there the exact read stays as it is.
        let prefilter = (self.direct && !self.lww && need_row)
            .then(|| Prefilter::new(stmt, policies, extensions, ctx))
            .flatten();
        let visible_matched_width = std::cell::Cell::new(0usize);
        let visible_mismatched_rows = std::cell::Cell::new(0usize);
        let visible_mismatched_widths =
            std::cell::RefCell::new(std::collections::BTreeSet::<usize>::new());
        let record_width_stats = std::cell::Cell::new(check_vector_widths);
        // A direct read computes the distance only for a row that passes the policies and `WHERE`.
        // An entry computes it first: below the level that checks widths, a row without a distance
        // is skipped before `WHERE` can fail on it.
        let distance_last = self.direct && check_vector_widths;
        let distance = |sp: &Span| {
            sp.embedding
                .as_deref()
                .and_then(|e| exact_vector_distance(e, qvec, metric))
        };
        // One visited row: `None` when it is not live, fails RLS or WHERE, or is skipped before
        // the filter; otherwise its finite BM25 score (`RRF` only) and its vector distance.
        let mut eval_row = |pos: Position, sp: &mut Span| -> Result<RowLegs> {
            if !live(pos, &*sp) {
                return Ok(None);
            }
            let emb_len = sp
                .embedding
                .as_deref()
                .filter(|e| !e.is_empty())
                .map(<[f32]>::len);
            let mut dist = if distance_last { None } else { distance(&*sp) };
            if parsed.is_none()
                && dist.is_none()
                && !nulls_first
                && (!check_vector_widths || emb_len.is_none())
            {
                return Ok(None);
            }
            let bytes = if need_row || parsed.is_some() {
                crate::engine::hydrate_span_with_handle(sp, &self.merkle)?
            } else {
                0
            };
            let mut row_mem = PartListBudget::new(qctx, true);
            row_mem.reserve(bytes)?;
            let pass = if need_row {
                let row = filtered_row(&mut *sp);
                let row_bytes = estimate_rowmap_bytes(&row);
                row_mem.reserve(row_bytes)?;
                let pass = row_satisfies_rls(&row, policies)
                    && stmt
                        .where_clause
                        .as_ref()
                        .is_none_or(|w| eval_bool(w, &row, ctx));
                row_mem.release(row_bytes);
                pass
            } else {
                true
            };
            let error = ctx.take_eval_error();
            if distance_last && (pass || error.is_some()) {
                dist = distance(&*sp);
            }
            if let Some(error) = error {
                // A row without a distance is read only to count vector widths. In a direct read
                // it is left out when `WHERE` fails on it. A limit of the query or a missing
                // permission still ends the read, and so does a failure on a row that ranks.
                let only_counted = parsed.is_none() && dist.is_none() && !nulls_first;
                if distance_last && only_counted && !ends_direct_read(&error) {
                    return Ok(None);
                }
                return Err(error);
            }
            if pass
                && record_width_stats.get()
                && let Some(len) = emb_len
            {
                if len == qvec.len() {
                    visible_matched_width.set(visible_matched_width.get().saturating_add(1));
                } else {
                    visible_mismatched_rows
                        .set(visible_mismatched_rows.get().saturating_add(1));
                    visible_mismatched_widths.borrow_mut().insert(len);
                }
            }
            if parsed.is_none() && dist.is_none() && !nulls_first {
                return Ok(None);
            }
            let mut score = None;
            if pass && let (Some(p), Some(corpus), Some(doc)) = (&parsed, &stats, &mut scratch) {
                accumulate(p, doc, &*sp);
                if let Some(hit) = doc.matches.pop() {
                    score = Some(p.score_document(corpus, hit)).filter(|s| s.is_finite());
                }
                doc.prefix_dfs.clear();
            }
            Ok(pass.then_some((score, dist.map(f64::from))))
        };
        let filtered_scan = Scan {
            hints: Some(&hints),
            prefilter: prefilter.as_ref(),
            skip_singles,
            ..Scan::default()
        };
        let mut windowed = None;
        // `RRF` first keeps only a window of each leg ([`RrfWindows`]) and falls back to fusing
        // the full legs when the windows cannot prove the result. Not while applying a replicated
        // log entry, so an entry an older version applied applies the same way, and not with a
        // volatile WHERE, which could pass different rows on the second read. Only when the full
        // legs could need more than half of the memory left: otherwise one read of the full legs
        // fits the budget and costs less than the windows' second read.
        if parsed.is_some()
            && !crate::engine::in_replicated_apply()
            && crate::cluster::multi_raft::current_raft_apply_entry().is_none()
            && !stmt
                .where_clause
                .as_ref()
                .is_some_and(expr_contains_volatile_function)
            && full_legs_may_exceed_budget(self.stored_rows(), qctx)
            && let Some(mut fusion) =
                RrfWindows::new(k, spec.rrf_k, spec.bm25_weight, spec.vec_weight, qctx)
        {
            let first = self.scan(filtered_scan, qctx, |pos, mut sp| {
                let id = (sp.trace_id, sp.span_id);
                if let Some((score, dist)) = eval_row(pos, &mut sp)? {
                    fusion.observe(id, pos, score, dist)?;
                }
                Ok(())
            })?;
            if check_vector_widths && qctx.vector_width_report.is_none() {
                check_or_report_vector_widths(
                    qvec.len(),
                    visible_matched_width.get(),
                    &visible_mismatched_widths.borrow(),
                    qctx,
                )?;
            }
            if fusion.needs_count() {
                record_width_stats.set(false);
                fusion.start_count()?;
                self.scan(filtered_scan, qctx, |pos, mut sp| {
                    let id = (sp.trace_id, sp.span_id);
                    if let Some((score, dist)) = eval_row(pos, &mut sp)? {
                        fusion.count(id, score, dist)?;
                    }
                    Ok(())
                })?;
                record_width_stats.set(check_vector_widths);
            }
            windowed = fusion.fuse().map(|ranked| (ranked, first));
            drop(fusion);
            if windowed.is_some() {
                qctx.exec_stats.note_rrf_window_answer();
            } else {
                visible_matched_width.set(0);
                visible_mismatched_rows.set(0);
                visible_mismatched_widths.borrow_mut().clear();
            }
        }
        let mut index_answered = false;
        let (ranked, scanned) = if let Some(found) = windowed {
            found
        } else {
            let cap = if parsed.is_some() {
                // Keep all filtered leg hits (budgeted per Hit) so streaming RRF agrees
                // bit-for-bit with generic rank_fusion across every corpus size.
                usize::MAX
            } else {
                k
            };
            let mut vectors = BinaryHeap::new();
            let mut lexical = BinaryHeap::new();
            let mut vectors_mem = PartListBudget::new(qctx, true);
            let mut lexical_mem = PartListBudget::new(qctx, true);
            // A direct read asks the index about the files it covers. The answer counts only when
            // `k` rows the index named pass every check: then a covered row it did not name is
            // farther away than all of them, as far as the index ranks right. Rows of the
            // memtable and of other files do not count. They are always read, below.
            let mut rest = filtered_scan;
            let mut covered_scanned = 0usize;
            let mut scope_mem = PartListBudget::new(qctx, true);
            let mut survivors = Survivors {
                rows: HashMap::new(),
                mem: PartListBudget::new(qctx, true),
            };
            if let Some(index) = &self.index
                && !nulls_first
                && stmt.order_by.len() == 1
                // The second search and the exact read check `WHERE` again.
                && !stmt
                    .where_clause
                    .as_ref()
                    .is_some_and(expr_contains_volatile_function)
                && let Some(scope) = self.index_scope(
                    index,
                    metric,
                    qvec.len(),
                    k,
                    need_row,
                    &hints,
                    prefilter.as_ref(),
                    &mut survivors,
                    &mut scope_mem,
                )?
            {
                // Such a read did not ask the index before and needed less memory.
                let was_exact =
                    need_row || !self.mem.is_empty() || index.files.contains(&false);
                for search in index.searches(k) {
                    let mut hits_mem = PartListBudget::new(qctx, true);
                    let mut named = 0usize;
                    let attempt = hits_mem
                        .reserve(search.0.saturating_mul(128))
                        .and_then(|()| index.nearest(qvec, search, scope.allowed(), qctx))
                        .and_then(|ids| {
                            if ids.len() < k {
                                return Ok(0);
                            }
                            let covered = Scan {
                                files: Files::Covered(&index.files),
                                hints: Some(&hints),
                                candidates: Some(&ids),
                                ..Scan::default()
                            };
                            self.scan(covered, qctx, |pos, mut sp| {
                                let id = (sp.trace_id, sp.span_id);
                                if let Some((_, Some(value))) = eval_row(pos, &mut sp)? {
                                    named += 1;
                                    let hit = Hit {
                                        value,
                                        id,
                                        pos,
                                        span_first: false,
                                        raw_span_id: None,
                                    };
                                    retain(&mut vectors, hit, cap, &mut vectors_mem)?;
                                }
                                Ok(())
                            })
                        });
                    let ask_again = match attempt {
                        Ok(scanned) if named >= k => {
                            covered_scanned = scanned;
                            index_answered = true;
                            qctx.exec_stats.note_vector_index_answer();
                            rest.files = Files::Uncovered(&index.files);
                            break;
                        }
                        Ok(_) => true,
                        Err(DbError::ResourceExhausted(_)) if was_exact => false,
                        Err(error) => return Err(error),
                    };
                    vectors_mem.release_all();
                    vectors.clear();
                    visible_matched_width.set(0);
                    visible_mismatched_rows.set(0);
                    visible_mismatched_widths.borrow_mut().clear();
                    if !ask_again {
                        break;
                    }
                }
            }
            drop(scope_mem);
            rest.survivors = Some(&survivors.rows);
            let mut restrict = if !nulls_first
                && stmt.where_clause.is_none()
                && policies.is_empty()
                && stmt.order_by.len() == 1
            {
                self.indexed_candidates(metric, qvec, k, &mut held)?
            } else {
                None
            };
            let scanned = loop {
                let restricted = Scan {
                    candidates: restrict.as_ref(),
                    ..rest
                };
                let scanned = self.scan(restricted, qctx, |pos, mut sp| {
                    let id = (sp.trace_id, sp.span_id);
                    if restrict.as_ref().is_some_and(|ids| !ids.contains(&id)) {
                        return Ok(());
                    }
                    let Some((score, dist)) = eval_row(pos, &mut sp)? else {
                        return Ok(());
                    };
                    let rank_val = match dist {
                        Some(v) => Some(v),
                        None if nulls_first && parsed.is_none() => Some(f64::NEG_INFINITY),
                        None => None,
                    };
                    if let Some(value) = rank_val {
                        retain(
                            &mut vectors,
                            Hit {
                                value,
                                id,
                                pos,
                                span_first: stmt.order_by.len() > 1,
                                raw_span_id: if stmt.order_by.len() > 1 {
                                    sp.raw_span_id().map(Box::from)
                                } else {
                                    None
                                },
                            },
                            cap,
                            &mut vectors_mem,
                        )?;
                    }
                    if let Some(score) = score {
                        retain(
                            &mut lexical,
                            Hit {
                                value: -score,
                                id,
                                pos,
                                span_first: false,
                                raw_span_id: None,
                            },
                            cap,
                            &mut lexical_mem,
                        )?;
                    }
                    Ok(())
                })?;
                if restrict.is_none() || vectors.len() >= k {
                    if restrict.is_some() {
                        index_answered = true;
                        qctx.exec_stats.note_vector_index_answer();
                    }
                    break scanned;
                }
                vectors_mem.release_all();
                vectors.clear();
                visible_matched_width.set(0);
                visible_mismatched_rows.set(0);
                visible_mismatched_widths.borrow_mut().clear();
                restrict = None;
            };
            let scanned = scanned + covered_scanned;
            drop(survivors);
            let mut ranked = Vec::new();
            if parsed.is_some() {
                let fuse_bytes = (vectors.len() + lexical.len()).saturating_mul(192);
                let mut fuse_mem = PartListBudget::new(qctx, true);
                fuse_mem.reserve(fuse_bytes)?;
                let positions: HashMap<_, _> = vectors
                    .iter()
                    .chain(lexical.iter())
                    .map(|h| (h.id, h.pos))
                    .collect();
                let bm: Vec<_> = lexical
                    .into_iter()
                    .map(|h| (h.id.0, h.id.1, -h.value))
                    .collect();
                let vec: Vec<_> = vectors
                    .into_iter()
                    .map(|h| (h.id.0, h.id.1, h.value as f32))
                    .collect();
                for h in
                    fuse_hybrid_rrf(&bm, &vec, k, spec.rrf_k, spec.bm25_weight, spec.vec_weight)
                {
                    ranked.push((
                        positions[&(h.trace_id, h.span_id)],
                        Some(h.rrf_score),
                        h.bm25_score,
                    ));
                }
                drop(positions);
                drop(bm);
                drop(vec);
                let retained_bytes = ranked
                    .len()
                    .saturating_mul(std::mem::size_of::<(Position, Option<f64>, Option<f64>)>());
                fuse_mem.adopt(vectors_mem.keep());
                fuse_mem.adopt(lexical_mem.keep());
                fuse_mem.release(fuse_mem.bytes.saturating_sub(retained_bytes));
                held.adopt(fuse_mem.keep());
            } else {
                ranked.extend(
                    vectors
                        .into_sorted_vec()
                        .into_iter()
                        .map(|h| (h.pos, None, None)),
                );
                held.adopt(vectors_mem.keep());
            }
            (ranked, scanned)
        };
        let matched_w = visible_matched_width.get();
        let mismatched_w = visible_mismatched_rows.get();
        let mismatched_dims = visible_mismatched_widths.into_inner();
        if check_vector_widths {
            check_or_report_vector_widths(qvec.len(), matched_w, &mismatched_dims, qctx)?;
        }
        let extra_json = if check_vector_widths && !index_answered && matched_w > 0 && mismatched_w > 0 {
            let total_with_vec = matched_w.saturating_add(mismatched_w);
            let mut meta = std::collections::BTreeMap::new();
            meta.insert(
                "vector_leg_matched_rows".into(),
                JsonValue::Int(matched_w as i64),
            );
            meta.insert(
                "vector_leg_total_rows".into(),
                JsonValue::Int(total_with_vec as i64),
            );
            meta.insert(
                "vector_leg_mismatched_rows".into(),
                JsonValue::Int(mismatched_w as i64),
            );
            meta.insert(
                "vector_leg_coverage".into(),
                JsonValue::String(format!(
                    "vector leg covered {matched_w} of {total_with_vec} rows"
                )),
            );
            Some(JsonValue::Object(meta))
        } else {
            None
        };
        let mut output = Vec::new();
        let mut rrf = HashMap::new();
        let mut bm = HashMap::new();
        for (pos, score, text) in ranked
            .into_iter()
            .skip(stmt.offset)
            .take(stmt.limit.unwrap())
        {
            qctx.check()?;
            let mut sp = self.read(pos)?;
            let added = crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?;
            let emb_bytes = sp
                .embedding
                .as_ref()
                .map_or(0, |e| e.len() * std::mem::size_of::<JsonValue>());
            held.reserve(added.saturating_add(emb_bytes))?;
            let row = row_for(&sp);
            held.reserve(estimate_rowmap_bytes(&row).saturating_mul(2))?;
            if let Some(score) = score {
                let id = (
                    sp.display_trace_id().into_owned(),
                    sp.display_span_id().into_owned(),
                );
                rrf.insert(id.clone(), score);
                if let Some(text) = text {
                    bm.insert(id, text);
                }
            }
            output.push(row);
        }
        if let Some(key) = extract_canonical_rrf_args_key(stmt)
            && let Some(query) = &spec.bm25_query
        {
            let extra = ctx.extras.get_or_insert_with(Default::default);
            extra.hybrid_rrf_scores = Some(Arc::new((key, rrf)));
            extra.hybrid_bm25_scores = Some(Arc::new((column, query.clone(), bm)));
        }
        self.parts.clear();
        self.part_batches.clear();
        drop(parts_mem);
        let fields = super::builtin_wildcard_columns("spans", extensions);
        let (columns, projected) =
            execute_projection_with_source(stmt, &fields, output, ctx, None)?;
        if let Some(error) = ctx.take_eval_error() {
            return Err(error);
        }
        held.keep();
        Ok(QueryResult {
            columns,
            rows: projected.into_iter().map(|(v, _, _)| v).collect(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.,
            segments_scanned: scanned,
            segments_pruned: self.segments.len().saturating_sub(scanned),
            text_output: None,
            extra_json,
        })
    }
}

#[cfg(test)]
mod rrf_window_tests {
    use super::*;

    /// xorshift64*: reproducible corpora without a random-number dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    #[derive(Clone, Copy)]
    struct Row {
        id: Id,
        bm25: Option<f64>,
        dist: Option<f32>,
    }

    /// Span `n`. Trace IDs repeat every 7 spans, so ties on a value fall through to the span ID.
    fn id(n: u64) -> Id {
        (
            TraceId(u128::from(n % 7).to_be_bytes()),
            SpanId(n.to_be_bytes()),
        )
    }

    /// (span, RRF score bits, BM25 score bits) of each fused hit.
    type Fused = Vec<(Id, u64, Option<u64>)>;

    fn full(rows: &[Row], k: usize, rrf_k: f64, wb: f64, wv: f64) -> Fused {
        let bm: Vec<_> = rows
            .iter()
            .filter_map(|r| r.bm25.map(|s| (r.id.0, r.id.1, s)))
            .collect();
        let vec: Vec<_> = rows
            .iter()
            .filter_map(|r| r.dist.map(|d| (r.id.0, r.id.1, d)))
            .collect();
        fuse_hybrid_rrf(&bm, &vec, k, rrf_k, wb, wv)
            .into_iter()
            .map(|h| {
                (
                    (h.trace_id, h.span_id),
                    h.rrf_score.to_bits(),
                    h.bm25_score.map(f64::to_bits),
                )
            })
            .collect()
    }

    /// Both reads over `rows` under `budget` bytes; `None` when the windows fall back.
    fn windowed(
        rows: &[Row],
        k: usize,
        rrf_k: f64,
        wb: f64,
        wv: f64,
        budget: usize,
    ) -> Option<Fused> {
        let qctx = QueryExecutionContext::new(None, budget, None);
        let mut fusion = RrfWindows::new(k, rrf_k, wb, wv, &qctx)?;
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from))
                .unwrap();
        }
        if fusion.needs_count() {
            fusion.start_count().unwrap();
            for r in rows {
                fusion
                    .count(r.id, r.bm25, r.dist.map(f64::from))
                    .unwrap();
            }
        }
        let ranked = fusion.fuse();
        drop(fusion);
        assert_eq!(
            qctx.used_bytes.load(AtomicOrdering::Relaxed),
            0,
            "every window charge is released"
        );
        ranked.map(|ranked| {
            ranked
                .into_iter()
                .map(|(pos, score, bm25)| {
                    (
                        rows[pos.1].id,
                        score.expect("an RRF score").to_bits(),
                        bm25.map(f64::to_bits),
                    )
                })
                .collect()
        })
    }

    #[test]
    fn window_size_follows_the_clamped_parameters() {
        assert_eq!(rrf_window(10, 60.0, 1.0, 1.0), Some(81));
        assert_eq!(rrf_window(10, 60.0, 0.0, 1.0), Some(11));
        assert_eq!(rrf_window(10, 60.0, 2.0, 1.0), Some(46));
        assert_eq!(rrf_window(1, 0.0, 1.0, 1.0), Some(3));
        // Non-finite or negative parameters are clamped as `compute_rrf_score` clamps them.
        assert_eq!(rrf_window(10, f64::NAN, 1.0, f64::INFINITY), Some(11));
        assert_eq!(rrf_window(10, 60.0, 0.0, 0.0), None);
        assert_eq!(rrf_window(10, 60.0, -1.0, f64::NAN), None);
        assert_eq!(rrf_window(1 << 20, 60.0, 1.0, 1.0), None);
    }

    /// Random corpora with tied values, missing and non-finite leg values, zero weights and
    /// repeated span IDs: whenever the windows answer, the answer is the full fusion bit for bit,
    /// and with positive weights and distinct IDs they always answer.
    #[test]
    fn windows_match_full_fusion_on_random_corpora() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let weights = [0.0, 0.5, 1.0, 2.0];
        let rrf_ks = [0.0, 1.0, 60.0];
        let (mut answered, mut fell_back) = (0usize, 0usize);
        for _ in 0..10_000 {
            let n = rng.below(401) as usize;
            let repeats = rng.below(4) == 0;
            let mut rows: Vec<Row> = Vec::with_capacity(n);
            for i in 0..n {
                let span = if repeats && i > 0 && rng.below(5) == 0 {
                    rows[rng.below(i as u64) as usize].id
                } else {
                    id(i as u64)
                };
                let bm25 = match rng.below(40) {
                    0 => Some(f64::INFINITY),
                    1..=9 => None,
                    _ => Some(0.5 + rng.below(12) as f64 * 0.25),
                };
                let dist = match rng.below(40) {
                    0 => Some(f32::NAN),
                    1..=7 => None,
                    _ => Some(rng.below(16) as f32 / 8.0),
                };
                rows.push(Row {
                    id: span,
                    bm25,
                    dist,
                });
            }
            let k = 1 + rng.below(100) as usize;
            let rrf_k = rrf_ks[rng.below(3) as usize];
            let wb = weights[rng.below(4) as usize];
            let wv = weights[rng.below(4) as usize];
            let want = full(&rows, k, rrf_k, wb, wv);
            match windowed(&rows, k, rrf_k, wb, wv, 256 << 20) {
                Some(got) => {
                    answered += 1;
                    assert_eq!(
                        got, want,
                        "n={n} k={k} rrf_k={rrf_k} wb={wb} wv={wv} repeats={repeats}"
                    );
                }
                None => {
                    fell_back += 1;
                    assert!(
                        wb <= 0.0 || wv <= 0.0 || repeats,
                        "positive weights and distinct IDs must not fall back: \
                         n={n} k={k} rrf_k={rrf_k} wb={wb} wv={wv}"
                    );
                }
            }
        }
        assert!(answered > 7_000, "answered {answered}, fell back {fell_back}");
    }

    /// The BM25 leader ranks 151st by distance, behind 150 spans that each have two stored rows.
    /// Its vector rank counts each of those spans once, as the full fusion does.
    #[test]
    fn repeated_rows_ahead_of_a_window_span_count_once() {
        let mut rows = Vec::new();
        for j in 0..150u64 {
            for copy in 0..2u64 {
                rows.push(Row {
                    id: id(j),
                    bm25: None,
                    dist: Some((j * 2 + copy) as f32),
                });
            }
        }
        rows.push(Row {
            id: id(1_000),
            bm25: Some(10.0),
            dist: Some(400.0),
        });
        for m in 0..100u64 {
            rows.push(Row {
                id: id(2_000 + m),
                bm25: Some(1.0),
                dist: None,
            });
        }
        let got = windowed(&rows, 10, 60.0, 1.0, 1.0, 256 << 20).expect("windows answer");
        assert_eq!(got, full(&rows, 10, 60.0, 1.0, 1.0));
        assert_eq!(got[0].0, id(1_000));
        let want = compute_rrf_score(Some(1), Some(151), 60.0, 1.0, 1.0);
        assert_eq!(got[0].1, want.to_bits(), "vector rank 151, not 1 + 150 x 2 rows");
    }

    /// A span whose BM25 value is on a row the first read saw only before the span entered
    /// the vector window: the windows cannot score it, so they fall back.
    #[test]
    fn a_leg_value_unseen_by_the_first_read_falls_back() {
        let mut rows = vec![Row {
            id: id(7),
            bm25: Some(0.1),
            dist: None,
        }];
        for m in 0..200u64 {
            rows.push(Row {
                id: id(100 + m),
                bm25: Some(5.0 + m as f64),
                dist: Some(50.0 + m as f32),
            });
        }
        rows.push(Row {
            id: id(7),
            bm25: None,
            dist: Some(0.0),
        });
        assert_eq!(windowed(&rows, 10, 60.0, 1.0, 1.0, 256 << 20), None);
    }

    /// With one zero weight and fewer than `k` spans in the other leg, zero-score spans fill
    /// the top `k` in span ID order from outside the windows, so the windows fall back.
    #[test]
    fn zero_weight_leg_with_a_short_other_leg_falls_back() {
        let mut rows: Vec<Row> = (0..50u64)
            .map(|m| Row {
                id: id(m),
                bm25: Some(1.0 + m as f64),
                dist: None,
            })
            .collect();
        rows.push(Row {
            id: id(500),
            bm25: None,
            dist: Some(0.5),
        });
        assert_eq!(windowed(&rows, 10, 60.0, 0.0, 1.0, 256 << 20), None);
        assert_eq!(full(&rows, 10, 60.0, 0.0, 1.0).len(), 10);
    }

    /// When the legs agree, the windows hold everything the fusion needs: 100,000 spans fit in
    /// a 64 KiB budget, where keeping every leg hit would need more than 50 MB.
    #[test]
    fn agreeing_legs_fuse_in_memory_independent_of_the_span_count() {
        let n = 100_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some((n - i) as f64),
                dist: Some(i as f32),
            })
            .collect();
        let got = windowed(&rows, 10, 60.0, 1.0, 1.0, 64 << 10).expect("fits the budget");
        assert_eq!(got, full(&rows, 10, 60.0, 1.0, 1.0));
    }

    /// When the legs rank spans in unrelated orders, the second read keeps one entry for each
    /// distinct span outside a window that ranks ahead of the deepest window span it looks up in
    /// that leg. That is most of a leg, so this memory grows with the span count. The expected
    /// charge comes from independently sorted legs.
    #[test]
    fn second_read_holds_one_entry_per_span_ahead_of_the_deepest_lookup() {
        let n = 3_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some(1.0 + (i % 3) as f64),
                dist: Some(i as f32),
            })
            .collect();
        let (k, rrf_k, wb, wv) = (10, 60.0, 1.0, 1.0);
        let w = rrf_window(k, rrf_k, wb, wv).unwrap();
        // Each leg's spans in rank order: the key ascending, then the span's IDs.
        let rank_order = |key: fn(&Row) -> f64| -> Vec<Id> {
            let mut leg: Vec<(f64, Id)> = rows.iter().map(|r| (key(r), r.id)).collect();
            leg.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            leg.into_iter().map(|(_, id)| id).collect()
        };
        let lexical = rank_order(|r: &Row| -r.bm25.unwrap());
        let vector = rank_order(|r: &Row| f64::from(r.dist.unwrap()));
        // For one leg: the other window's spans outside this window are looked up, and each span
        // from the end of this window up to the deepest of them takes one entry.
        let entries = |this: &[Id], other: &[Id]| -> (usize, usize) {
            let window: HashSet<Id> = this[..w].iter().copied().collect();
            let lookups: Vec<usize> = other[..w]
                .iter()
                .filter(|id| !window.contains(*id))
                .map(|id| this.iter().position(|x| x == id).unwrap())
                .collect();
            let deepest = lookups.iter().copied().max().unwrap_or(w);
            (lookups.len(), deepest - w)
        };
        let (lexical_lookups, lexical_ahead) = entries(lexical.as_slice(), vector.as_slice());
        let (vector_lookups, vector_ahead) = entries(vector.as_slice(), lexical.as_slice());
        assert!(
            lexical_ahead.max(vector_ahead) > n as usize / 2,
            "unrelated orders: the entries cover most of a leg ({lexical_ahead}, {vector_ahead})"
        );

        let qctx = QueryExecutionContext::new(None, 256 << 20, None);
        let mut fusion = RrfWindows::new(k, rrf_k, wb, wv, &qctx).unwrap();
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from))
                .unwrap();
        }
        assert!(fusion.needs_count());
        fusion.start_count().unwrap();
        for r in &rows {
            fusion
                .count(r.id, r.bm25, r.dist.map(f64::from))
                .unwrap();
        }
        let charged = fusion.mem.bytes;
        assert_eq!(
            charged,
            2 * w * RRF_WINDOW_ENTRY_BYTES
                + (lexical_lookups + vector_lookups) * RRF_NEED_ENTRY_BYTES
                + (lexical_ahead + vector_ahead) * RRF_COUNT_ENTRY_BYTES
        );
        assert_eq!(qctx.used_bytes.load(AtomicOrdering::Relaxed), charged);
        assert!(
            charged < n as usize * RRF_FULL_ROW_BYTES,
            "still below fusing the full legs"
        );
        assert!(fusion.fuse().is_some(), "windows answer");
        drop(fusion);
        assert_eq!(qctx.used_bytes.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(
            windowed(&rows, k, rrf_k, wb, wv, 256 << 20),
            Some(full(&rows, k, rrf_k, wb, wv))
        );
    }

    /// The windows are used only when fusing the full legs could need more than half of the
    /// memory the query has left, counting what it already holds, and never without a budget.
    #[test]
    fn windows_only_when_the_full_legs_could_need_half_the_memory_left() {
        let rows = 1_000;
        let need = rows * RRF_FULL_ROW_BYTES;
        let budget = |bytes: usize| QueryExecutionContext::new(None, bytes, None);
        assert!(!full_legs_may_exceed_budget(rows, &budget(0)));
        assert!(!full_legs_may_exceed_budget(rows, &budget(2 * need)));
        assert!(full_legs_may_exceed_budget(rows, &budget(2 * need - 2)));
        let qctx = budget(4 * need);
        assert!(!full_legs_may_exceed_budget(rows, &qctx));
        qctx.reserve_memory(2 * need + 2).unwrap();
        assert!(full_legs_may_exceed_budget(rows, &qctx));
    }

    /// Both the window pass and the second-read count pass reject cleanly when `max_query_memory_bytes`
    /// is exceeded, never allowing unbounded map growth.
    #[test]
    fn rrf_windows_enforce_budget_in_observe_and_count_passes() {
        let n = 3_000u64;
        let rows: Vec<Row> = (0..n)
            .map(|i| Row {
                id: id(i),
                bm25: Some(1.0 + (i % 3) as f64),
                dist: Some(i as f32),
            })
            .collect();

        // Budget too small for the two 81-entry windows (~41 KiB) fails during `observe`.
        let tight_observe = QueryExecutionContext::new(None, 4 << 10, None);
        let mut fusion = RrfWindows::new(10, 60.0, 1.0, 1.0, &tight_observe).unwrap();
        let observe_err = rows
            .iter()
            .enumerate()
            .try_for_each(|(i, r)| {
                fusion.observe(r.id, (0, i), r.bm25, r.dist.map(f64::from))
            })
            .expect_err("tight budget must reject window allocation");
        assert!(
            observe_err.to_string().contains("max_query_memory_bytes"),
            "{observe_err}"
        );
        drop(fusion);
        assert_eq!(tight_observe.used_bytes.load(AtomicOrdering::Relaxed), 0);

        // Budget that fits both windows (~41 KiB) plus `need` (~10 KiB) but is smaller than the
        // unrelated-leg `ahead` count map (~190 KiB) must fail cleanly during `count`.
        let tight_count = QueryExecutionContext::new(None, 64 << 10, None);
        let mut fusion = RrfWindows::new(10, 60.0, 1.0, 1.0, &tight_count).unwrap();
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from))
                .unwrap();
        }
        assert!(fusion.needs_count());
        fusion.start_count().unwrap();
        let count_err = rows
            .iter()
            .try_for_each(|r| fusion.count(r.id, r.bm25, r.dist.map(f64::from)))
            .expect_err("tight budget must reject unbounded count-map growth");
        assert!(
            count_err.to_string().contains("max_query_memory_bytes"),
            "{count_err}"
        );
        drop(fusion);
        assert_eq!(tight_count.used_bytes.load(AtomicOrdering::Relaxed), 0);

        // The lookups of the second read do not fit.
        let tight_start = QueryExecutionContext::new(None, 42 << 10, None);
        let mut fusion = RrfWindows::new(10, 60.0, 1.0, 1.0, &tight_start).unwrap();
        for (i, r) in rows.iter().enumerate() {
            fusion
                .observe(r.id, (0, i), r.bm25, r.dist.map(f64::from))
                .unwrap();
        }
        let start_err = fusion.start_count().expect_err("the lookups need about 10 KiB");
        assert!(matches!(start_err, DbError::ResourceExhausted(_)), "{start_err}");
        drop(fusion);
        assert_eq!(tight_start.used_bytes.load(AtomicOrdering::Relaxed), 0);
    }

    #[test]
    fn vector_width_mismatch_and_non_128_media_embeddings() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::multimodal::{MediaTrack, VoiceSpeaker, VoiceTurn};
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "tdb_vecwidth_repro_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

        // Ingest 3 spans with 4D embeddings and searchable text.
        for i in 0..3usize {
            let mut emb = vec![0.0f32; 4];
            emb[i] = 1.0;
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec_span_{i}");
            sp.output_text = format!("alpha beta doc {i}");
            sp.embedding = Some(emb);
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            db.ingest_span(sp).unwrap();
        }

        // Positive control 1: matching 4D vector ranking returns rows.
        let ok_rank = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 2")
            .expect("matching width ranking must succeed");
        assert_eq!(ok_rank.rows.len(), 2);

        // Positive control 2: scalar cosineDistance without ranking preserves documented NULL.
        let scalar = db
            .query("SELECT cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) FROM spans LIMIT 1")
            .expect("scalar cosineDistance must still return NULL on mismatched lengths");
        assert_eq!(scalar.rows.len(), 1);
        assert_eq!(scalar.rows[0][0], JsonValue::Null);

        // Wrong-width vector-only ranking must return an explicit error (not silent empty set).
        let err_vec = db.query(
            "SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2",
        );
        assert!(
            err_vec.is_err(),
            "wrong-width vector-only ORDER BY must return an error, got {err_vec:?}"
        );
        assert!(err_vec.unwrap_err().to_string().contains("4"));

        // Wrong-width RRF ranking must return an explicit error (not silent lexical-only ranking).
        let err_rrf = db.query(
            "SELECT name FROM spans ORDER BY RRF(BM25('alpha'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2",
        );
        assert!(
            err_rrf.is_err(),
            "wrong-width RRF ORDER BY must return an error, got {err_rrf:?}"
        );

        // Mixed-width store: add one 8D span and verify 4D query succeeds and reports coverage.
        let mut sp8 = Span::default();
        sp8.trace_id = TraceId::new_random();
        sp8.span_id = SpanId::new_random();
        sp8.name = "vec_span_8d".into();
        sp8.output_text = "alpha beta doc 8d".into();
        sp8.embedding = Some(vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        sp8.start_ns = 1_700_000_000_010_000_000;
        sp8.end_ns = sp8.start_ns + 500_000;
        db.ingest_span(sp8).unwrap();

        let mixed = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 2")
            .expect("mixed-width ranking must succeed when matching rows exist");
        assert_eq!(mixed.rows.len(), 2);
        let cov = mixed
            .extra_json
            .as_ref()
            .and_then(|j| j.get("vector_leg_coverage"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            cov.contains("3 of 4"),
            "mixed-width query must report per-leg coverage, got {cov:?}"
        );

        // Non-128D media chunk & unlinked voice turn embeddings across tenants with tenant filter.
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let mut attrs_a = BTreeMap::new();
        attrs_a.insert("tenant_id".into(), JsonValue::String("tenant_a".into()));
        let mut attrs_b = BTreeMap::new();
        attrs_b.insert("tenant_id".into(), JsonValue::String("tenant_b".into()));

        db.create_media_track(MediaTrack {
            track_id: "trk_a_512".into(),
            trace_id: tid_a,
            session_id: "s_a".into(),
            user_id: "u_a".into(),
            track_name: "cam_a".into(),
            modality: "AUDIO".into(),
            codec: "pcm16".into(),
            sample_rate_hz: Some(16_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: attrs_a.clone(),
        })
        .unwrap();
        db.create_media_track(MediaTrack {
            track_id: "trk_b_512".into(),
            trace_id: tid_b,
            session_id: "s_b".into(),
            user_id: "u_b".into(),
            track_name: "cam_b".into(),
            modality: "AUDIO".into(),
            codec: "pcm16".into(),
            sample_rate_hz: Some(16_000),
            channels: Some(1),
            width: None,
            height: None,
            fps: None,
            start_ns: 1_700_000_000_000_000_000,
            total_duration_ms: 0,
            raw_bytes_total: 0,
            stored_bytes_total: 0,
            dedup_chunks: 0,
            silence_chunks: 0,
            delta_chunks: 0,
            chunks: Vec::new(),
            last_keyframe_hash: None,
            last_keyframe_dhash: None,
            attributes: attrs_b.clone(),
        })
        .unwrap();

        let mut emb_a_512 = vec![0.0f32; 512];
        emb_a_512[7] = 1.0;
        let mut emb_b_512 = vec![0.0f32; 512];
        emb_b_512[13] = 1.0;
        let mut emb_v_768 = vec![0.0f32; 768];
        emb_v_768[19] = 1.0;

        db.append_media_chunk("trk_a_512", 0, 1000, &[0u8; 32], Some("chunk a"), Some(&emb_a_512))
            .unwrap();
        db.append_media_chunk("trk_b_512", 0, 1000, &[0u8; 32], Some("chunk b"), Some(&emb_b_512))
            .unwrap();

        let mut vt = VoiceTurn {
            turn_id: "vt_a_768".into(),
            session_id: "s_a".into(),
            trace_id: tid_a,
            span_id: None,
            user_id: "u_a".into(),
            speaker: VoiceSpeaker::User,
            embedding: Some(emb_v_768.clone()),
            ..VoiceTurn::default()
        };
        vt.attributes = attrs_a.clone();
        db.put_voice_turn(vt).unwrap();

        let hits_a = db
            .search_vector_index(&emb_a_512, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_a.len(), 1, "tenant_a must find its own 512D media chunk");
        assert_eq!(hits_a[0].trace_id, tid_a);

        let hits_cross = db
            .search_vector_index(&emb_a_512, 5, 16, Some("tenant_b"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert!(
            hits_cross.iter().all(|h| h.trace_id != tid_a),
            "tenant_b must never see tenant_a media chunk"
        );

        let hits_v = db
            .search_vector_index(&emb_v_768, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_v.len(), 1, "tenant_a must find its own 768D voice turn");
        assert_eq!(hits_v[0].trace_id, tid_a);

        // Verify persistence across flush + reopen.
        db.flush().unwrap();
        drop(db);
        let db2 = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let hits_a2 = db2
            .search_vector_index(&emb_a_512, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_a2.len(), 1, "512D media chunk must survive restart");
        let hits_v2 = db2
            .search_vector_index(&emb_v_768, 1, 16, Some("tenant_a"), false)
            .unwrap()
            .unwrap()
            .hits;
        assert_eq!(hits_v2.len(), 1, "768D voice turn must survive restart");
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windowed_rrf_errors_and_mixed_store_uses_ivf_for_vector_only_and_reports_rrf_coverage() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

        let dir = std::env::temp_dir().join(format!(
            "tdb_rrf_win_ivf_cov_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // Insert 20 spans matching BM25 "needle" with NO embedding, plus 20 spans with 4D
        // embeddings that do NOT match "needle".
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("lex_only_{i}");
            sp.output_text = format!("needle document number {i}");
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            db.ingest_span(sp).unwrap();
        }
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec4_{i}");
            sp.output_text = format!("unrelated text {i}");
            sp.start_ns = 1_700_000_000_100_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            sp.embedding = Some(vec![1.0, (i as f32) * 0.05, 0.0, 0.0]);
            db.ingest_span(sp).unwrap();
        }

        // Force windowed RRF with a tight memory budget (full_legs_may_exceed_budget = true).
        let sql_wrong_rrf =
            "SELECT name FROM spans ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2";
        let stmt = match crate::query::parser::parse_query(sql_wrong_rrf).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("RRF query must plan on vector_topk");
        let qctx = QueryExecutionContext::new(None, 24 * 1024, None);
        let mut snap = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx).unwrap()
        };
        assert!(
            full_legs_may_exceed_budget(snap.stored_rows(), &qctx),
            "test must force windowed RRF path"
        );
        let mut eval_ctx = EvalContext::default();
        let err_rrf = snap.query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx, Instant::now());
        assert!(
            matches!(err_rrf, Err(DbError::InvalidArgument(ref msg)) if msg.contains("dimension 8") && msg.contains("[4]")),
            "windowed RRF with wrong width must return InvalidArgument listing [4], got {err_rrf:?}"
        );

        // Add 20 spans with 8D embeddings, flush, and build an 8D IVF index. The vector-only
        // query answers directly from the IVF index without partial-scan coverage metadata, while
        // the hybrid RRF query scans and reports `vector_leg_coverage` in `extra_json`.
        let mut ivf_items = Vec::with_capacity(20);
        for i in 0..20usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("vec8_{i}");
            sp.output_text = format!("needle eight dim {i}");
            sp.start_ns = 1_700_000_000_200_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            let emb = vec![1.0, (i as f32) * 0.05, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
            ivf_items.push(IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: emb.clone(),
                tenant_id: String::new(),
            });
            sp.embedding = Some(emb);
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &ivf_items,
            &IvfBuildConfig {
                dim: 8,
                nlist: 4,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        // 1. Vector-only SQL query via vector_topk: the 8D IVF index answers directly, so no
        // partial-scan coverage metadata is fabricated.
        let mixed_vec = db
            .query("SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 5")
            .unwrap();
        assert_eq!(mixed_vec.rows.len(), 5);
        assert!(
            mixed_vec.extra_json.is_none(),
            "index-answered vector-only query must not report partial coverage, got {:?}",
            mixed_vec.extra_json
        );

        // 2. Hybrid RRF SQL query via CBO / vector_topk must also populate vector_leg_coverage.
        let mixed_rrf = db
            .query("SELECT name FROM spans ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 5")
            .unwrap();
        assert_eq!(mixed_rrf.rows.len(), 5);
        let cov_rrf = mixed_rrf
            .extra_json
            .as_ref()
            .and_then(|j| j.get("vector_leg_coverage"))
            .and_then(|v| v.as_str());
        assert_eq!(
            cov_rrf,
            Some("vector leg covered 20 of 40 rows"),
            "mixed-width RRF query must populate vector_leg_coverage, got {:?}",
            mixed_rrf.extra_json
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rrf_prefix_memory_budget_replicated_apply_uses_flat_96_bytes() {
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_rrf_prefix_budget_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();

        // 10 spans carrying 600 distinct 60-byte alphanumeric prefix tokens matching `prefx*`.
        // Direct queries charge `64 + len` = 124 B/word (74,400 B), whereas replicated apply
        // (`skip_eval_budget_active()`) charges the flat v1.13.2 96 B/word (57,600 B).
        let pad = "a".repeat(51);
        for i in 0..10usize {
            let words: String = (0..60usize)
                .map(|j| format!("prefx{pad}{:04}", i * 60 + j))
                .collect::<Vec<_>>()
                .join(" ");
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("sp_{i}");
            sp.output_text = words;
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            sp.embedding = Some(vec![1.0, (i as f32) * 0.01, 0.0, 0.0]);
            db.ingest_span(sp).unwrap();
        }

        let sql = "SELECT name FROM spans ORDER BY RRF(BM25('prefx*'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 2";
        let stmt = match crate::query::parser::parse_query(sql).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("RRF prefix query must plan on vector_topk");

        let run_with_budget = |budget: usize| -> (Result<QueryResult>, usize) {
            let qctx = QueryExecutionContext::new(None, budget, None);
            let mut snap = {
                let guard = db.inner.read().unwrap();
                Snapshot::capture(&guard, &spec, &qctx).unwrap()
            };
            let mut eval_ctx = EvalContext::default();
            let res = snap.query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx, Instant::now());
            let used = qctx.used_bytes.load(AtomicOrdering::Relaxed);
            (res, used)
        };

        // Measure exact retained memory charge for both paths with an ample budget (4 MiB):
        // 600 distinct 60-byte prefix words charge 600 * (124 - 96) = 16,800 bytes less under
        // replicated apply (`skip_eval_budget_active() == true`).
        let (direct_ok, direct_used) = run_with_budget(4 * 1024 * 1024);
        assert_eq!(direct_ok.unwrap().rows.len(), 2);
        let (apply_ok, apply_used) =
            crate::cluster::apply_level::with_worker_skip_eval_budget(true, || {
                run_with_budget(4 * 1024 * 1024)
            });
        assert_eq!(apply_ok.unwrap().rows.len(), 2);
        assert_eq!(
            direct_used.saturating_sub(apply_used),
            600 * (64 + 60 - 96),
            "expected exact 16,800-byte difference between direct (64+len) and replicated-apply (flat 96B) prefix charges (direct={direct_used}, apply={apply_used})"
        );

        // With a tight budget halfway between `apply_used` and `direct_used`, direct hits
        // ResourceExhausted while replicated apply succeeds cleanly.
        let tight_budget = apply_used + 8 * 1024;
        assert!(tight_budget < direct_used);
        let (direct_res, _) = run_with_budget(tight_budget);
        assert!(
            matches!(direct_res, Err(DbError::ResourceExhausted(_))),
            "direct RRF prefix query with tight budget ({tight_budget} B) must hit ResourceExhausted, got {direct_res:?}"
        );
        let (apply_res, _) =
            crate::cluster::apply_level::with_worker_skip_eval_budget(true, || {
                run_with_budget(tight_budget)
            });
        let qr = apply_res.expect(
            "replicated apply must use flat 96-byte prefix charge and succeed under tight budget",
        );
        assert_eq!(qr.rows.len(), 2);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replicated_insert_select_vector_width_error_gated_on_level_3() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_WIDTH_MISMATCH_ERROR};
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_vecwidth_l3_gate_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE dst_vec (name String) ENGINE = MergeTree ORDER BY name")
            .unwrap();
        db.query("INSERT INTO dst_vec (name) VALUES ('seed')").unwrap();

        for i in 0..3usize {
            let mut emb = vec![0.0f32; 4];
            emb[i] = 1.0;
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("sp4_{i}");
            sp.output_text = format!("alpha beta doc {i}");
            sp.embedding = Some(emb);
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            db.ingest_span(sp).unwrap();
        }

        let sql_vec_only = "DELETE FROM dst_vec WHERE name IN (SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2)";
        let sql_rrf_where = "DELETE FROM dst_vec WHERE name IN (SELECT name FROM spans WHERE name != 'nope' ORDER BY RRF(BM25('alpha'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0])) DESC LIMIT 2)";

        // Below level 3 (levels 1 and 2): replicated INSERT ... SELECT must succeed like v1.13.2
        // instead of failing with InvalidArgument on mismatched query vector width.
        for legacy_lvl in [1u32, LEVEL_VECTOR_WIDTH_MISMATCH_ERROR - 1] {
            let mv_vec = format!(
                "CREATE MATERIALIZED VIEW mv_vec_l{legacy_lvl} AS SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2"
            );
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 50 + legacy_lvl as u64, || {
                let _lvl = ApplyLevelScope::enter(legacy_lvl);
                db.query_as_role_replicated_apply(sql_vec_only, None)
                    .expect("wrong-width vector-only DML subquery must succeed below level 3");
                db.query_as_role_replicated_apply(sql_rrf_where, None)
                    .expect("wrong-width RRF DML subquery must succeed below level 3");
                db.query_as_role_replicated_apply(&mv_vec, None)
                    .expect("wrong-width vector-only MV AS SELECT must succeed below level 3");
            });
        }

        // At level 3 (LEVEL_VECTOR_WIDTH_MISMATCH_ERROR): both paths return InvalidArgument.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 55, || {
            let _l3 = ApplyLevelScope::enter(LEVEL_VECTOR_WIDTH_MISMATCH_ERROR);
            let e1 = db
                .query_as_role_replicated_apply(sql_vec_only, None)
                .expect_err("wrong-width vector-only INSERT..SELECT must error at level 3");
            assert!(
                matches!(e1, DbError::InvalidArgument(ref m) if m.contains("dimension 8") && m.contains("[4]")),
                "unexpected error: {e1:?}"
            );
            let e2 = db
                .query_as_role_replicated_apply(sql_rrf_where, None)
                .expect_err("wrong-width RRF INSERT..SELECT must error at level 3");
            assert!(
                matches!(e2, DbError::InvalidArgument(ref m) if m.contains("dimension 8") && m.contains("[4]")),
                "unexpected error: {e2:?}"
            );
        });

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn level_3_entry_ignores_local_index() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_RANK_READS_ROWS};
        use crate::engine::{DbConfig, TrajectDb};
        use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

        let make_db = |tag: &str, attach_skewed_ivf: bool, max_query_ms: Option<u64>| {
            let dir = std::env::temp_dir().join(format!(
                "tdb_vec_l3_idx_{tag}_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_query_cache = false;
            cfg.max_query_ms = max_query_ms;
            let db = TrajectDb::open(cfg).unwrap();
            for tbl in ["t1", "t2", "t3"] {
                db.query(&format!(
                    "CREATE TABLE {tbl} (name String) ENGINE = MergeTree ORDER BY name"
                ))
                .unwrap();
            }

            let mut ivf_items = Vec::with_capacity(300);
            for i in 0..300usize {
                let mut emb = vec![0.0f32; 8];
                emb[0] = 1.0;
                emb[1] = (i as f32) * 0.02;
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
                    name: format!("sp_{i:03}"),
                    start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000,
                    end_ns: 1_700_000_000_000_000_500 + (i as u64) * 1_000,
                    embedding: Some(emb.clone()),
                    ..Span::default()
                };
                if attach_skewed_ivf {
                    // Give the true nearest span (sp_000) an antipodal far vector in the local
                    // IVF index so index-restricted top-k (64 candidates out of 300) omits sp_000.
                    let ivf_vec = if i == 0 {
                        vec![-1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
                    } else {
                        emb
                    };
                    ivf_items.push(IvfVectorItem {
                        trace_id: sp.trace_id,
                        span_id: sp.span_id,
                        vector: ivf_vec,
                        tenant_id: String::new(),
                    });
                }
                db.ingest_span(sp).unwrap();
            }
            for tbl in ["t1", "t2", "t3"] {
                let vals: Vec<String> = (0..300).map(|i| format!("('sp_{i:03}')")).collect();
                db.query(&format!("INSERT INTO {tbl} (name) VALUES {}", vals.join(",")))
                    .unwrap();
            }
            db.flush().unwrap();
            if attach_skewed_ivf {
                db.build_ivf_vector_index(
                    &ivf_items,
                    &IvfBuildConfig {
                        dim: 8,
                        nlist: 4,
                        ..IvfBuildConfig::default()
                    },
                )
                .unwrap();
            }
            (dir, db)
        };

        let remaining = |db: &TrajectDb, tbl: &str| -> Vec<String> {
            let res = db
                .query(&format!("SELECT name FROM {tbl} ORDER BY name ASC"))
                .unwrap();
            res.rows
                .iter()
                .filter_map(|r| r.first().and_then(|v| v.as_str()).map(str::to_string))
                .collect()
        };

        let (dir_a, db_a) = make_db("plain", false, None);
        let (dir_b, db_b) = make_db("skewed", true, None);

        // Levels 1 and 2: local index still answers (matching v1.13.2), so db_a deletes sp_000 &
        // sp_001 while db_b's skewed index deletes sp_001 & sp_002 (different rows).
        for (lvl, tbl) in [(1u32, "t1"), (2u32, "t2")] {
            let sql = format!(
                "DELETE FROM {tbl} WHERE name IN (SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2)"
            );
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 10 + lvl as u64, || {
                let _s = ApplyLevelScope::enter(lvl);
                db_a.query_as_role_replicated_apply(&sql, None).unwrap();
            });
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 20 + lvl as u64, || {
                let _s = ApplyLevelScope::enter(lvl);
                db_b.query_as_role_replicated_apply(&sql, None).unwrap();
            });
            let rem_a = remaining(&db_a, tbl);
            let rem_b = remaining(&db_b, tbl);
            assert_ne!(
                rem_a, rem_b,
                "level {lvl}: skewed local IVF index must keep v1.13.2 index behaviour"
            );
            assert!(!rem_a.contains(&"sp_000".to_string()));
            assert!(rem_b.contains(&"sp_000".to_string()));
        }

        // Reopen db_b with an expired query deadline (`max_query_ms = Some(0)`) to verify that
        // level-3 replicated apply both ignores the local IVF index AND does not abort its full
        // scan on node-local query deadlines.
        drop(db_b);
        let mut tight_cfg = DbConfig::new(&dir_b);
        tight_cfg.enable_query_cache = false;
        tight_cfg.max_query_ms = Some(0);
        let db_b_tight = TrajectDb::open(tight_cfg).unwrap();

        let sql_l3 = "DELETE FROM t3 WHERE name IN (SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2)";
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 30, || {
            let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
            db_a.query_as_role_replicated_apply(sql_l3, None).unwrap();
        });
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 31, || {
            let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
            db_b_tight.query_as_role_replicated_apply(sql_l3, None).unwrap();
        });
        drop(db_b_tight);
        let mut read_cfg = DbConfig::new(&dir_b);
        read_cfg.enable_query_cache = false;
        read_cfg.max_query_ms = None;
        let db_b = TrajectDb::open(read_cfg).unwrap();

        let rem_a3 = remaining(&db_a, "t3");
        let rem_b3 = remaining(&db_b, "t3");
        assert_eq!(
            rem_a3, rem_b3,
            "level 3 replicated apply must ignore local IVF index and delete identical rows"
        );
        assert!(!rem_b3.contains(&"sp_000".to_string()));
        assert!(!rem_b3.contains(&"sp_001".to_string()));
        assert!(rem_b3.contains(&"sp_002".to_string()));

        // Direct query (outside replicated apply) on db_b still uses the attached IVF index.
        let direct_qctx = QueryExecutionContext::default();
        let direct_stmt = crate::query::parser::parse_query(
            "SELECT name FROM spans ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]) ASC LIMIT 2",
        )
        .unwrap();
        let direct_res = crate::query::executor::execute_statement_with_ctx(
            &db_b,
            direct_stmt,
            None,
            "__default__",
            &direct_qctx,
        )
        .unwrap();
        assert_eq!(direct_res.rows.len(), 2);
        assert_eq!(
            direct_qctx.exec_stats.vector_index_answers(),
            1,
            "direct query outside replicated apply must still use IVF index"
        );

        drop(db_a);
        drop(db_b);
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// A replicated entry reads every row, at every level, when the index covers only a part of
    /// the rows or the statement has a WHERE clause. Only a direct read asks the index then.
    #[test]
    fn entry_levels_1_2_3_keep_current_vector_path() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::engine::{DbConfig, TrajectDb};
        use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};

        let dir = std::env::temp_dir().join(format!(
            "tdb_vec_entry_path_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        let db = TrajectDb::open(cfg).unwrap();
        let span = |i: usize| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("sp_{i:03}"),
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000,
            end_ns: 1_700_000_000_000_000_500 + (i as u64) * 1_000,
            embedding: Some(vec![1.0, (i as f32) * 0.02, 0.0, 0.0]),
            ..Span::default()
        };
        // The index holds a far vector for the nearest span, so a read that asks the index
        // misses `sp_000`.
        let mut items = Vec::new();
        for i in 0..300usize {
            let sp = span(i);
            items.push(IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: if i == 0 {
                    vec![-1.0, 0.0, 0.0, 0.0]
                } else {
                    sp.embedding.clone().unwrap()
                },
                tenant_id: String::new(),
            });
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        db.build_ivf_vector_index(
            &items,
            &IvfBuildConfig {
                dim: 4,
                nlist: 4,
                ..IvfBuildConfig::default()
            },
        )
        .unwrap();

        let read = |filter: &str| {
            format!("SELECT name FROM spans {filter} ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0]) ASC LIMIT 2")
        };
        let direct = |filter: &str| {
            let qctx = QueryExecutionContext::default();
            let stmt = crate::query::parser::parse_query(&read(filter)).unwrap();
            let res = crate::query::executor::execute_statement_with_ctx(
                &db,
                stmt,
                None,
                "__default__",
                &qctx,
            )
            .unwrap();
            let names: Vec<String> = res
                .rows
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            (names, qctx.exec_stats.vector_index_answers())
        };
        let mut raft_index = 100u64;
        let mut left_by_entry = |filter: &str, level: u32| {
            raft_index += 1;
            let table = format!("t{raft_index}");
            db.query(&format!(
                "CREATE TABLE {table} (name String) ENGINE = MergeTree ORDER BY name"
            ))
            .unwrap();
            db.query(&format!(
                "INSERT INTO {table} (name) VALUES ('sp_000'), ('sp_001'), ('sp_002')"
            ))
            .unwrap();
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, raft_index, || {
                let _level = ApplyLevelScope::enter(level);
                let sql = format!("DELETE FROM {table} WHERE name IN ({})", read(filter));
                db.query_as_role_replicated_apply(&sql, None).unwrap();
            });
            let left = db
                .query(&format!("SELECT name FROM {table} ORDER BY name"))
                .unwrap();
            let left: Vec<String> = left
                .rows
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect();
            left
        };

        let filter = "WHERE name != 'nope'";
        let missed = (vec!["sp_001".to_string(), "sp_002".to_string()], 1);
        assert_eq!(direct(filter), missed);
        for level in 1..=3u32 {
            assert_eq!(left_by_entry(filter, level), ["sp_002"], "WHERE, level {level}");
        }
        // Every file is covered, the memtable is empty and there is no WHERE: below level 3 the
        // entry asks the index, as before.
        for (level, left) in [(1u32, "sp_000"), (2, "sp_000"), (3, "sp_002")] {
            assert_eq!(left_by_entry("", level), [left], "level {level}");
        }

        // A newer span in the memtable, then in a file of its own.
        db.ingest_span(span(900)).unwrap();
        for place in ["memtable", "own file"] {
            for filter in ["", filter] {
                assert_eq!(direct(filter), missed, "{place} {filter}");
                for level in 1..=3u32 {
                    assert_eq!(
                        left_by_entry(filter, level),
                        ["sp_002"],
                        "{place} {filter}, level {level}"
                    );
                }
            }
            db.flush().unwrap();
        }

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windowed_rrf_reports_unmatched_widths_under_scope_and_errors_without_scope() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_vtopk_win_rrf_report_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = crate::engine::DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        for i in 0..200usize {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("win_rrf_{i:03}");
            sp.kind = crate::model::span::SpanKind::Llm;
            sp.output_text = format!("windowed_rrf_needle doc_{i:03}");
            sp.start_ns = 1_700_000_000_000_000_000 + (i as u64) * 1_000;
            sp.end_ns = sp.start_ns + 500;
            let mut emb = vec![0.0f32; 8];
            emb[i % 8] = 1.0;
            sp.embedding = Some(emb);
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();

        let sql = "SELECT name FROM spans ORDER BY RRF(BM25('windowed_rrf_needle'), cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])) DESC LIMIT 5";
        let crate::query::ast::Statement::Select(stmt) =
            crate::query::parser::parse_query(sql).unwrap()
        else {
            panic!("expected Select");
        };
        let spec = plan(&stmt).expect("RRF query must plan on vector_topk");

        // 1. Without a width report attached: windowed RRF rejects with InvalidArgument naming 4 and 8.
        let qctx_err = QueryExecutionContext::new(None, 32 * 1024, None);
        let mut snap_err = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx_err).unwrap()
        };
        assert!(
            full_legs_may_exceed_budget(snap_err.stored_rows(), &qctx_err),
            "test must exercise the windowed RRF branch"
        );
        let mut eval_ctx = EvalContext::default();
        let err = snap_err
            .query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx_err, Instant::now())
            .expect_err("windowed RRF without width report must fail with width mismatch");
        let msg = err.to_string();
        assert!(
            msg.contains("4") && msg.contains("8"),
            "expected mismatch message naming 4 and 8, got: {msg}"
        );
        assert_eq!(qctx_err.exec_stats.rrf_window_answers(), 0);

        // 2. With a width report attached: windowed RRF completes, returns lexical top-5 rows,
        //    increments rrf_window_answers, and records query=4;matched=0;widths=8.
        let report = Arc::new(Mutex::new(VectorWidthReport::default()));
        let mut qctx_rep = QueryExecutionContext::new(None, 32 * 1024, None);
        qctx_rep.vector_width_report = Some(Arc::clone(&report));
        let mut snap_rep = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx_rep).unwrap()
        };
        assert!(full_legs_may_exceed_budget(snap_rep.stored_rows(), &qctx_rep));
        let mut eval_ctx2 = EvalContext::default();
        let res = snap_rep
            .query(&stmt, &spec, &mut eval_ctx2, &[], &[], &qctx_rep, Instant::now())
            .expect("windowed RRF with width report must return lexical rows");
        assert_eq!(res.rows.len(), 5, "windowed RRF must return top-5 lexical rows");
        assert_eq!(
            qctx_rep.exec_stats.rrf_window_answers(),
            1,
            "expected windowed RRF branch (RrfWindows) to answer"
        );
        let hdr = report.lock().unwrap().format_header_value();
        assert_eq!(
            hdr.as_deref(),
            Some("query=4;matched=0;widths=8"),
            "windowed RRF must record unmatched width report"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vector_width_report_same_dim_union_and_header_roundtrip() {
        let mut d768 = BTreeSet::new();
        d768.insert(768);
        let empty = BTreeSet::new();

        // Same-dimension multi-leg: unmatched branch followed by matched branch must preserve matched > 0.
        let mut r1 = VectorWidthReport::default();
        r1.note(1024, 0, &d768);
        r1.note(1024, 5, &empty);
        assert_eq!(
            r1.format_header_value().as_deref(),
            Some("query=1024;matched=5;widths=768")
        );
        assert_eq!(
            parse_vector_width_report_header("query=1024;matched=5;widths=768"),
            Some((1024, 5, vec![768]))
        );
        // Legacy header without matched= defaults matched to 0.
        assert_eq!(
            parse_vector_width_report_header("query=1024;widths=768,512"),
            Some((1024, 0, vec![768, 512]))
        );

        // Same-dimension multi-leg reversed: matched branch followed by unmatched branch preserves matched > 0.
        let mut r2 = VectorWidthReport::default();
        r2.note(1024, 5, &empty);
        r2.note(1024, 0, &d768);
        assert_eq!(
            r2.format_header_value().as_deref(),
            Some("query=1024;matched=5;widths=768")
        );

        // Different-dimension multi-leg: unmatched 512D leg takes precedence over matched 1024D leg in both orders.
        let mut r3 = VectorWidthReport::default();
        r3.note(512, 0, &d768);
        r3.note(1024, 20, &empty);
        assert_eq!(
            r3.format_header_value().as_deref(),
            Some("query=512;matched=0;widths=768")
        );

        let mut r4 = VectorWidthReport::default();
        r4.note(1024, 20, &empty);
        r4.note(512, 0, &d768);
        assert_eq!(
            r4.format_header_value().as_deref(),
            Some("query=512;matched=0;widths=768")
        );
    }

    #[test]
    fn vector_width_report_note_preserves_same_dim_matches_across_empty_legs() {
        let empty = BTreeSet::new();
        let dims_768 = BTreeSet::from([768usize]);
        let dims_1024 = BTreeSet::from([1024usize]);

        // Matched leg followed by empty-filter leg with the same query_dim preserves matched == 1.
        let mut r1 = VectorWidthReport::default();
        r1.note(1024, 1, &empty);
        r1.note(1024, 0, &empty);
        assert_eq!(r1.query_dim, Some(1024));
        assert_eq!(r1.matched, 1);
        assert!(!r1.has_unmatched);
        assert!(r1.is_clean_match());
        assert_eq!(
            r1.format_header_value().as_deref(),
            Some("query=1024;matched=1;widths=")
        );

        // Reverse order: empty-filter leg followed by matched leg with the same query_dim yields matched == 1.
        let mut r2 = VectorWidthReport::default();
        r2.note(1024, 0, &empty);
        r2.note(1024, 1, &empty);
        assert_eq!(r2.query_dim, Some(1024));
        assert_eq!(r2.matched, 1);
        assert!(!r2.has_unmatched);
        assert!(r2.is_clean_match());
        assert_eq!(
            r2.format_header_value().as_deref(),
            Some("query=1024;matched=1;widths=")
        );

        // Different query_dim with an empty leg (no mismatched widths) does not wipe existing matches.
        let mut r5 = VectorWidthReport::default();
        r5.note(1024, 2, &empty);
        r5.note(512, 0, &empty);
        assert_eq!(r5.query_dim, Some(1024));
        assert_eq!(r5.matched, 2);
        assert!(!r5.has_unmatched);
        assert!(r5.is_clean_match());

        let mut r6 = VectorWidthReport::default();
        r6.note(512, 0, &empty);
        r6.note(1024, 2, &empty);
        assert_eq!(r6.query_dim, Some(1024));
        assert_eq!(r6.matched, 2);
        assert!(!r6.has_unmatched);
        assert!(r6.is_clean_match());

        // Different query_dim with matched == 0 and non-empty mismatched widths switches to unmatched.
        let mut r7 = VectorWidthReport::default();
        r7.note(1024, 2, &empty);
        r7.note(512, 0, &dims_1024);
        assert_eq!(r7.query_dim, Some(512));
        assert_eq!(r7.matched, 0);
        assert!(r7.has_unmatched);
        assert!(!r7.is_clean_match());
        assert_eq!(
            r7.format_header_value().as_deref(),
            Some("query=512;matched=0;widths=1024")
        );

        // Mixed-width matched leg is not clean-match cacheable.
        let mut r_mixed = VectorWidthReport::default();
        r_mixed.note(1024, 5, &dims_768);
        assert!(!r_mixed.is_clean_match());
    }

    #[test]
    fn replicated_zero_vector_where_cast_skipped_at_levels_1_and_2() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_zero_vec_l12_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE t (name String) ENGINE = MergeTree ORDER BY name")
            .unwrap();
        db.query("INSERT INTO t (name) VALUES ('keep'), ('good_vec')")
            .unwrap();

        let mut sp_zero = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "zero_bad_due".to_string(),
            embedding: Some(vec![0.0f32, 0.0, 0.0]),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_000_500,
            ..Default::default()
        };
        sp_zero
            .attributes
            .insert("due".to_string(), JsonValue::String("n/a".to_string()));
        db.ingest_span(sp_zero).unwrap();

        let mut sp_good = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "good_vec".to_string(),
            embedding: Some(vec![1.0f32, 0.0, 0.0]),
            start_ns: 1_700_000_000_000_001_000,
            end_ns: 1_700_000_000_000_001_500,
            ..Default::default()
        };
        sp_good.attributes.insert(
            "due".to_string(),
            JsonValue::String("2026-06-01".to_string()),
        );
        db.ingest_span(sp_good).unwrap();

        let sql = "DELETE FROM t WHERE name IN (SELECT name FROM spans WHERE CAST(attributes->'due' AS Date) >= '2026-01-01' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0]) LIMIT 2)";

        // At apply levels 1 and 2, the zero-vector span is skipped before WHERE evaluation
        // (matching v1.13.2), so the invalid Date cast on that span never aborts the entry.
        for level in [1u32, 2u32] {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 70 + level as u64, || {
                let _lvl = ApplyLevelScope::enter(level);
                db.query_as_role_replicated_apply(sql, None)
                    .unwrap_or_else(|e| {
                        panic!("replicated DELETE with zero-vector bad-cast span must succeed at level {level}: {e}")
                    });
            });
        }

        // At apply level 3, width checking inspects the zero-vector row through WHERE, so the
        // invalid Date cast surfaces as an error.
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 75, || {
            let _l3 = ApplyLevelScope::enter(3);
            let err = db
                .query_as_role_replicated_apply(sql, None)
                .expect_err("level 3 evaluates WHERE on matching-width zero-vector rows");
            assert!(
                matches!(err, DbError::InvalidArgument(_)),
                "expected InvalidArgument from CAST('n/a' AS Date) at level 3, got: {err:?}"
            );
        });

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn parse_span_json(raw: &str) -> Span {
        let val = crate::codec::json::parse(raw).expect("valid span JSON");
        Span::from_json(&val).expect("Span::from_json")
    }

    fn query_string_col(db: &crate::engine::TrajectDb, sql: &str) -> Vec<String> {
        db.query(sql)
            .unwrap()
            .rows
            .into_iter()
            .map(|r| match &r[0] {
                JsonValue::String(s) => s.clone(),
                other => panic!("expected String for `{sql}`, got {other:?}"),
            })
            .collect()
    }

    #[test]
    fn span_parts_vector_topk_level_gate_and_delete_parity() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_RANK_READS_ROWS};
        use crate::engine::{DbConfig, TrajectDb};

        let part1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","embedding":[1,0,0],"start_ns":1760000000000000000}"#;
        let part2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"status":"OK"}"#;
        let other = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b8","name":"other","embedding":[0,1,0],"start_ns":1760000000000000000}"#;
        let delete_sql = "DELETE FROM t WHERE name IN (SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1)";

        let setup_pair = |tag: &str| {
            let dir_a = std::env::temp_dir().join(format!(
                "tdb_span_parts_l3_a_{tag}_{}",
                SpanId::new_random().to_hex()
            ));
            let dir_b = std::env::temp_dir().join(format!(
                "tdb_span_parts_l3_b_{tag}_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir_a);
            let _ = std::fs::remove_dir_all(&dir_b);
            let mut cfg_a = DbConfig::new(&dir_a);
            cfg_a.enable_query_cache = false;
            cfg_a.auto_sketch_embeddings = false;
            let mut cfg_b = DbConfig::new(&dir_b);
            cfg_b.enable_query_cache = false;
            cfg_b.auto_sketch_embeddings = false;
            let db_a = TrajectDb::open(cfg_a).unwrap();
            let db_b = TrajectDb::open(cfg_b).unwrap();
            for db in [&db_a, &db_b] {
                db.query("CREATE TABLE t (name String) ENGINE = MergeTree ORDER BY name")
                    .unwrap();
                db.query("INSERT INTO t (name) VALUES ('chat'), ('other')")
                    .unwrap();
                db.ingest_spans(vec![parse_span_json(part1)]).unwrap();
                db.flush().unwrap();
                db.ingest_spans(vec![parse_span_json(part2), parse_span_json(other)])
                    .unwrap();
                db.flush().unwrap();
            }
            // Server B merges its two files; Server A keeps parts split across two files.
            db_b.query("VACUUM").unwrap();
            (dir_a, db_a, dir_b, db_b)
        };

        // Direct query outside a replicated entry always joins multi-part spans.
        {
            let (dir_a, db_a, dir_b, db_b) = setup_pair("direct");
            assert_eq!(
                query_string_col(
                    &db_a,
                    "SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1"
                ),
                vec!["chat"]
            );
            assert_eq!(
                query_string_col(
                    &db_b,
                    "SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1"
                ),
                vec!["chat"]
            );
            drop((db_a, db_b));
            let _ = std::fs::remove_dir_all(&dir_a);
            let _ = std::fs::remove_dir_all(&dir_b);
        }

        // Levels 1 and 2 keep legacy single-row behaviour (A keeps `chat`, B keeps `other`).
        for level in [1u32, 2u32] {
            let (dir_a, db_a, dir_b, db_b) = setup_pair(&format!("l{level}"));
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 10 + level as u64, || {
                let _s = ApplyLevelScope::enter(level);
                db_a.query_as_role_replicated_apply(delete_sql, None).unwrap();
            });
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 20 + level as u64, || {
                let _s = ApplyLevelScope::enter(level);
                db_b.query_as_role_replicated_apply(delete_sql, None).unwrap();
            });
            assert_eq!(
                query_string_col(&db_a, "SELECT name FROM t ORDER BY name ASC"),
                vec!["chat"],
                "level {level}: unmerged server A must keep legacy single-row result"
            );
            assert_eq!(
                query_string_col(&db_b, "SELECT name FROM t ORDER BY name ASC"),
                vec!["other"],
                "level {level}: merged server B keeps only `other`"
            );
            drop((db_a, db_b));
            let _ = std::fs::remove_dir_all(&dir_a);
            let _ = std::fs::remove_dir_all(&dir_b);
        }

        // Level 3 joins multi-part spans: both A and B delete `chat` and keep only `other`.
        {
            let (dir_a, db_a, dir_b, db_b) = setup_pair("l3");
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 30, || {
                let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
                db_a.query_as_role_replicated_apply(delete_sql, None).unwrap();
            });
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 31, || {
                let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
                db_b.query_as_role_replicated_apply(delete_sql, None).unwrap();
            });
            assert_eq!(
                query_string_col(&db_a, "SELECT name FROM t ORDER BY name ASC"),
                vec!["other"],
                "level 3: unmerged server A must delete `chat` and keep only `other`"
            );
            assert_eq!(
                query_string_col(&db_b, "SELECT name FROM t ORDER BY name ASC"),
                vec!["other"],
                "level 3: merged server B must delete `chat` and keep only `other`"
            );
            drop((db_a, db_b));
            let _ = std::fs::remove_dir_all(&dir_a);
            let _ = std::fs::remove_dir_all(&dir_b);
        }
    }

    #[test]
    fn span_parts_vector_topk_status_override_both_orders_before_and_after_vacuum() {
        use crate::engine::{DbConfig, TrajectDb};

        let sql = "SELECT name, status FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1";
        let read_pair = |db: &TrajectDb| -> (String, String) {
            let res = db.query(sql).unwrap();
            assert_eq!(res.rows.len(), 1, "expected 1 row, got {:?}", res.rows);
            (
                res.rows[0][0].as_str().unwrap().to_string(),
                res.rows[0][1].as_str().unwrap().to_string(),
            )
        };

        // Order A: part 1 has name + embedding + ERROR, part 2 has OK (no versions).
        {
            let dir = std::env::temp_dir().join(format!(
                "tdb_span_parts_status_a_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_query_cache = false;
            cfg.auto_sketch_embeddings = false;
            let db = TrajectDb::open(cfg).unwrap();
            let p1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","embedding":[1,0,0],"status":"ERROR","start_ns":1760000000000000000}"#;
            let p2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","status":"OK","start_ns":1760000000000000000}"#;
            db.ingest_spans(vec![parse_span_json(p1)]).unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![parse_span_json(p2)]).unwrap();
            db.flush().unwrap();
            assert_eq!(read_pair(&db), ("chat".into(), "OK".into()));
            db.query("VACUUM").unwrap();
            assert_eq!(read_pair(&db), ("chat".into(), "OK".into()));
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Order B: status first (part 1 ERROR -> part 2 OK, or part 1 OK), name + embedding later.
        {
            let dir = std::env::temp_dir().join(format!(
                "tdb_span_parts_status_b_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_query_cache = false;
            cfg.auto_sketch_embeddings = false;
            let db = TrajectDb::open(cfg).unwrap();
            let p1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","status":"OK","start_ns":1760000000000000000}"#;
            let p2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","embedding":[1,0,0],"start_ns":1760000000000000000}"#;
            db.ingest_spans(vec![parse_span_json(p1)]).unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![parse_span_json(p2)]).unwrap();
            db.flush().unwrap();
            assert_eq!(read_pair(&db), ("chat".into(), "OK".into()));
            db.query("VACUUM").unwrap();
            assert_eq!(read_pair(&db), ("chat".into(), "OK".into()));
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn span_parts_vector_topk_embedding_only_part2_select_and_level3_delete() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_RANK_READS_ROWS};
        use crate::engine::{DbConfig, TrajectDb};

        let part1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","start_ns":1760000000000000000}"#;
        let part2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"embedding":[1,0,0]}"#;
        let other = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b8","name":"other","embedding":[0,1,0],"start_ns":1760000000000000000}"#;
        let select_sql = "SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1";
        let delete_sql = "DELETE FROM t WHERE name IN (SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 1)";

        let dir_a = std::env::temp_dir().join(format!(
            "tdb_span_parts_emb2_a_{}",
            SpanId::new_random().to_hex()
        ));
        let dir_b = std::env::temp_dir().join(format!(
            "tdb_span_parts_emb2_b_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
        let mut cfg_a = DbConfig::new(&dir_a);
        cfg_a.enable_query_cache = false;
        cfg_a.auto_sketch_embeddings = false;
        let mut cfg_b = DbConfig::new(&dir_b);
        cfg_b.enable_query_cache = false;
        cfg_b.auto_sketch_embeddings = false;
        let db_a = TrajectDb::open(cfg_a).unwrap();
        let db_b = TrajectDb::open(cfg_b).unwrap();

        for db in [&db_a, &db_b] {
            db.query("CREATE TABLE t (name String) ENGINE = MergeTree ORDER BY name")
                .unwrap();
            db.query("INSERT INTO t (name) VALUES ('chat'), ('other')")
                .unwrap();
            db.ingest_spans(vec![parse_span_json(part1)]).unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![parse_span_json(part2), parse_span_json(other)])
                .unwrap();
            db.flush().unwrap();
        }
        db_b.query("VACUUM").unwrap();

        assert_eq!(query_string_col(&db_a, select_sql), vec!["chat"]);
        assert_eq!(query_string_col(&db_b, select_sql), vec!["chat"]);

        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 40, || {
            let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
            db_a.query_as_role_replicated_apply(delete_sql, None).unwrap();
        });
        crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 41, || {
            let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
            db_b.query_as_role_replicated_apply(delete_sql, None).unwrap();
        });
        assert_eq!(
            query_string_col(&db_a, "SELECT name FROM t ORDER BY name ASC"),
            vec!["other"]
        );
        assert_eq!(
            query_string_col(&db_b, "SELECT name FROM t ORDER BY name ASC"),
            vec!["other"]
        );

        drop((db_a, db_b));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn span_parts_vector_topk_where_model_from_part1_no_file_skip() {
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_span_parts_where_model_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let p1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","model":"gpt-4o","embedding":[1,0,0],"start_ns":1760000000000000000}"#;
        let p2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","status":"OK","start_ns":1760000000000000000}"#;
        let other = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b8","name":"other","model":"other-model","embedding":[0,1,0],"start_ns":1760000000000000000}"#;

        db.ingest_spans(vec![parse_span_json(p1)]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![parse_span_json(p2), parse_span_json(other)])
            .unwrap();
        db.flush().unwrap();

        let rows = query_string_col(
            &db,
            "SELECT name FROM spans WHERE model = 'gpt-4o' ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 5",
        );
        assert_eq!(rows, vec!["chat"]);

        // Compound WHERE referencing fields split across file 1 and file 2 must still match.
        let rows_both = query_string_col(
            &db,
            "SELECT name FROM spans WHERE model = 'gpt-4o' AND status = 'OK' ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 5",
        );
        assert_eq!(rows_both, vec!["chat"]);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn span_parts_vector_topk_rrf_embedding_part1_text_part2() {
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_span_parts_rrf_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();

        let p1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","embedding":[1,0,0],"start_ns":1760000000000000000}"#;
        let p2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","output_text":"quantum photonics dossier","start_ns":1760000000000000000}"#;
        let other = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b8","name":"other","embedding":[0,1,0],"output_text":"unrelated note","start_ns":1760000000000000000}"#;

        db.ingest_spans(vec![parse_span_json(p1)]).unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![parse_span_json(p2), parse_span_json(other)])
            .unwrap();
        db.flush().unwrap();

        let sql = "SELECT name, output_text FROM spans ORDER BY RRF(BM25('quantum'), COSINE_DISTANCE(embedding, [1,0,0])) DESC LIMIT 1";
        let res = db.query(sql).unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some("chat"));
        assert_eq!(res.rows[0][1].as_str(), Some("quantum photonics dossier"));

        // Also exercise the windowed RRF path (`RrfWindows`) over multi-part spans.
        let mut distractor_p1 = Vec::with_capacity(120);
        let mut distractor_p2 = Vec::with_capacity(120);
        for i in 0..120u64 {
            let sid_hex = format!("{:016x}", 0x100 + i);
            let ts = 1_760_000_000_001_000_000u64 + i * 1_000;
            distractor_p1.push(parse_span_json(&format!(
                r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"{sid_hex}","name":"dist_{i:02}","embedding":[0.0,1.0,{:.4}],"start_ns":{ts}}}"#,
                (i as f32) * 0.01
            )));
            distractor_p2.push(parse_span_json(&format!(
                r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"{sid_hex}","output_text":"background note {i}","start_ns":{ts}}}"#
            )));
        }
        db.ingest_spans(distractor_p1).unwrap();
        db.flush().unwrap();
        db.ingest_spans(distractor_p2).unwrap();
        db.flush().unwrap();

        let stmt = match crate::query::parser::parse_query(sql).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("RRF must plan on vector_topk");
        let qctx_win = QueryExecutionContext::new(None, 320 * 1024, None);
        let mut snap_win = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx_win).unwrap()
        };
        assert!(
            full_legs_may_exceed_budget(snap_win.stored_rows(), &qctx_win),
            "expected windowed RRF path for multi-part spans"
        );
        let mut eval_ctx = EvalContext::default();
        let res_win = snap_win
            .query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx_win, Instant::now())
            .unwrap();
        assert_eq!(qctx_win.exec_stats.rrf_window_answers(), 1);
        assert_eq!(res_win.rows.len(), 1);
        assert_eq!(res_win.rows[0][0].as_str(), Some("chat"));
        assert_eq!(res_win.rows[0][1].as_str(), Some("quantum photonics dossier"));

        // Verify parity after VACUUM.
        db.query("VACUUM").unwrap();
        let res_after = db.query(sql).unwrap();
        assert_eq!(res_after.rows.len(), 1);
        assert_eq!(res_after.rows[0][0].as_str(), Some("chat"));
        assert_eq!(
            res_after.rows[0][1].as_str(),
            Some("quantum photonics dossier")
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn span_parts_vector_topk_guards_delete_barrier_and_zero_extra_reads() {
        use crate::cluster::apply_level::ApplyLevelScope;
        use crate::engine::{DbConfig, TrajectDb};
        use crate::storage::columnar_seg::thread_decoded_span_rows;

        // Guard A: _version 1 embedding, _version 2 delete, _version 3 status -> not found
        // (both with row-level delete and after durable LWW tombstone compaction).
        for compact_delete in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "tdb_span_parts_del_guard_{compact_delete}_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_query_cache = false;
            cfg.auto_sketch_embeddings = false;
            let db = TrajectDb::open(cfg).unwrap();

            let p1 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","name":"chat","embedding":[1,0,0],"start_ns":1760000000000000000,"attributes":{"_version":1}}"#;
            let p2 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","start_ns":1760000000000000000,"attributes":{"_version":2,"is_deleted":true}}"#;
            let p3 = r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","status":"OK","start_ns":1760000000000000000,"attributes":{"_version":3}}"#;

            db.ingest_spans(vec![parse_span_json(p1)]).unwrap();
            db.flush().unwrap();
            db.ingest_spans(vec![parse_span_json(p2)]).unwrap();
            db.flush().unwrap();
            if compact_delete {
                db.query("VACUUM").unwrap();
            }
            db.ingest_spans(vec![parse_span_json(p3)]).unwrap();
            db.flush().unwrap();

            let res = db
                .query("SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 5")
                .unwrap();
            assert!(
                res.rows.is_empty(),
                "compact_delete={compact_delete}: delete at _version 2 must block backfill from _version 1, got {:?}",
                res.rows
            );
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }

        // Guard B: 1,000 JSON spans (all carrying partial masks) in file 1, plus 1 sent twice in
        // full (complete span without incomplete partial mask) in file 2 -> zero extra rows read.
        {
            let dir = std::env::temp_dir().join(format!(
                "tdb_span_parts_zero_extra_{}",
                SpanId::new_random().to_hex()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut cfg = DbConfig::new(&dir);
            cfg.enable_query_cache = false;
            cfg.auto_sketch_embeddings = false;
            let db = TrajectDb::open(cfg).unwrap();

            let tid = TraceId([0x11; 16]);
            let tid_hex = tid.to_hex();
            let mut batch1 = Vec::with_capacity(1_000);
            for i in 0..1_000u64 {
                let sid_hex = format!("{:016x}", i + 1);
                let raw = format!(
                    r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"sp_{i:04}","embedding":[1.0,{:.6},0.0],"start_ns":{}}}"#,
                    (i as f32) * 0.001,
                    1_760_000_000_000_000_000u64 + i * 1_000
                );
                batch1.push(parse_span_json(&raw));
            }
            assert!(batch1[0].has_incomplete_partial_mask());
            db.ingest_spans(batch1).unwrap();
            db.flush().unwrap();

            // Send span #1 a second time in full (no incomplete partial mask).
            let full_copy = Span {
                trace_id: tid,
                span_id: SpanId::from_hex("0000000000000001").unwrap(),
                name: "sp_0000_full".into(),
                embedding: Some(vec![1.0, 0.0, 0.0]),
                start_ns: 1_760_000_000_000_000_000,
                end_ns: 1_760_000_000_000_000_500,
                ..Span::default()
            };
            assert!(!full_copy.has_incomplete_partial_mask());
            db.ingest_spans(vec![full_copy]).unwrap();
            db.flush().unwrap();

            let sql = "SELECT name FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 5";
            let d0 = thread_decoded_span_rows();
            let res_direct = db.query(sql).unwrap();
            let decoded_l3 = thread_decoded_span_rows() - d0;

            let d1 = thread_decoded_span_rows();
            let res_l1 = crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 99, || {
                let _s = ApplyLevelScope::enter(1);
                db.query_as_role_replicated_apply(sql, None).unwrap()
            });
            let decoded_l1 = thread_decoded_span_rows() - d1;

            assert_eq!(res_direct.rows[0][0].as_str(), Some("sp_0000_full"));
            assert_eq!(res_l1.rows[0][0].as_str(), Some("sp_0000_full"));
            assert_eq!(
                decoded_l3, decoded_l1,
                "1,000 JSON spans with 1 resent in full must read zero extra rows (l3={decoded_l3}, l1={decoded_l1})"
            );

            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn span_parts_vector_topk_memory_charged_only_outside_entries_and_mem_batches() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_VECTOR_RANK_READS_ROWS};
        use crate::engine::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "tdb_span_parts_mem_budget_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.auto_sketch_embeddings = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).unwrap();

        let tid_hex = TraceId([0x22; 16]).to_hex();
        // 300 two-part spans: part 1 flushed to disk, part 2 kept in memory (exercises > 256
        // in-memory batching as well as multi-part list memory charging).
        let mut p1s = Vec::with_capacity(300);
        let mut p2s = Vec::with_capacity(300);
        for i in 0..300u64 {
            let sid_hex = format!("{:016x}", i + 1);
            let ts = 1_760_000_000_000_000_000u64 + i * 1_000;
            p1s.push(parse_span_json(&format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"part_{i:03}","embedding":[1.0,{:.6},0.0],"start_ns":{ts}}}"#,
                (i as f32) * 0.01
            )));
            p2s.push(parse_span_json(&format!(
                r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","status":"OK","start_ns":{ts}}}"#
            )));
        }
        db.ingest_spans(p1s).unwrap();
        db.flush().unwrap();
        db.ingest_spans(p2s).unwrap();

        let sql = "SELECT name, status FROM spans ORDER BY COSINE_DISTANCE(embedding, [1,0,0]) LIMIT 3";
        let stmt = match crate::query::parser::parse_query(sql).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        };
        let spec = plan(&stmt).expect("vector top-k must plan");

        // Ample budget: all 300 multi-part spans join cleanly across the 256-item memory batches.
        let direct_res = db.query(sql).unwrap();
        assert_eq!(direct_res.rows.len(), 3);
        assert_eq!(direct_res.rows[0][0].as_str(), Some("part_000"));
        assert_eq!(direct_res.rows[0][1].as_str(), Some("OK"));

        // Find a tight budget that covers `winners` + top-k heap (which replicated apply charges)
        // but is too small for the multi-part lists + batch span buffer charged outside entries.
        let run_snap = |budget: usize| -> (Result<QueryResult>, usize) {
            let qctx = QueryExecutionContext::new(None, budget, None);
            let mut snap = {
                let guard = db.inner.read().unwrap();
                Snapshot::capture(&guard, &spec, &qctx).unwrap()
            };
            let mut eval_ctx = EvalContext::default();
            let res = snap.query(&stmt, &spec, &mut eval_ctx, &[], &[], &qctx, Instant::now());
            let used = qctx.used_bytes.load(AtomicOrdering::Relaxed);
            (res, used)
        };

        let (apply_ok, apply_used) =
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 77, || {
                let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
                run_snap(4 * 1024 * 1024)
            });
        assert_eq!(apply_ok.unwrap().rows[0][0].as_str(), Some("part_000"));

        // Budget slightly above `apply_used` succeeds inside replicated apply (multi-part lists are
        // not charged) and hits ResourceExhausted outside replicated apply.
        let tight_budget = apply_used + 4 * 1024;
        let (direct_tight, _) = run_snap(tight_budget);
        assert!(
            matches!(direct_tight, Err(DbError::ResourceExhausted(_))),
            "outside replicated entries, multi-part lists must enforce query memory budget (tight={tight_budget}, apply_used={apply_used}), got {direct_tight:?}"
        );
        let (apply_tight, _) =
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 78, || {
                let _s = ApplyLevelScope::enter(LEVEL_VECTOR_RANK_READS_ROWS);
                run_snap(tight_budget)
            });
        let qr = apply_tight.expect("inside replicated entries, multi-part lists must not be charged");
        assert_eq!(qr.rows[0][0].as_str(), Some("part_000"));
        assert_eq!(qr.rows[0][1].as_str(), Some("OK"));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn select_stmt(sql: &str) -> SelectStmt {
        match crate::query::parser::parse_query(sql).unwrap() {
            crate::query::ast::Statement::Select(s) => s,
            other => panic!("expected SELECT, got {other:?}"),
        }
    }

    /// Runs `sql` on this route with `budget` bytes, `before` of them in use already. Returns the
    /// answer and what is reserved afterwards.
    fn run_with_budget(
        db: &crate::engine::TrajectDb,
        sql: &str,
        budget: usize,
        before: usize,
    ) -> (Result<QueryResult>, usize) {
        let stmt = select_stmt(sql);
        let spec = plan(&stmt).expect("this route answers");
        let qctx = QueryExecutionContext::new(None, budget, None);
        qctx.reserve_memory(before).unwrap();
        let captured = {
            let guard = db.inner.read().unwrap();
            Snapshot::capture(&guard, &spec, &qctx)
        };
        let res = captured.and_then(|mut snap| {
            let mut ctx = EvalContext::default();
            snap.query(&stmt, &spec, &mut ctx, &[], &[], &qctx, Instant::now())
        });
        (res, qctx.used_bytes.load(AtomicOrdering::Relaxed))
    }

    fn open_for_budget_test(name: &str) -> (crate::engine::TrajectDb, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("tdb_{name}_{}", SpanId::new_random().to_hex()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = crate::engine::DbConfig::new(&dir);
        cfg.enable_query_cache = false;
        cfg.auto_sketch_embeddings = false;
        (crate::engine::TrajectDb::open(cfg).unwrap(), dir)
    }

    fn vector_span(i: usize, name: &str, due: &str, embedding: Vec<f32>) -> Span {
        let start_ns = 1_700_000_000_000_000_000 + i as u64 * 1_000;
        Span {
            trace_id: TraceId((i as u128 + 1).to_be_bytes()),
            span_id: SpanId((i as u64 + 1).to_be_bytes()),
            name: name.into(),
            output_text: format!("needle note {}", "word ".repeat(i % 7)),
            attributes: [("due".to_string(), JsonValue::String(due.into()))]
                .into_iter()
                .collect(),
            embedding: Some(embedding),
            start_ns,
            end_ns: start_ns + 500,
            ..Span::default()
        }
    }

    /// A direct read leaves out a row without a distance when `WHERE` fails on it. The same
    /// failure on a row with a distance, or on a row that ranks without one, ends the read.
    #[test]
    fn direct_where_error_ends_the_read_only_on_a_row_that_ranks() {
        let filter = "WHERE CAST(attributes->'due' AS Date) >= '2026-01-01'";
        let nearest = format!(
            "SELECT name FROM spans {filter} ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0])"
        );
        let good = || vector_span(0, "good", "2026-06-01", vec![1.0, 0.0, 0.0]);
        let used = |res: &Result<QueryResult>, used: usize, what: &str| {
            assert!(
                matches!(res, Err(DbError::InvalidArgument(_))),
                "{what}: expected the CAST error, got {res:?}"
            );
            assert_eq!(used, 0, "{what}: memory given back");
        };
        for (what, embedding, has_distance) in [
            ("zero vector", vec![0.0f32, 0.0, 0.0], false),
            ("other width", vec![1.0, 0.0], false),
            ("same width", vec![0.0, 1.0, 0.0], true),
        ] {
            let (db, dir) = open_for_budget_test("where_err");
            db.ingest_span(good()).unwrap();
            db.ingest_span(vector_span(1, "bad_due", "n/a", embedding)).unwrap();
            for place in ["memtable", "file"] {
                let what = format!("{what}, {place}");
                let (res, left) = run_with_budget(&db, &format!("{nearest} LIMIT 5"), 1 << 20, 0);
                if has_distance {
                    used(&res, left, &what);
                } else {
                    let rows = res.unwrap_or_else(|e| panic!("{what}: {e}")).rows;
                    assert_eq!(rows, vec![vec![JsonValue::String("good".into())]], "{what}");
                    assert_eq!(
                        query_string_col(&db, &format!("{nearest} LIMIT 5")),
                        ["good"],
                        "{what}"
                    );
                }
                // `NULLS FIRST` ranks the row, and `RRF` can rank it by its text.
                let (res, left) =
                    run_with_budget(&db, &format!("{nearest} ASC NULLS FIRST LIMIT 5"), 1 << 20, 0);
                used(&res, left, &format!("{what}, NULLS FIRST"));
                let rrf = format!(
                    "SELECT name FROM spans {filter} ORDER BY RRF(BM25('needle'), cosineDistance(embedding, [1.0, 0.0, 0.0])) DESC LIMIT 5"
                );
                let (res, left) = run_with_budget(&db, &rrf, 1 << 20, 0);
                used(&res, left, &format!("{what}, RRF"));
                db.flush().unwrap();
            }
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
        for ends in [
            DbError::QueryExec(String::new()),
            DbError::QueryCancelled(String::new()),
            DbError::Timeout(String::new()),
            DbError::ResourceExhausted(String::new()),
            DbError::PermissionDenied(String::new()),
        ] {
            assert!(ends_direct_read(&ends), "{ends:?}");
        }
        assert!(!ends_direct_read(&DbError::InvalidArgument(String::new())));
    }

    /// Tries every budget from nothing to enough, so that each reservation of the read is the one
    /// that fails in turn. Whatever fails, only what was in use before stays reserved.
    fn assert_every_budget_error_gives_memory_back(
        db: &crate::engine::TrajectDb,
        sql: &str,
        step: usize,
    ) {
        const BEFORE: usize = 1_000;
        let mut failed = HashSet::new();
        let mut answered = 0;
        for budget in (BEFORE..).step_by(step) {
            let (res, left) = run_with_budget(db, sql, budget, BEFORE);
            match res {
                Ok(res) => {
                    assert!(!res.rows.is_empty(), "{sql}: {budget} bytes");
                    answered += 1;
                    // `RRF` changes from windows to the full legs with more memory.
                    if answered == 200 {
                        break;
                    }
                }
                Err(DbError::ResourceExhausted(_)) => {
                    assert_eq!(left, BEFORE, "{sql}: {budget} bytes");
                    failed.insert(budget);
                }
                Err(e) => panic!("{sql}: {budget} bytes: {e}"),
            }
        }
        assert!(failed.len() > 20, "{sql}: only {} budgets failed", failed.len());
    }

    #[test]
    fn every_budget_error_gives_the_memory_back() {
        const NEAR: &str = "cosineDistance(embedding, [1.0, 0.0, 0.0])";
        let (db, dir) = open_for_budget_test("budget_err");
        for i in 0..60usize {
            // The two legs rank the spans in different orders, so `RRF` windows need both reads.
            let angle = ((i * 37) % 60) as f32 * 0.02;
            let sp = vector_span(i, &format!("sp_{i}"), "2026-06-01", vec![angle.cos(), angle.sin(), 0.0]);
            db.ingest_span(sp).unwrap();
            if i == 40 {
                db.flush().unwrap();
            }
        }
        // Linked text is charged when the snapshot is taken and again when it is read.
        for i in 0..4usize {
            db.put_voice_turn(crate::multimodal::voice::VoiceTurn {
                turn_id: format!("turn_{i}"),
                session_id: "session".into(),
                trace_id: TraceId((i as u128 + 1).to_be_bytes()),
                span_id: Some(SpanId((i as u64 + 1).to_be_bytes())),
                spoken_text: "needle spoken words ".repeat(20),
                ..Default::default()
            })
            .unwrap();
        }
        let filter = "WHERE CAST(attributes->'due' AS Date) >= '2026-01-01'";
        let volatile = "WHERE now() > '2020-01-01' AND name != 'x'";
        let rrf = format!("ORDER BY RRF(BM25('needle'), {NEAR}) DESC LIMIT 3");
        for (sql, step) in [
            (format!("SELECT name FROM spans ORDER BY {NEAR} LIMIT 20"), 64),
            (format!("SELECT name FROM spans {filter} ORDER BY {NEAR} LIMIT 20"), 64),
            (format!("SELECT name FROM spans ORDER BY {NEAR} ASC NULLS FIRST LIMIT 20"), 64),
            (format!("SELECT name FROM spans ORDER BY {NEAR}, span_id LIMIT 20"), 64),
            // Windows below half of the memory, the full legs above it.
            (format!("SELECT name FROM spans {rrf}"), 256),
            (format!("SELECT name FROM spans {filter} {rrf}"), 256),
            // Never windows, so the budget of the fusion itself is one of those that fail.
            (format!("SELECT name FROM spans {volatile} {rrf}"), 256),
        ] {
            assert_every_budget_error_gives_memory_back(&db, &sql, step);
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_budget_error_with_several_span_versions_gives_the_memory_back() {
        let (db, dir) = open_for_budget_test("budget_err_parts");
        let part = |i: usize, rest: &str| {
            parse_span_json(&format!(
                r#"{{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"{:016x}","start_ns":{},{rest}}}"#,
                i + 1,
                1_760_000_000_000_000_000u64 + i as u64 * 1_000,
            ))
        };
        for i in 0..20usize {
            db.ingest_span(part(i, &format!(r#""name":"p{i}","embedding":[1.0,{:.3},0.0]"#, i as f32 * 0.02)))
                .unwrap();
        }
        db.flush().unwrap();
        for i in 0..20usize {
            db.ingest_span(part(i, r#""output_text":"needle later part","status":"OK""#)).unwrap();
        }
        const NEAR: &str = "cosineDistance(embedding, [1.0, 0.0, 0.0])";
        for order in [
            format!("{NEAR} LIMIT 5"),
            format!("RRF(BM25('needle'), {NEAR}) DESC LIMIT 5"),
        ] {
            let sql = format!("SELECT name, status FROM spans ORDER BY {order}");
            assert_every_budget_error_gives_memory_back(&db, &sql, 128);
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Errors other than the budget: `WHERE` fails on a row after the index named it and other
    /// rows were kept, on a row of the exact read, and no row has the width of the query vector.
    #[test]
    fn other_errors_give_the_memory_back() {
        use crate::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
        let (db, dir) = open_for_budget_test("other_err");
        let mut items = Vec::new();
        for i in 0..600usize {
            let angle = i as f32 * 0.001;
            let due = if i == 5 { "n/a" } else { "2026-06-01" };
            let sp = vector_span(i, &format!("sp_{i}"), due, vec![angle.cos(), angle.sin(), 0.0]);
            items.push(IvfVectorItem {
                trace_id: sp.trace_id,
                span_id: sp.span_id,
                vector: sp.embedding.clone().unwrap(),
                tenant_id: String::new(),
            });
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        let read = |filter: &str, order: &str| format!("SELECT name FROM spans {filter} ORDER BY {order}");
        let filter = "WHERE CAST(attributes->'due' AS Date) >= '2026-01-01'";
        let near = "cosineDistance(embedding, [1.0, 0.0, 0.0])";
        let wide = "cosineDistance(embedding, [1.0, 0.0, 0.0, 0.0])";
        let queries = [
            read(filter, &format!("{near} LIMIT 10")),
            read(filter, &format!("RRF(BM25('needle'), {near}) DESC LIMIT 3")),
            read("", &format!("{wide} LIMIT 10")),
            read("", &format!("RRF(BM25('needle'), {wide}) DESC LIMIT 3")),
        ];
        for indexed in [false, true] {
            if indexed {
                let cfg = IvfBuildConfig {
                    dim: 3,
                    nlist: 4,
                    ..IvfBuildConfig::default()
                };
                db.build_ivf_vector_index(&items, &cfg).unwrap();
                // Without the bad row the index answers this filter, so with it the error comes
                // from a row that the index named.
                let stmt = select_stmt(&queries[0].replace("WHERE", "WHERE name != 'sp_5' AND"));
                let qctx = QueryExecutionContext::new(None, 64 << 20, None);
                crate::query::executor::execute_statement_with_ctx(
                    &db,
                    crate::query::ast::Statement::Select(stmt),
                    None,
                    "",
                    &qctx,
                )
                .unwrap();
                assert_eq!(qctx.exec_stats.vector_index_answers(), 1);
            }
            for sql in &queries {
                // The second budget is small enough for `RRF` to keep windows.
                for budget in [64 << 20, 400 << 10] {
                    for before in [0, 1_000] {
                        let (res, left) = run_with_budget(&db, sql, budget, before);
                        let what = format!("{sql}: {budget} bytes, indexed: {indexed}");
                        assert!(matches!(res, Err(DbError::InvalidArgument(_))), "{what}: {res:?}");
                        assert_eq!(left, before, "{what}");
                    }
                }
            }
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A filter on a field inside a payload does not skip a file because no span has the value as
    /// its own name. An entry keeps skipping the file at every apply level.
    #[test]
    fn payload_field_hints_skip_files_only_in_entries() {
        use crate::cluster::apply_level::ApplyLevelScope;
        let (db, dir) = open_for_budget_test("payload_hint");
        for i in 0..4usize {
            let mut sp = vector_span(i, &format!("run_{i}"), "", vec![1.0, i as f32 * 0.1, 0.0]);
            sp.tool_result = format!(r#"{{"model":"{}"}}"#, if i % 2 == 0 { "calc" } else { "search" });
            db.ingest_span(sp).unwrap();
        }
        db.flush().unwrap();
        let read = "SELECT name FROM spans WHERE tool_result.model = 'calc' ORDER BY cosineDistance(embedding, [1.0, 0.0, 0.0]) LIMIT 4";
        assert_eq!(query_string_col(&db, read), ["run_0", "run_2"]);
        for level in 1..=3u32 {
            crate::cluster::multi_raft::with_raft_apply_entry_for_test(0, 200 + u64::from(level), || {
                let _level = ApplyLevelScope::enter(level);
                let rows = run_with_budget(&db, read, 1 << 20, 0).0.unwrap().rows;
                assert!(rows.is_empty(), "level {level}: {rows:?}");
            });
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
