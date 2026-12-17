//! SQL vector top-k over immutable segment and memtable snapshots.
use super::*;
use crate::storage::fulltext::{ExactBm25PartitionAccum, ParsedBm25Query, fuse_hybrid_rrf};
use crate::storage::ivf_vector::IvfVectorIndex;
use crate::storage::merkle_dag::MerkleReadHandle;
use std::collections::BinaryHeap;

type Id = (TraceId, SpanId);
type Position = (usize, usize);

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

pub(super) struct Snapshot {
    segments: Vec<Arc<ColumnarSegment>>,
    mem: Vec<Arc<Span>>,
    merkle: MerkleReadHandle,
    lww: bool,
    eval_lsm_snap: Option<crate::storage::eval_lsm::EvalLsmLinkedSnapshot>,
    ivf: Option<Arc<IvfVectorIndex>>,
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
    qctx: &QueryExecutionContext,
) -> Result<()> {
    if heap.len() < k {
        // Includes a slot for growth and the later ID/position lookup.
        qctx.reserve_memory(2 * std::mem::size_of::<Hit>() + 128 + hit.raw_bytes())?;
        heap.push(hit);
    } else if let Some(mut worst) = heap.peek_mut()
        && hit < *worst
    {
        qctx.reserve_memory(hit.raw_bytes().saturating_sub(worst.raw_bytes()))?;
        qctx.release_memory(worst.raw_bytes().saturating_sub(hit.raw_bytes()));
        *worst = hit;
    }
    Ok(())
}

impl Snapshot {
    pub(super) fn capture(
        guard: &crate::engine::DbInner,
        spec: &HybridOrderSpec,
        qctx: &QueryExecutionContext,
    ) -> Result<Self> {
        let segments = guard.columnar.segments.clone();
        let (mem, mem_lww) = guard.span_memtable.snapshot_all_with_lww_flag();
        qctx.reserve_memory(
            (mem.len() + segments.len()).saturating_mul(std::mem::size_of::<usize>()),
        )?;
        let lww = mem_lww || guard.lww_read_dedup_needed.load(AtomicOrdering::Acquire);
        let ivf = if !lww && mem.is_empty() && spec.kind == HybridQueryKind::VectorOnly {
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
            // Budgeted: only the linked-text namespaces are cloned, each charged (`TRA-337`).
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
        Ok(Self {
            segments,
            mem,
            merkle: guard.merkle.read_handle(),
            lww,
            eval_lsm_snap,
            ivf,
        })
    }

    /// The segment iterator skips deleted spans. Track physical positions for
    /// point reads and use the segment ID (not iteration order) for LWW.
    fn visit(
        &self,
        hints: Option<&PushdownHints>,
        candidates: Option<&HashSet<Id>>,
        qctx: &QueryExecutionContext,
        mut f: impl FnMut(Position, Span) -> Result<()>,
    ) -> Result<usize> {
        let mut scanned = 0;
        for (seg_num, seg) in self.segments.iter().enumerate() {
            qctx.check()?;
            // TRA-80: trust a legacy segment's zone map only after its whole-file CRC.
            seg.verify_legacy_crc_before_prune()?;
            if hints.is_some_and(|h| !segment_may_match(&seg.zonemap, h, true)) {
                continue;
            }
            scanned += 1;
            if let Some(ids) = candidates {
                // Fully covered IVF search: verify only matching identities.
                // Keep the row buffer bounded even if many rows share a trace.
                use crate::storage::columnar_seg::ColMask;
                let bytes = (seg.zonemap.row_count as usize).saturating_mul(24);
                qctx.reserve_memory(bytes)?;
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
                qctx.release_memory(bytes);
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
        for (i, sp) in self.mem.iter().enumerate() {
            qctx.check()?;
            f((self.segments.len(), i), (**sp).clone())?;
        }
        Ok(scanned)
    }
    fn rank(&self, pos: Position, sp: &Span) -> (u64, bool, u64, usize) {
        (
            span_lww_version(sp),
            span_is_lww_deleted(sp),
            self.segments
                .get(pos.0)
                .map_or(u64::MAX, |s| s.zonemap.segment_id),
            pos.1,
        )
    }
    fn read(&self, pos: Position) -> Result<Span> {
        if let Some(seg) = self.segments.get(pos.0) {
            seg.read_span_at(pos.1)?
                .ok_or_else(|| DbError::Corruption("missing vector winner".into()))
        } else {
            Ok((*self.mem[pos.1]).clone())
        }
    }

    fn indexed_candidates(
        &self,
        metric: VectorDistanceOp,
        qvec: &[f32],
        k: usize,
        qctx: &QueryExecutionContext,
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
        qctx.reserve_memory(count.saturating_mul(128))?;
        let (hits, _) = ivf.search_with_prefilter_stats(qvec, count, 0, None, None, 4)?;
        if hits.len() < k {
            return Ok(None);
        }
        Ok(Some(
            hits.into_iter().map(|h| (h.trace_id, h.span_id)).collect(),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn query(
        &self,
        stmt: &SelectStmt,
        spec: &HybridOrderSpec,
        ctx: &mut EvalContext,
        policies: &[RlsPolicy],
        extensions: &[BuiltinColumnExtension],
        qctx: &QueryExecutionContext,
        start: Instant,
    ) -> Result<QueryResult> {
        let k = stmt.offset.saturating_add(stmt.limit.unwrap()).max(1);
        let metric = spec.vector_metric.unwrap();
        let qvec = spec.query_vector.as_deref().unwrap();
        let mut hints = PushdownHints::default();
        if let Some(w) = &stmt.where_clause {
            crate::query::planner::extract_pushdown_hints(w, &mut hints);
        }
        let mut winners = HashMap::new();
        if self.lww {
            self.visit(None, None, qctx, |pos, sp| {
                let key = sp.lww_key();
                let rank = self.rank(pos, &sp);
                if let Some(old) = winners.get_mut(&key) {
                    if rank > *old {
                        *old = rank;
                    }
                } else {
                    qctx.reserve_memory(
                        256 + key.tenant_scope.len()
                            + key.raw_span_id.as_ref().map_or(0, String::len),
                    )?;
                    winners.insert(key, rank);
                }
                Ok(())
            })?;
        }
        let live = |pos, sp: &Span| {
            !self.lww
                || (!span_is_lww_deleted(sp)
                    && winners.get(&sp.lww_key()) == Some(&self.rank(pos, sp)))
        };
        let row_for = |sp: &Span| {
            let mut row = span_to_row_with_exts(sp, extensions);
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
            self.visit(None, None, qctx, |pos, mut sp| {
                if !live(pos, &sp) {
                    return Ok(());
                }
                let bytes = crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?;
                qctx.reserve_memory(bytes)?;
                if policies.is_empty() || row_satisfies_rls(&filtered_row(&mut sp), policies) {
                    let old = acc.prefix_dfs.len();
                    accumulate(p, acc, &sp);
                    acc.matches.clear();
                    qctx.reserve_memory((acc.prefix_dfs.len() - old) * 96)?;
                }
                qctx.release_memory(bytes);
                Ok(())
            })?;
        }
        let cap = if parsed.is_some() {
            // Keep all filtered leg hits (budgeted per Hit) so streaming RRF agrees
            // bit-for-bit with generic rank_fusion across every corpus size.
            usize::MAX
        } else {
            k
        };
        let mut vectors = BinaryHeap::new();
        let mut lexical = BinaryHeap::new();
        let mut restrict =
            if !nulls_first && stmt.where_clause.is_none() && policies.is_empty() && stmt.order_by.len() == 1 {
                self.indexed_candidates(metric, qvec, k, qctx)?
            } else {
                None
            };
        let scanned = loop {
            let scanned = self.visit(Some(&hints), restrict.as_ref(), qctx, |pos, mut sp| {
                let id = (sp.trace_id, sp.span_id);
                if restrict.as_ref().is_some_and(|ids| !ids.contains(&id)) || !live(pos, &sp) {
                    return Ok(());
                }
                let dist = sp
                    .embedding
                    .as_deref()
                    .and_then(|e| exact_vector_distance(e, qvec, metric));
                if parsed.is_none() && dist.is_none() && !nulls_first {
                    return Ok(());
                }
                let need_row = !policies.is_empty() || stmt.where_clause.is_some();
                let bytes = if need_row || parsed.is_some() {
                    crate::engine::hydrate_span_with_handle(&mut sp, &self.merkle)?
                } else {
                    0
                };
                qctx.reserve_memory(bytes)?;
                let pass = if need_row {
                    let row = filtered_row(&mut sp);
                    let row_bytes = estimate_rowmap_bytes(&row);
                    qctx.reserve_memory(row_bytes)?;
                    let pass = row_satisfies_rls(&row, policies)
                        && stmt
                            .where_clause
                            .as_ref()
                            .is_none_or(|w| eval_bool(w, &row, ctx));
                    qctx.release_memory(row_bytes);
                    pass
                } else {
                    true
                };
                if let Some(error) = ctx.take_eval_error() {
                    return Err(error);
                }
                if pass {
                    let rank_val = match dist {
                        Some(v) => Some(v as f64),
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
                            qctx,
                        )?;
                    }
                    if let (Some(p), Some(corpus), Some(doc)) = (&parsed, &stats, &mut scratch) {
                        accumulate(p, doc, &sp);
                        if let Some(hit) = doc.matches.pop() {
                            let score = p.score_document(corpus, hit);
                            if score.is_finite() {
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
                                    qctx,
                                )?;
                            }
                        }
                        doc.prefix_dfs.clear();
                    }
                }
                qctx.release_memory(bytes);
                Ok(())
            })?;
            if restrict.is_none() || vectors.len() >= k {
                break scanned;
            }
            qctx.release_memory(vectors.len() * (2 * std::mem::size_of::<Hit>() + 128));
            vectors.clear();
            restrict = None;
        };
        let mut ranked = Vec::new();
        if parsed.is_some() {
            qctx.reserve_memory((vectors.len() + lexical.len()).saturating_mul(192))?;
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
            for h in fuse_hybrid_rrf(&bm, &vec, k, spec.rrf_k, spec.bm25_weight, spec.vec_weight) {
                ranked.push((
                    positions[&(h.trace_id, h.span_id)],
                    Some(h.rrf_score),
                    h.bm25_score,
                ));
            }
        } else {
            ranked.extend(
                vectors
                    .into_sorted_vec()
                    .into_iter()
                    .map(|h| (h.pos, None, None)),
            );
        }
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
            qctx.reserve_memory(added.saturating_add(emb_bytes))?;
            let row = row_for(&sp);
            qctx.reserve_memory(estimate_rowmap_bytes(&row).saturating_mul(2))?;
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
        let fields = super::builtin_wildcard_columns("spans", extensions);
        let (columns, projected) = execute_projection_with_source(stmt, &fields, output, ctx);
        if let Some(error) = ctx.take_eval_error() {
            return Err(error);
        }
        Ok(QueryResult {
            columns,
            rows: projected.into_iter().map(|(v, _, _)| v).collect(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.,
            segments_scanned: scanned,
            segments_pruned: self.segments.len().saturating_sub(scanned),
            text_output: None,
            extra_json: None,
        })
    }
}
