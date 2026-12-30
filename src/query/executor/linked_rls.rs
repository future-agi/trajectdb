//! Span policy inheritance for auxiliary tables. A trace lookup must include
//! foreign spans too; a tenant predicate is only a pruning hint for discovery.

use super::*;
use crate::storage::stateless_ingest::{StatelessSegmentMeta, span_memory_bytes};

// Reserve room for hash table slack and control bytes as well as owned strings.
fn key_bytes(key: &SpanLwwKey) -> usize {
    2 * std::mem::size_of::<SpanLwwKey>()
        + key.tenant_scope.len()
        + key.raw_span_id.as_ref().map_or(0, String::len)
}

// A tenant catalog usually has one scope and canonical span IDs. Store that
// scope once. Keep the full key for other scopes and lossless string IDs: a
// fingerprint collision must never merge two spans or hide a winning update.
#[derive(Default)]
struct CatalogKeys<T> {
    scope: Option<String>,
    canonical: HashMap<(TraceId, SpanId), T>,
    other: HashMap<SpanLwwKey, T>,
    charged: usize,
}

impl<T> CatalogKeys<T> {
    fn compact(&self, key: &SpanLwwKey) -> bool {
        key.raw_span_id.is_none() && self.scope.as_ref().is_none_or(|s| s == &key.tenant_scope)
    }

    // Return the existing value on a duplicate, or reserve and insert the first value.
    fn record(
        &mut self,
        key: SpanLwwKey,
        value: T,
        replay_bytes: usize,
        qctx: &QueryExecutionContext,
    ) -> Result<Option<&mut T>> {
        fn insert<K: Eq + std::hash::Hash, V>(
            map: &mut HashMap<K, V>,
            key: K,
            value: V,
            strings: usize,
            charge: impl FnOnce(usize) -> Result<()>,
        ) -> Result<Option<&mut V>> {
            use std::collections::hash_map::Entry;
            match map.entry(key) {
                Entry::Occupied(e) => {
                    charge(0)?;
                    Ok(Some(e.into_mut()))
                }
                Entry::Vacant(e) => {
                    charge(2 * std::mem::size_of::<(K, V)>() + 16 + strings)?;
                    e.insert(value);
                    Ok(None)
                }
            }
        }

        let compact = self.compact(&key);
        // Reserve once per candidate. Replay flags outlive the key maps.
        let charge = |bytes| {
            if bytes + replay_bytes > 0 {
                qctx.reserve_memory(bytes + replay_bytes)?;
                self.charged += bytes;
            }
            Ok(())
        };
        if compact {
            let mut strings = 0;
            if self.scope.is_none() {
                strings = key.tenant_scope.len();
                self.scope = Some(key.tenant_scope);
            }
            insert(&mut self.canonical, (key.trace_id, key.span_id), value, strings, charge)
        } else {
            let strings = key.tenant_scope.len() + key.raw_span_id.as_ref().map_or(0, String::len);
            insert(&mut self.other, key, value, strings, charge)
        }
    }

    fn get_mut(&mut self, key: &SpanLwwKey) -> Option<&mut T> {
        if self.compact(key) {
            self.canonical.get_mut(&(key.trace_id, key.span_id))
        } else {
            self.other.get_mut(key)
        }
    }
}

fn add_trace(ids: &mut HashSet<TraceId>, id: TraceId, qctx: &QueryExecutionContext) -> Result<()> {
    if !ids.contains(&id) {
        qctx.reserve_memory(48)?;
        ids.insert(id);
    }
    Ok(())
}

fn visible(sp: &Span, policies: &[RlsPolicy]) -> bool {
    // These fields are copied verbatim from attributes (or NULL) by span_to_row.
    // Avoid materializing the payload, embedding and attribute map for tenant roles.
    for p in policies {
        if p.filter_value.eq_ignore_ascii_case("null") {
            return false;
        }
        match p.filter_column.as_str() {
            "project_id" | "org_id" | "workspace_id" | "environment" => {
                let Some(value) = sp.attributes.get(&p.filter_column) else {
                    return false;
                };
                if !rls_value_matches(value, &p.filter_value) {
                    return false;
                }
            }
            "user_id" if sp.user_id == p.filter_value => {}
            "user_id" => return false,
            _ => return row_satisfies_rls(&span_to_row(sp), policies),
        }
    }
    true
}

fn tenant_segment(seg: &ColumnarSegment, policies: &[RlsPolicy]) -> bool {
    policies.iter().all(|p| {
        let value = p.filter_value.as_str();
        match p.filter_column.as_str() {
            // The project index contains only non-empty strings. A policy that
            // can match a formatted non-string value needs the residual check.
            "project_id" | "org_id" | "workspace_id"
                if !value.eq_ignore_ascii_case("null")
                    && !matches!(value, "true" | "false")
                    && !value.starts_with(['[', '{'])
                    && value.parse::<f64>().is_err() => seg.zonemap.may_match_project(value),
            "project_id" | "org_id" | "workspace_id" | "tenant_id" | "customer_id" | "environment"
                if !value.eq_ignore_ascii_case("null")
                    && !matches!(value, "-0.0000" | "")
                    && !value.starts_with(['[', '{']) => {
                    seg.zonemap.may_match_attr_value(&p.filter_column, value)
                }
            "user_id" if !value.is_empty() => seg.zonemap.may_match_user(value),
            "experiment_id" if !value.is_empty() => seg.zonemap.may_match_experiment(value),
            _ => true,
        }
    })
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    Traces(&'a HashSet<TraceId>),
    Experiments(&'a HashSet<&'a str>),
    Catalog,
}

impl Scope<'_> {
    fn accepts(self, sp: &Span) -> bool {
        match self {
            Self::Traces(ids) => ids.contains(&sp.trace_id),
            Self::Experiments(ids) => ids.contains(sp.experiment_id.as_str()),
            Self::Catalog => true,
        }
    }

    fn segment(self, seg: &ColumnarSegment, policies: &[RlsPolicy]) -> bool {
        match self {
            Self::Traces(ids) => ids.iter().any(|id| seg.zonemap.may_match_trace(id)),
            Self::Experiments(ids) => {
                tenant_segment(seg, policies)
                    && seg.zonemap.experiments.iter().any(|id| ids.contains(id.as_str()))
            }
            Self::Catalog => tenant_segment(seg, policies),
        }
    }
}

/// Keep one immutable snapshot across discovery and LWW resolution. In particular,
/// never refresh the manifest between reading a candidate and its tombstone.
struct Snapshot<'a> {
    db: &'a TrajectDb,
    policies: &'a [RlsPolicy],
    qctx: &'a QueryExecutionContext,
    local: Vec<Arc<ColumnarSegment>>,
    remote: Vec<StatelessSegmentMeta>,
    total: usize,
    mem: Vec<Arc<Span>>,
    lww: bool,
    tombstones: Option<crate::engine::LwwTombstoneSnapshot>,
    tomb_kr: Option<crate::crypto::aead::KeyRing>,
    write_order: bool,
}

impl<'a> Snapshot<'a> {
    fn new(
        db: &'a TrajectDb,
        policies: &'a [RlsPolicy],
        scope: Scope<'_>,
        qctx: &'a QueryExecutionContext,
    ) -> Result<Self> {
        qctx.check()?;
        if let Some(engine) = db.stateless_s3() {
            // Linked tables use committed objects only. The stateless catalog also
            // includes the local memtable, as in the unrestricted catalog path.
            let mem = if matches!(scope, Scope::Catalog) {
                db.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?
                    .snapshot_all_memtable()
            } else {
                Vec::new()
            };
            let remote = engine.list_active_segments()?;
            qctx.check()?;
            return Ok(Self {
                db,
                policies,
                qctx,
                local: Vec::new(),
                total: remote.len(),
                remote,
                mem,
                // Remote reads resolve duplicates even without explicit versions.
                lww: true,
                tombstones: None,
                tomb_kr: None,
                write_order: false,
            });
        }
        let legacy_attr_cat = crate::cluster::apply_level::legacy_attribute_catalog_active();
        let (mut local, mem, mut lww, tombstones, tomb_kr, write_order) = {
            let g = db.inner.read().map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mem = match scope {
                Scope::Traces(ids) => g.span_memtable.spans_for_traces(ids),
                _ => g.snapshot_all_memtable(),
            };
            let tombstones = if legacy_attr_cat || !g.has_active_lww_tombstones() {
                None
            } else {
                Some(g.active_lww_tombstone_snapshot())
            };
            let tomb_kr = g.columnar.key_ring_clone();
            let lww = (!legacy_attr_cat && tombstones.is_some())
                || g.memtable_has_lww_attrs()
                || g.lww_read_dedup_needed.load(AtomicOrdering::Acquire);
            (
                g.columnar.segments.clone(),
                mem,
                lww,
                tombstones,
                tomb_kr,
                g.columnar.write_order(),
            )
        };
        let total = local.len();
        if !lww {
            // Confirmation may read a shredded-attribute directory. Do not do
            // even that I/O for a segment excluded by the trace Bloom filter.
            if matches!(scope, Scope::Traces(_)) {
                // a legacy trace Bloom is trusted only after its file CRC.
                for seg in &local {
                    seg.verify_legacy_crc_before_prune()?;
                }
                local.retain(|seg| scope.segment(seg, policies));
            }
            lww = confirm_lww_active(&local, &mem);
        }
        if write_order {
            local.sort_by_key(|s| crate::storage::columnar_seg::segment_write_order_key(s));
        }
        Ok(Self {
            db,
            policies,
            qctx,
            local,
            remote: Vec::new(),
            total,
            mem,
            lww,
            tombstones,
            tomb_kr,
            write_order,
        })
    }

    fn visit(
        &self,
        scope: Scope<'_>,
        accept: impl FnMut(u64, &Span) -> Result<()>,
    ) -> Result<usize> {
        self.visit_except(scope, |_| false, accept)
    }

    fn visit_except(
        &self,
        scope: Scope<'_>,
        skip: impl Fn(u64) -> bool,
        mut accept: impl FnMut(u64, &Span) -> Result<()>,
    ) -> Result<usize> {
        // Preserve memtable-first catalog deduplication on unversioned reads.
        if !skip(u64::MAX) {
            for sp in &self.mem {
                if scope.accepts(sp) {
                    self.qctx.check()?;
                    accept(u64::MAX, sp)?;
                }
            }
        }
        let mut scanned = 0;
        let mut segment = |seg: &ColumnarSegment, order: u64| -> Result<()> {
            if !scope.segment(seg, self.policies) {
                return Ok(());
            }
            // Decode one row at a time with the streaming reader. The compressed
            // frame, its decompressed size and each decoded span count against the
            // query budget while in use and are released on every exit.
            let mut row = |_: usize, mut sp: Span| -> Result<bool> {
                if scope.accepts(&sp) {
                    let mut payload = QueryScratch::new(self.qctx);
                    if self.db.is_stateless_s3() {
                        let before = span_memory_bytes(&sp);
                        crate::engine::restore_stateless_inline_payloads(&mut sp);
                        payload.reserve(span_memory_bytes(&sp).saturating_sub(before))?;
                    }
                    accept(order, &sp)?;
                }
                Ok(true)
            };
            // Sparse lookups use the exact trace index, including deletion masks.
            // For broad sets decode each matching group at most once.
            if let Scope::Traces(ids) = scope
                && ids.len() <= 64
                && seg.has_trace_index()
                && seg.has_row_groups()
            {
                if seg.zonemap.row_count as usize > crate::codec::columnar::MAX_COL_ROWS {
                    return Err(DbError::Corruption("trace index exceeds segment row limit".into()));
                }
                let index = seg.read_trace_index_cached()?;
                let mut matched = false;
                for id in ids {
                    let Ok(pos) = index.binary_search_by_key(&id.0, |entry| entry.0) else {
                        continue;
                    };
                    matched = true;
                    let (_, start, count) = index[pos];
                    let end = start.checked_add(count)
                        .filter(|&n| n <= seg.zonemap.row_count)
                        .ok_or_else(|| DbError::Corruption("invalid trace index range".into()))?;
                    // A single trace can itself span many remote row groups. The
                    // reader charges one group at a time and checks cancellation
                    // between groups and rows.
                    seg.visit_query_rows(
                        self.qctx,
                        (None, None),
                        Some(start as usize..end as usize),
                        &mut row,
                    )?;
                }
                scanned += usize::from(matched);
            } else if let Scope::Traces(ids) = scope
                && seg.has_trace_index()
                && seg.has_row_groups()
            {
                // A large union of Bloom probes is almost always positive. Intersect
                // the exact index instead and read each affected group only once.
                let index = seg.read_trace_index_cached()?;
                let mut ranges = index.iter().filter(|entry| ids.contains(&TraceId(entry.0))).peekable();
                if ranges.peek().is_none() {
                    return Ok(());
                }
                let groups = seg.read_row_group_dir()?;
                let mut flags_scratch = QueryScratch::new(self.qctx);
                flags_scratch.reserve(groups.len())?;
                let mut needed = vec![false; groups.len()];
                for &(_, start, count) in ranges {
                    self.qctx.check()?;
                    let end = start.checked_add(count)
                        .filter(|&n| n <= seg.zonemap.row_count)
                        .ok_or_else(|| DbError::Corruption("invalid trace index range".into()))?;
                    let first = groups.partition_point(|g| g.start_row.saturating_add(g.row_count) <= start);
                    for (g, flag) in groups[first..].iter().zip(&mut needed[first..]) {
                        if g.start_row >= end {
                            break;
                        }
                        *flag = true;
                    }
                }
                scanned += 1;
                // The reader calls the predicate once per directory entry, in order.
                let mut flags = needed.into_iter();
                seg.visit_query_rows_matching(
                    self.qctx,
                    (None, None),
                    None,
                    |_| flags.next().unwrap_or(true),
                    row,
                )?;
            } else {
                scanned += 1;
                seg.visit_query_rows_matching(
                    self.qctx,
                    (None, None),
                    None,
                    |rg| match scope {
                        Scope::Traces(ids) if ids.len() <= 4096 => ids.iter().any(|id| {
                            *id >= rg.min_trace_id && *id <= rg.max_trace_id
                        }),
                        _ => true,
                    },
                    row,
                )?;
            }
            Ok(())
        };
        if let Some(engine) = self.db.stateless_s3() {
            let mut seen = HashSet::new();
            let mut metadata = QueryScratch::new(self.qctx);
            for (i, meta) in self.remote.iter().enumerate() {
                self.qctx.check()?;
                // A complete source needs no Bloom probes on recheck. Still mark
                // its object seen so a duplicate manifest entry cannot replay it.
                let complete = skip(i as u64);
                if !complete {
                    match scope {
                        Scope::Traces(ids) => {
                            // Probing decodes the manifest's inline Bloom filter.
                            let mut probe = QueryScratch::new(self.qctx);
                            probe.reserve(meta.trace_bloom_b64.as_ref().map_or(0, String::len))?;
                            if !meta.may_contain_any_trace(ids.iter()) {
                                continue;
                            }
                        }
                        Scope::Experiments(ids) if !meta.experiments.is_empty()
                            && !meta.experiments.iter().any(|id| ids.contains(id.as_str())) => continue,
                        _ => {}
                    }
                }
                if !seen.insert(meta.object_key.as_str()) {
                    continue;
                }
                metadata.reserve(48)?;
                if !complete {
                    let seg = engine.reader().open_remote_segment(meta)?;
                    self.qctx.check()?;
                    // as below, a legacy zonemap prunes only after its whole-file CRC.
                    seg.verify_legacy_crc_before_prune()?;
                    segment(seg.as_ref(), i as u64)?;
                }
            }
        } else {
            for (i, seg) in self.local.iter().enumerate() {
                self.qctx.check()?;
                let order = if self.write_order {
                    i as u64
                } else {
                    seg.zonemap.segment_id
                };
                if !skip(order) {
                    // the trace and tenant Bloom prunes in `segment` trust a legacy
                    // segment only after its whole-file CRC.
                    seg.verify_legacy_crc_before_prune()?;
                    segment(seg.as_ref(), order)?;
                }
            }
        }
        self.qctx.check()?;
        Ok(scanned)
    }

    // Only trace identity is immutable across versions. Discover traces in
    // tenant/experiment segments, then include updates outside those segments.
    fn discover(&self, scope: Scope<'_>) -> Result<HashSet<TraceId>> {
        let mut ids = HashSet::new();
        self.visit(scope, |_, sp| {
            if !span_is_lww_deleted(sp) && visible(sp, self.policies) {
                add_trace(&mut ids, sp.trace_id, self.qctx)?;
            }
            Ok(())
        })?;
        Ok(ids)
    }

    // Remote segments use manifest order and the storage reader's version/delete
    // coercions before the executor's tombstone check.
    fn rank(&self, order: u64, sp: &Span) -> Result<((u64, bool, u64), bool)> {
        if self.db.is_stateless_s3() && order != u64::MAX {
            let deleted = sp.is_lww_deleted();
            Ok(((sp.lww_version(), deleted, order), !deleted && !span_is_lww_deleted(sp)))
        } else {
            let ver = span_lww_version(sp);
            let deleted = span_is_lww_deleted(sp);
            let tombstoned = match self.tombstones.as_ref() {
                Some(t) => t
                    .get(&sp.lww_key(), self.tomb_kr.as_ref())?
                    .is_some_and(|tv| ver <= tv),
                None => false,
            };
            Ok(((ver, deleted, order), !deleted && !tombstoned))
        }
    }

    // Resolve the same (version, delete, source, row) ordering as insert_span_lww,
    // retaining only the requested projection, never a span or its payload.
    fn winners<T: Copy>(
        &self,
        ids: &HashSet<TraceId>,
        project: impl Fn(&Span) -> T,
        mut emit: impl FnMut(T) -> Result<()>,
    ) -> Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut winners = HashMap::<SpanLwwKey, ((u64, bool, u64), Option<T>)>::new();
        // Released on every exit, including a budget or cancellation error.
        let mut scratch = QueryScratch::new(self.qctx);
        let scanned = self.visit(Scope::Traces(ids), |order, sp| {
            let (rank, live) = self.rank(order, sp)?;
            let value = || live.then(|| project(sp));
            match winners.entry(sp.lww_key()) {
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    if rank >= e.get().0 {
                        e.insert((rank, value()));
                    }
                }
                std::collections::hash_map::Entry::Vacant(e) => {
                    let bytes = key_bytes(e.key()) + 64 + 2 * std::mem::size_of::<Option<T>>();
                    scratch.reserve(bytes)?;
                    e.insert((rank, value()));
                }
            }
            Ok(())
        })?;
        for (i, (_, value)) in winners.into_values().enumerate() {
            if i.is_multiple_of(1024) {
                self.qctx.check()?;
            }
            if let Some(value) = value {
                emit(value)?;
            }
        }
        Ok(scanned)
    }

    // Aggregate during discovery. Tenant-pure segments with unique live keys
    // need only one decode, even when the store requires LWW resolution.
    fn catalog_lww(&self, catalog: &mut Catalog) -> Result<usize> {
        let mut winners = CatalogKeys::default();
        let mut complete = HashMap::new();
        let mut current = None;
        let mut all_visible = true;
        let mut keep = Vec::new();
        let mut charged = 0;
        let mut scanned = self.visit(Scope::Catalog, |order, sp| {
            let (rank, live) = self.rank(order, sp)?;
            let candidate = live && visible(sp, self.policies);
            // A visit processes each source contiguously. Update the source map
            // only at its first row and its first hidden row.
            if current != Some(order) {
                self.qctx.reserve_memory(48)?;
                charged += 48;
                complete.insert(order, candidate);
                current = Some(order);
                all_visible = candidate;
            }
            if !candidate {
                if all_visible {
                    complete.insert(order, false);
                    all_visible = false;
                }
                return Ok(());
            }
            let ordinal = keep.len();
            if let Some(prev) = winners.record(sp.lww_key(), (rank, ordinal), 2, self.qctx)? {
                if rank < prev.0 {
                    keep.push(false);
                    return Ok(());
                }
                keep[prev.1] = false;
                *prev = (rank, ordinal);
            }
            keep.push(true);
            catalog.observe(order, sp, self)
        })?;

        // A policy column can change without changing the LWW key. Check hidden
        // rows and tombstones too, but only for traces with a visible candidate.
        // Revisit mixed sources in row order so the last equal-rank row wins.
        // Defer the trace set until we know whether any source needs checking.
        // Count pruned sources too: they can still contain a newer hidden row.
        let sources = self.total + usize::from(!self.mem.is_empty());
        if !keep.is_empty() && (complete.len() != sources || complete.values().any(|&v| !v)) {
            let mut ids = HashSet::new();
            let traces = winners.canonical.keys().map(|k| k.0)
                .chain(winners.other.keys().map(|k| k.trace_id));
            for (i, id) in traces.enumerate() {
                // Many spans may share one trace, so reservations alone aren't a deadline check.
                if i.is_multiple_of(1024) {
                    self.qctx.check()?;
                }
                add_trace(&mut ids, id, self.qctx)?;
            }
            charged += 48 * ids.len();
            let mut last = None;
            self.visit_except(
                Scope::Traces(&ids),
                |order| complete.get(&order) == Some(&true),
                |order, sp| {
                    if last != Some(order) {
                        if order != u64::MAX && !complete.contains_key(&order) {
                            scanned += 1;
                        }
                        last = Some(order);
                    }
                    if let Some((best, ordinal)) = winners.get_mut(&sp.lww_key()) {
                        let (rank, live) = self.rank(order, sp)?;
                        if rank >= *best {
                            *best = rank;
                            keep[*ordinal] = live && visible(sp, self.policies);
                        }
                    }
                    Ok(())
                },
            )?;
        }
        charged += winners.charged;
        drop(winners);
        drop(complete);
        self.qctx.release_memory(charged);

        // Only actual replacements require a replay. Reuse discovery order and
        // tenant pruning, not a second scan of every segment sharing a trace.
        if keep.contains(&false) {
            catalog.clear(self.qctx);
            let mut flags = keep.iter();
            let mismatch = || DbError::Corruption("catalog snapshot changed during replay".into());
            self.visit(Scope::Catalog, |order, sp| {
                if self.rank(order, sp)?.1 && visible(sp, self.policies)
                    && *flags.next().ok_or_else(mismatch)?
                {
                    catalog.observe(order, sp, self)?;
                }
                Ok(())
            })?;
            if flags.next().is_some() {
                return Err(mismatch());
            }
        }
        self.qctx.release_memory(2 * keep.len());
        Ok(scanned)
    }
}

/// Only push necessary equalities on the link itself. Never evaluate arbitrary
/// user expressions on hidden rows or move predicates across sampling or joins.
fn prefilter(stmt: &SelectStmt, rows: &mut Vec<RowMap>, column: &str) {
    let Some(expr) = &stmt.where_clause else { return };
    if !stmt.joins.is_empty()
        || !stmt.array_joins.is_empty()
        || stmt.sample.is_some()
        || !stmt.from_column_aliases.is_empty()
    {
        return;
    }
    let mut conjuncts = Vec::new();
    collect_and_conjuncts(expr, &mut conjuncts);
    for conjunct in conjuncts {
        let Expr::Binary { left, op: BinOp::Eq, right } = conjunct else { continue };
        let (name, value) = match (left.as_ref(), right.as_ref()) {
            (Expr::Column(c), Expr::Literal(Literal::Str(s)))
            | (Expr::Literal(Literal::Str(s)), Expr::Column(c)) => (c, s),
            _ => continue,
        };
        let bare = match name.split_once('.') {
            Some((alias, field)) if stmt.from_alias.as_deref().or(stmt.from_raw_name.as_deref())
                .is_some_and(|a| a.eq_ignore_ascii_case(alias)) => field,
            Some(_) => continue,
            None => name.as_str(),
        };
        let field = if bare.eq_ignore_ascii_case(column) {
            column
        } else if bare.eq_ignore_ascii_case("span_id") && column == "trace_id" {
            "span_id"
        } else {
            continue;
        };
        if matches!(stmt.from, TableRef::Scores) && field == "trace_id" {
            // Score rows can contain lossless IDs; the score store already pushed
            // its indexable predicates. Leave residual comparisons to SQL.
            continue;
        }
        if stmt.projections.iter().any(|item| {
            matches!(item, SelectItem::Expr { alias: Some(a), .. } if a.eq_ignore_ascii_case(field))
        }) {
            continue;
        }
        // These trace IDs are canonical hex. Normalize the literal once using
        // the same strict parser as trace_id_json_eq; other links compare exactly.
        let canonical = if field == "trace_id" {
            TraceId::from_hex(value).ok().map(|t| t.to_hex())
        } else {
            None
        };
        let expected = canonical.as_deref().unwrap_or(value);
        rows.retain(|row| row.get(field).is_none_or(|v| v.as_str() == Some(expected)));
    }
}

pub(super) fn retain_visible(
    db: &TrajectDb,
    stmt: &SelectStmt,
    rows: &mut Vec<RowMap>,
    policies: &[RlsPolicy],
    qctx: &QueryExecutionContext,
    plan: &mut crate::query::planner::QueryPlan,
) -> Result<()> {
    // With no candidate links we take no span snapshot. Don't report the
    // source table's segment count as span segments pruned by this check.
    plan.segments_total = 0;
    plan.segments_scanned = 0;
    plan.segments_pruned = 0;
    let column = match stmt.from {
        TableRef::DatasetNamed { .. } => "source_trace_id",
        TableRef::Experiments => "experiment_id",
        _ => "trace_id",
    };
    prefilter(stmt, rows, column);
    if rows.is_empty() {
        return Ok(());
    }
    fn link<'a>(row: &'a RowMap, column: &str) -> Option<(&'a str, &'a str)> {
        let id = row.get(column)?.as_str().filter(|s| !s.is_empty())?;
        Some((id, row.get("span_id").and_then(JsonValue::as_str).unwrap_or("")))
    }
    // Borrow the requested keys from the source. None means unseen; false for a
    // trace is sticky, whereas an exact span or experiment needs one visible hit.
    // The scratch reservation is released on every exit, including errors.
    let mut scratch = QueryScratch::new(qctx);
    let mut links = HashMap::new();
    let mut states = Vec::<Option<bool>>::new();
    let mut traces = HashSet::new();
    let mut experiments = HashSet::new();
    let mut need_span = false;
    for (i, row) in rows.iter().enumerate() {
        if i.is_multiple_of(1024) {
            qctx.check()?;
        }
        let Some((id, sid)) = link(row, column) else { continue };
        if let std::collections::hash_map::Entry::Vacant(e) = links.entry((id.as_bytes(), sid.as_bytes())) {
            scratch.reserve(96)?;
            e.insert(states.len());
            states.push(None);
            need_span |= !sid.is_empty();
            if column == "experiment_id" {
                scratch.reserve(48)?;
                experiments.insert(id);
            } else {
                let tid = if id.len() == 32 && !id.starts_with('+')
                    && let Ok(bits) = u128::from_str_radix(id, 16)
                {
                    TraceId(bits.to_be_bytes())
                } else {
                    TraceId::parse_flexible(id)?
                };
                if !traces.contains(&tid) {
                    scratch.reserve(48)?;
                    traces.insert(tid);
                }
            }
        }
    }
    if links.is_empty() {
        drop(links);
        drop(experiments);
        rows.clear();
        return Ok(());
    }
    let scope = if column == "experiment_id" {
        Scope::Experiments(&experiments)
    } else {
        Scope::Traces(&traces)
    };
    let snapshot = Snapshot::new(db, policies, scope, qctx)?;
    let lookup = |id: &[u8], sid: &[u8]| links.get(&(id, sid)).copied();
    let project = |sp: &Span| {
        let allowed = visible(sp, policies);
        let mut hits = [None; 4];
        if column == "experiment_id" {
            if allowed {
                hits[0] = lookup(sp.experiment_id.as_bytes(), b"");
            }
        } else {
            // Preserve the original canonical and display pairs independently.
            let tid = trace_id_to_hex_stack(&sp.trace_id.0);
            hits[0] = lookup(&tid, b"");
            let raw_tid = sp.raw_trace_id().map(str::as_bytes);
            if let Some(raw) = raw_tid {
                hits[1] = lookup(raw, b"");
            }
            if allowed && need_span {
                let sid = span_id_to_hex_stack(&sp.span_id.0);
                hits[2] = lookup(&tid, &sid);
                let raw_sid = sp.raw_span_id().map(str::as_bytes);
                if raw_tid.is_some() || raw_sid.is_some() {
                    hits[3] = lookup(raw_tid.unwrap_or(&tid), raw_sid.unwrap_or(&sid));
                }
            }
        }
        (hits, allowed)
    };
    let mut apply = |(hits, allowed): ([Option<usize>; 4], bool)| -> Result<()> {
        for i in hits.into_iter().flatten() {
            states[i] = Some(allowed && states[i] != Some(false));
        }
        Ok(())
    };
    let scanned = if !snapshot.lww {
        snapshot.visit(scope, |_, sp| apply(project(sp)))?
    } else if matches!(scope, Scope::Experiments(_)) {
        let discovered = snapshot.discover(scope)?;
        let scanned = snapshot.winners(&discovered, project, apply)?;
        qctx.release_memory(48 * discovered.len());
        scanned
    } else {
        snapshot.winners(&traces, project, apply)?
    };
    plan.segments_total = snapshot.total;
    plan.segments_scanned = scanned;
    plan.segments_pruned = plan.segments_total.saturating_sub(scanned);
    scratch.reserve(rows.len())?;
    let mut keep = Vec::with_capacity(rows.len());
    for (n, row) in rows.iter().enumerate() {
        if n.is_multiple_of(1024) {
            qctx.check()?;
        }
        keep.push(link(row, column).is_some_and(|(id, sid)| {
            lookup(id.as_bytes(), sid.as_bytes()).is_some_and(|i| states[i] == Some(true))
        }));
    }
    drop(links);
    drop(experiments);
    let mut keep = keep.into_iter();
    rows.retain(|_| keep.next().unwrap_or(false));
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DatasetItemState {
    Visible,
    Shared,
    Foreign,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DatasetOwnershipOutcome {
    /// No `Foreign` item was encountered; `has_own` is true iff at least one item
    /// resolved to `Visible` or `Shared`.
    Clean { has_own: bool },
    /// Stopped early upon encountering the first `Foreign` item (missing `source_trace_id`
    /// or a trace whose live spans are all denied by `policies`).
    Foreign,
}

pub(super) const PROMOTE_LARGE_SCAN_TRACE_THRESHOLD: usize = 64;
const PROMOTE_PREFIX_TRACES: usize = 73; // 1 + 8 + 64
const MAX_OWNERSHIP_TRACE_CHUNK: usize = 2_048;

/// Check dataset item ownership against `policies`, stopping at the first `Foreign` item
/// instead of scanning every trace in the dataset. After the first 73 distinct traces (`1`, `8`,
/// `64`), sorts the remainder by `TraceId` and scans in chunks of at most 2,048 traces, halving a
/// chunk and retrying on memory-limit errors (refusing only if a single trace does not fit).
/// When more than 64 distinct traces must be scanned, invokes `acquire_large_scan` before reading
/// spans and holds the returned guard until the scan completes.
pub(super) fn check_dataset_items_ownership_with_gate<G>(
    db: &TrajectDb,
    items: &[crate::model::eval::DatasetItem],
    policies: &[RlsPolicy],
    qctx: &QueryExecutionContext,
    acquire_large_scan: impl FnOnce() -> Result<G>,
) -> Result<DatasetOwnershipOutcome> {
    if items.is_empty() {
        return Ok(DatasetOwnershipOutcome::Clean { has_own: false });
    }
    let mut scratch = QueryScratch::new(qctx);
    let mut ordered_traces: Vec<TraceId> = Vec::new();
    let mut unique: HashSet<TraceId> = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        if i.is_multiple_of(1024) {
            qctx.check()?;
        }
        let Some(tid) = item.source_trace_id else {
            return Ok(DatasetOwnershipOutcome::Foreign);
        };
        if unique.insert(tid) {
            scratch.reserve(48)?;
            ordered_traces.push(tid);
        }
    }
    let _large_scan_guard = if ordered_traces.len() > PROMOTE_LARGE_SCAN_TRACE_THRESHOLD {
        Some(acquire_large_scan()?)
    } else {
        None
    };
    let mut has_own = false;
    let mut offset = 0usize;
    let mut prefix_step = 1usize;
    let mut bulk_cap = MAX_OWNERSHIP_TRACE_CHUNK;
    let mut sorted_tail = false;
    while offset < ordered_traces.len() {
        qctx.check()?;
        let target = if offset < PROMOTE_PREFIX_TRACES {
            prefix_step
                .min(PROMOTE_PREFIX_TRACES - offset)
                .min(ordered_traces.len() - offset)
        } else {
            if !sorted_tail {
                ordered_traces[offset..].sort_unstable();
                sorted_tail = true;
            }
            bulk_cap.min(ordered_traces.len() - offset)
        };
        let mut step_len = target.max(1);
        let mut halved = false;
        loop {
            qctx.check()?;
            let end = offset + step_len;
            let mut chunk_traces: HashSet<TraceId> = HashSet::with_capacity(step_len);
            let mut seen: HashMap<TraceId, (bool, bool)> = HashMap::with_capacity(step_len);
            for &tid in &ordered_traces[offset..end] {
                chunk_traces.insert(tid);
                seen.insert(tid, (false, false));
            }
            let scan_res: Result<()> = (|| {
                let scope = Scope::Traces(&chunk_traces);
                let snapshot = Snapshot::new(db, policies, scope, qctx)?;
                let project = |sp: &Span| (sp.trace_id, visible(sp, policies));
                let mut apply = |(tid, allowed): (TraceId, bool)| -> Result<()> {
                    if let Some((saw_allowed, saw_denied)) = seen.get_mut(&tid) {
                        if allowed {
                            *saw_allowed = true;
                        } else {
                            *saw_denied = true;
                        }
                    }
                    Ok(())
                };
                if !snapshot.lww {
                    snapshot.visit(scope, |_, sp| apply(project(sp)))?;
                } else {
                    snapshot.winners(&chunk_traces, project, apply)?;
                }
                Ok(())
            })();
            match scan_res {
                Ok(()) => {
                    for &tid in &ordered_traces[offset..end] {
                        match seen.get(&tid).copied().unwrap_or((false, false)) {
                            (false, true) => return Ok(DatasetOwnershipOutcome::Foreign),
                            (true, _) => has_own = true,
                            (false, false) => {}
                        }
                    }
                    offset = end;
                    break;
                }
                Err(DbError::ResourceExhausted(ref msg))
                    if step_len > 1 && msg.contains("memory") =>
                {
                    step_len = (step_len / 2).max(1);
                    halved = true;
                }
                Err(err) => return Err(err),
            }
        }
        if offset < PROMOTE_PREFIX_TRACES {
            if halved {
                prefix_step = step_len.min(64);
            } else if offset >= 9 {
                prefix_step = 64;
            } else if offset >= 1 {
                prefix_step = 8;
            }
        } else if halved {
            bulk_cap = step_len.saturating_mul(2).min(MAX_OWNERSHIP_TRACE_CHUNK);
        } else {
            bulk_cap = bulk_cap.saturating_mul(2).min(MAX_OWNERSHIP_TRACE_CHUNK);
        }
    }
    Ok(DatasetOwnershipOutcome::Clean { has_own })
}

pub(super) fn dataset_item_states(
    db: &TrajectDb,
    items: &[crate::model::eval::DatasetItem],
    policies: &[RlsPolicy],
    qctx: &QueryExecutionContext,
) -> Result<Vec<DatasetItemState>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut scratch = QueryScratch::new(qctx);
    let mut traces: HashSet<TraceId> = HashSet::new();
    let mut seen: HashMap<TraceId, (bool, bool)> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        if i.is_multiple_of(1024) {
            qctx.check()?;
        }
        if let Some(tid) = item.source_trace_id
            && traces.insert(tid)
        {
            scratch.reserve(96)?;
            seen.insert(tid, (false, false));
        }
    }
    if !traces.is_empty() {
        let scope = Scope::Traces(&traces);
        let snapshot = Snapshot::new(db, policies, scope, qctx)?;
        let project = |sp: &Span| (sp.trace_id, visible(sp, policies));
        let mut apply = |(tid, allowed): (TraceId, bool)| -> Result<()> {
            if let Some((saw_allowed, saw_denied)) = seen.get_mut(&tid) {
                if allowed {
                    *saw_allowed = true;
                } else {
                    *saw_denied = true;
                }
            }
            Ok(())
        };
        if !snapshot.lww {
            snapshot.visit(scope, |_, sp| apply(project(sp)))?;
        } else {
            snapshot.winners(&traces, project, apply)?;
        }
    }
    let mut states = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        if i.is_multiple_of(1024) {
            qctx.check()?;
        }
        let state = match item.source_trace_id {
            None => DatasetItemState::Foreign,
            Some(tid) => match seen.get(&tid).copied().unwrap_or((false, false)) {
                (true, false) => DatasetItemState::Visible,
                (true, true) => DatasetItemState::Shared,
                (false, true) => DatasetItemState::Foreign,
                (false, false) => DatasetItemState::Unknown,
            },
        };
        states.push(state);
    }
    Ok(states)
}

struct CatalogEntry {
    ty: &'static str,
    segs: u64,
    last_seg_order: Option<u64>,
    non_null: u64,
    min: Option<f64>,
    max: Option<f64>,
}

#[derive(Default)]
struct Catalog {
    entries: BTreeMap<String, CatalogEntry>,
    charged: usize,
}

impl Catalog {
    fn clear(&mut self, qctx: &QueryExecutionContext) {
        self.entries.clear();
        qctx.release_memory(self.charged);
        self.charged = 0;
    }

    fn observe(&mut self, order: u64, sp: &Span, snapshot: &Snapshot<'_>) -> Result<()> {
        let legacy_attr_cat = crate::cluster::apply_level::legacy_attribute_catalog_active();
        for (k, v) in &sp.attributes {
            if is_hidden_span_attr(k)
                || (matches!(v, JsonValue::Null)
                    && (!legacy_attr_cat || snapshot.db.is_stateless_s3()))
            {
                continue;
            }
            let (ty, num) = match v {
                JsonValue::Int(i) => ("INT64", Some(*i as f64)),
                JsonValue::Float(f) => ("FLOAT64", Some(*f)),
                JsonValue::Bool(_) => ("BOOL", None),
                _ => ("STRING", None),
            };
            let valid_num = if legacy_attr_cat {
                num
            } else {
                num.filter(|n| !n.is_nan())
            };
            if let Some(e) = self.entries.get_mut(k) {
                if !legacy_attr_cat {
                    e.ty = merge_attr_type_str(e.ty, ty);
                }
                if order != u64::MAX && e.last_seg_order != Some(order) {
                    e.segs += 1;
                    e.last_seg_order = Some(order);
                }
                e.non_null += 1;
                if let Some(n) = valid_num {
                    e.min = Some(e.min.map_or(n, |c| c.min(n)));
                    e.max = Some(e.max.map_or(n, |c| c.max(n)));
                }
            } else {
                snapshot.qctx.reserve_memory(k.len() + 128)?;
                self.charged += k.len() + 128;
                let (segs, last_seg_order) = if order != u64::MAX {
                    (1, Some(order))
                } else {
                    (0, None)
                };
                self.entries.insert(
                    k.clone(),
                    CatalogEntry {
                        ty,
                        segs,
                        last_seg_order,
                        non_null: 1,
                        min: valid_num,
                        max: valid_num,
                    },
                );
            }
        }
        Ok(())
    }
}

pub(super) fn attribute_catalog(
    db: &TrajectDb,
    policies: &[RlsPolicy],
    qctx: &QueryExecutionContext,
) -> Result<(Vec<RowMap>, usize, usize)> {
    let snapshot = Snapshot::new(db, policies, Scope::Catalog, qctx)?;
    let total = snapshot.total;
    let mut catalog = Catalog::default();
    let scanned = if snapshot.lww {
        snapshot.catalog_lww(&mut catalog)?
    } else {
        let mut seen = CatalogKeys::default();
        let scanned = snapshot.visit(Scope::Catalog, |order, sp| {
            if visible(sp, policies) && seen.record(sp.lww_key(), (), 0, qctx)?.is_none() {
                catalog.observe(order, sp, &snapshot)?;
            }
            Ok(())
        })?;
        qctx.release_memory(seen.charged);
        scanned
    };
    let legacy_attr_cat = crate::cluster::apply_level::legacy_attribute_catalog_active();
    let in_replicated_apply = crate::engine::in_replicated_apply()
        || crate::cluster::multi_raft::current_raft_apply_entry().is_some();
    let deterministic_seg_count = if db.is_stateless_s3() { total as i64 } else { 0 };
    let rows: Vec<RowMap> = catalog.entries.into_iter().map(|(k, e)| {
        BTreeMap::from([
            ("attr_key".into(), JsonValue::String(k)),
            ("value_type".into(), JsonValue::String(e.ty.into())),
            (
                "segment_count".into(),
                JsonValue::Int(if legacy_attr_cat || in_replicated_apply {
                    deterministic_seg_count
                } else {
                    e.segs as i64
                }),
            ),
            ("non_null_rows".into(), JsonValue::Int(e.non_null as i64)),
            ("min_num".into(), e.min.map(JsonValue::Float).unwrap_or(JsonValue::Null)),
            ("max_num".into(), e.max.map(JsonValue::Float).unwrap_or(JsonValue::Null)),
        ])
    }).collect();
    Ok((rows, total, scanned))
}

#[test]
fn catalog_keys_preserve_scope_and_lossless_ids() -> Result<()> {
    let qctx = QueryExecutionContext::default();
    let mut index = CatalogKeys::default();
    let key = |scope: &str, raw: Option<&str>| SpanLwwKey {
        tenant_scope: scope.into(),
        trace_id: TraceId([1; 16]),
        span_id: SpanId([2; 8]),
        raw_span_id: raw.map(str::to_owned),
    };
    let keys = [
        key("a", Some("step-A")),
        key("a", None),
        key("b", None),
        key("a", Some("step-B")),
    ];
    for (i, k) in keys.iter().enumerate() {
        assert!(index.record(k.clone(), i, 0, &qctx)?.is_none());
    }
    let charged = index.charged;
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(index.get_mut(k).copied(), Some(i));
        assert_eq!(index.record(k.clone(), 99, 0, &qctx)?.copied(), Some(i));
    }
    assert_eq!(index.charged, charged);
    Ok(())
}

#[test]
fn promote_large_dataset_sorted_chunk_and_memory_halving() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "tdb_linked_rls_chunk_halving_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let db = TrajectDb::open(crate::DbConfig::new(&dir))?;
    // Create 120 distinct traces (> 73 prefix and > 64 large-scan gate) with unsorted IDs.
    let mut items = Vec::with_capacity(120);
    for i in (0u16..120).rev() {
        let mut raw = [0u8; 16];
        raw[0] = (i >> 8) as u8;
        raw[1] = (i & 0xff) as u8;
        raw[15] = 0xaa;
        let tid = TraceId(raw);
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("sp_{i}"),
            ..Span::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String("proj_b".into()));
        db.ingest_spans(vec![sp])?;
        items.push(crate::model::eval::DatasetItem {
            item_id: format!("it_{i}"),
            source_trace_id: Some(tid),
            source_span_id: None,
            input: None,
            expected: None,
            metadata: BTreeMap::new(),
            tags: Vec::new(),
        });
    }
    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
    db.query_as_role("CREATE ROLE tenant_b WRITE API_KEY 'tb_key'", Some("owner_su"))?;
    db.query_as_role(
        "CREATE POLICY p_tb ON spans FOR tenant_b USING (project_id = 'proj_b')",
        Some("owner_su"),
    )?;
    let policies = role_promote_scope(&db, Some("tenant_b"))?
        .expect("tenant_b has span policy")
        .policies;

    // 1. Normal scan of 120 traces triggers the >64 large-scan gate and succeeds across the
    //    sorted tail (after the first 73 traces).
    let qctx_full = QueryExecutionContext::default();
    let mut gate_calls = 0usize;
    let out = check_dataset_items_ownership_with_gate(&db, &items, &policies, &qctx_full, || {
        gate_calls += 1;
        Ok(())
    })?;
    assert_eq!(gate_calls, 1, ">64 distinct traces must invoke large-scan gate once");
    assert!(matches!(out, DatasetOwnershipOutcome::Clean { has_own: true }));

    // 2. <=64 distinct traces never invokes the large-scan gate.
    let mut small_gate_calls = 0usize;
    let out_small =
        check_dataset_items_ownership_with_gate(&db, &items[..64], &policies, &qctx_full, || {
            small_gate_calls += 1;
            Ok(())
        })?;
    assert_eq!(small_gate_calls, 0);
    assert!(matches!(out_small, DatasetOwnershipOutcome::Clean { has_own: true }));

    // 3. Tight memory budget under LWW resolution: ingest an updated `_version` span so
    //    `Snapshot::winners` is active and reserves per-span scratch memory, forcing a 64-trace
    //    step to halve and succeed while a tiny budget that cannot fit even 1 trace refuses cleanly.
    let mut sp0_v2 = Span {
        trace_id: items[0].source_trace_id.unwrap(),
        span_id: SpanId::new_random(),
        name: "sp_lww_trigger".into(),
        ..Span::default()
    };
    sp0_v2
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_b".into()));
    sp0_v2
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans(vec![sp0_v2])?;
    // 120 * 48 = 5760 bytes for the trace list + ~220 bytes per span in `winners`: 9 KiB fits a
    // halved chunk (<= 12 traces) but cannot hold 64 traces at once, forcing step halving.
    let qctx_tight = QueryExecutionContext {
        max_memory_bytes: 9 * 1024,
        ..QueryExecutionContext::default()
    };
    let out_tight =
        check_dataset_items_ownership_with_gate(&db, &items, &policies, &qctx_tight, || Ok(()))?;
    assert!(matches!(out_tight, DatasetOwnershipOutcome::Clean { has_own: true }));

    // 4. Budget too small for even a single trace refuses cleanly with ResourceExhausted.
    let qctx_tiny = QueryExecutionContext {
        max_memory_bytes: 128,
        ..QueryExecutionContext::default()
    };
    let err =
        check_dataset_items_ownership_with_gate(&db, &items[..1], &policies, &qctx_tiny, || Ok(()))
            .expect_err("single trace exceeding memory budget must be refused");
    assert!(matches!(err, DbError::ResourceExhausted(_)), "got {err:?}");

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn promoted_snapshot_reply_falls_back_to_summary_on_budget_error() -> Result<()> {
    let dir = std::env::temp_dir().join(format!(
        "tdb_promote_reply_fallback_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let db = TrajectDb::open(crate::DbConfig::new(&dir))?;
    let tid = TraceId([0xe1; 16]);
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId([1; 8]),
        name: "own_span".into(),
        ..Span::default()
    };
    sp.attributes
        .insert("project_id".into(), JsonValue::String("proj_b".into()));
    db.ingest_spans(vec![sp])?;
    db.query("CREATE ROLE owner_su SUPERUSER API_KEY 'su_key'")?;
    db.query_as_role("CREATE ROLE tenant_b WRITE API_KEY 'tb_key'", Some("owner_su"))?;
    db.query_as_role(
        "CREATE POLICY p_tb ON spans FOR tenant_b USING (project_id = 'proj_b')",
        Some("owner_su"),
    )?;
    let policies = role_promote_scope(&db, Some("tenant_b"))?
        .expect("tenant_b has span policy")
        .policies;
    let snap = db.promote_dataset_with_ids("summary_ds", [(tid, None)], "desc")?;
    assert_eq!(snap.items.len(), 1);

    // Expired deadline causes dataset_item_states to fail; reply must be to_summary_json()
    // with the real item_count (1) and no `items` array (never `items: [], item_count: 0`).
    let expired_qctx = QueryExecutionContext {
        deadline: Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
        ..QueryExecutionContext::default()
    };
    let reply = promoted_snapshot_reply_json(&db, snap, &policies, &expired_qctx);
    assert_eq!(reply.get("name").and_then(|v| v.as_str()), Some("summary_ds"));
    assert_eq!(reply.get("version").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(reply.get("item_count").and_then(|v| v.as_i64()), Some(1));
    assert!(
        reply.get("items").is_none(),
        "fallback summary reply must omit items instead of returning empty items: {reply:?}"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
