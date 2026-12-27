//! Exact general-purpose columnar execution accelerators.
//!
//! Dispatched from `custom_tables.rs` for multi-segment analytical queries:
//! - [`dict_filter`]: dictionary-code trigram bitsets (`LIKE` / `NOT LIKE`), cost-based
//!   predicate column ordering, zero-dictionary `code != 0` filtering, and sparse late
//!   evaluation.
//! - [`distinct_topk`]: exact upper-bound `COUNT(DISTINCT int)` Top-K pruning using the
//!   invariant `COUNT(DISTINCT v) <= COUNT(*)`.
//! - [`zone_map_topk`]: zone-map-sorted bounded-wave Top-K with dictionary-trigram pruning
//!   and deferred wide-row materialization.
//! - [`dict_group_by`]: late-materialized filtered `(Int, DictStr)` Top-K and parallel tiled
//!   dictionary-code multi-key `GROUP BY`.

use super::*;

pub(super) type GroupAggRow = (Vec<JsonValue>, Vec<JsonValue>);
pub(super) type MultiSegAggResult = (Vec<GroupAggRow>, u64);
pub(super) type DictMatchBitset = (
    Option<Vec<u64>>,
    Option<(u32, u32)>,
    Option<(u32, u32)>,
    bool,
);

/// Segment and cache context for cost-based dictionary predicate stage ordering.
pub(in crate::storage::custom_tables) struct DictStageOrderCtx<'a> {
    pub(in crate::storage::custom_tables) seg: &'a CtsegMeta,
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) row_count: usize,
    pub(in crate::storage::custom_tables) raw_blocks: &'a HashMap<u32, Arc<Vec<u8>>>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Execution plan for multi-segment single-integer-key `COUNT(DISTINCT int)` upper-bound Top-K.
#[cfg(test)]
#[allow(dead_code)]
pub(in crate::storage::custom_tables) struct MultiSegIntDistinctTopKPlan<'a> {
    pub(in crate::storage::custom_tables) active_segs: &'a [&'a CtsegMeta],
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) pred_plan: &'a CompiledCtPlan<'a>,
    pub(in crate::storage::custom_tables) load_col_indices: &'a [usize],
    pub(in crate::storage::custom_tables) group_col_idx: usize,
    pub(in crate::storage::custom_tables) dist_col_idx: usize,
    pub(in crate::storage::custom_tables) dist_agg_idx: usize,
    pub(in crate::storage::custom_tables) col_idx_by_low: &'a CtFastHashMap<String, usize>,
    pub(in crate::storage::custom_tables) aggs: &'a [CustomFastAgg],
    pub(in crate::storage::custom_tables) final_other_kinds: &'a [InlineAggKind],
    pub(in crate::storage::custom_tables) top_k: Option<&'a CtAggTopK>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Execution plan for multi-segment single-string-key `COUNT(DISTINCT int)` upper-bound Top-K.
pub(in crate::storage::custom_tables) struct MultiSegDistinctTopKPlan<'a> {
    pub(in crate::storage::custom_tables) active_segs: &'a [&'a CtsegMeta],
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) pred_plan: &'a CompiledCtPlan<'a>,
    pub(in crate::storage::custom_tables) load_col_indices: &'a [usize],
    pub(in crate::storage::custom_tables) group_col_idx: usize,
    pub(in crate::storage::custom_tables) dist_col_idx: usize,
    pub(in crate::storage::custom_tables) top_k: Option<&'a CtAggTopK>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Immutable inputs for zone-map-sorted bounded-wave Top-K evaluation.
pub(in crate::storage::custom_tables) struct ZoneMapWaveTopKPlan<'a> {
    pub(in crate::storage::custom_tables) segs_slice: &'a [CtsegMeta],
    pub(in crate::storage::custom_tables) candidate_segs: &'a [(usize, Option<TopKKey>, bool)],
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) ord_def: &'a CustomColDef,
    pub(in crate::storage::custom_tables) order_is_temporal: bool,
    pub(in crate::storage::custom_tables) desc: bool,
    pub(in crate::storage::custom_tables) limit: usize,
    pub(in crate::storage::custom_tables) preds: &'a [CtColPred],
    pub(in crate::storage::custom_tables) plan: &'a CompiledCtPlan<'a>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Execution plan for filtered `(Int, DictStr) + COUNT(*)` Top-K with `str_col <> ''`.
pub(in crate::storage::custom_tables) struct FilteredIntStrTopKPlan<'a> {
    pub(in crate::storage::custom_tables) active_segs: &'a [&'a CtsegMeta],
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) pred_plan: &'a CompiledCtPlan<'a>,
    pub(in crate::storage::custom_tables) group_keys: &'a [CustomGroupKey],
    pub(in crate::storage::custom_tables) col_idx_by_low: &'a CtFastHashMap<String, usize>,
    pub(in crate::storage::custom_tables) key_order: &'a [(bool, u8)],
    pub(in crate::storage::custom_tables) top_k: Option<&'a CtAggTopK>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Group-key layout and optional Top-K specification for multi-key dict-code `GROUP BY`.
#[derive(Clone, Copy)]
pub(in crate::storage::custom_tables) struct DictCodeGroupPlan<'a> {
    pub(in crate::storage::custom_tables) n_ints: u8,
    pub(in crate::storage::custom_tables) n_strs: u8,
    pub(in crate::storage::custom_tables) key_order: &'a [(bool, u8)],
    pub(in crate::storage::custom_tables) top_k: Option<&'a CtAggTopK>,
}

/// Execution plan for multi-segment multi-key dict-code `GROUP BY`.
pub(in crate::storage::custom_tables) struct MultiSegDictCodeGroupPlan<'a> {
    pub(in crate::storage::custom_tables) active_segs: &'a [&'a CtsegMeta],
    pub(in crate::storage::custom_tables) schema: &'a CustomTableSchema,
    pub(in crate::storage::custom_tables) pred_plan: &'a CompiledCtPlan<'a>,
    pub(in crate::storage::custom_tables) load_col_indices: &'a [usize],
    pub(in crate::storage::custom_tables) group_keys: &'a [CustomGroupKey],
    pub(in crate::storage::custom_tables) col_idx_by_low: &'a CtFastHashMap<String, usize>,
    pub(in crate::storage::custom_tables) group: DictCodeGroupPlan<'a>,
    pub(in crate::storage::custom_tables) key_ring: Option<&'a KeyRing>,
    pub(in crate::storage::custom_tables) block_cache: Option<&'a CtBlockCache>,
}

/// Compare two finalized `JsonValue` rows by `order_by` matching `apply_final_rows_topk` exactly.
pub(super) fn cmp_final_agg_rows(
    a: &(Vec<JsonValue>, Vec<JsonValue>),
    b: &(Vec<JsonValue>, Vec<JsonValue>),
    order_by: &[CtAggOrderKey],
) -> Ordering {
    for ok in order_by {
        let va = if ok.is_group_key {
            a.0.get(ok.index)
        } else {
            a.1.get(ok.index)
        };
        let vb = if ok.is_group_key {
            b.0.get(ok.index)
        } else {
            b.1.get(ok.index)
        };
        let ord = match (va, vb) {
            (Some(JsonValue::Null) | None, Some(JsonValue::Null) | None) => Ordering::Equal,
            (Some(JsonValue::Null) | None, _) => Ordering::Less,
            (_, Some(JsonValue::Null) | None) => Ordering::Greater,
            (Some(x), Some(y)) => compare_json_col_cmp(x, y, false).unwrap_or(Ordering::Equal),
        };
        let ord = if ok.desc { ord.reverse() } else { ord };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

mod dict_filter;
mod dict_group_by;
mod distinct_topk;
mod zone_map_topk;

#[cfg(test)]
mod tests;

pub(in crate::storage::custom_tables) use self::dict_filter::{
    dict_bitset_test, dict_fdbp_match_bitset, dict_str_match_bitset,
    eval_dict_fdbp_ids_only_not_empty_stage, eval_dict_fdbp_sparse_late_stage,
    plan_col_is_only_not_empty_str, refine_stage_order_with_dict_counts,
};
#[cfg(test)]
pub(in crate::storage::custom_tables) use self::dict_group_by::INT_STR_HEADER_PIGEONHOLE_HITS;
pub(in crate::storage::custom_tables) use self::dict_group_by::{
    DictCodeGroupSegRef, try_execute_dict_code_group_by_on_parsed_segs,
    try_execute_multi_seg_1int_1str_not_empty_topk, try_execute_multi_seg_dict_code_group_by,
};
pub(in crate::storage::custom_tables) use self::distinct_topk::try_execute_multi_seg_1str_count_distinct_int_upper_bound;
pub(in crate::storage::custom_tables) use self::zone_map_topk::try_zone_map_wave_topk;
